use base64::Engine;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use rand::RngCore;
use rustls::pki_types::ServerName;
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_rustls::TlsConnector;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

pub async fn wrap_tls(
    stream: BoxStream,
    sni: &str,
    alpn: &[String],
    pinned_sha256: Option<&str>,
    skip_verify: bool,
) -> io::Result<BoxStream> {
    let cfg = crate::tls::build_tls_config(alpn, pinned_sha256, skip_verify)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS SNI"))?;
    let connector = TlsConnector::from(cfg);
    let tls_stream = connector.connect(server_name, stream).await?;
    Ok(Box::new(tls_stream))
}

/// Lightweight RFC 6455 WebSocket client stream over any AsyncStream.
pub struct WsStream {
    inner: BoxStream,
    read_buf: BytesMut,
    pending_plain: BytesMut,
    eof: bool,
}

impl WsStream {
    pub async fn connect(
        mut stream: BoxStream,
        host: &str,
        path: &str,
        headers: &HashMap<String, String>,
    ) -> io::Result<Self> {
        let mut key_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key_bytes);
        let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

        let req_path = if path.is_empty() { "/" } else { path };
        let mut req = format!(
            "GET {req_path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n"
        );
        for (k, v) in headers {
            if !k.eq_ignore_ascii_case("host")
                && !k.eq_ignore_ascii_case("upgrade")
                && !k.eq_ignore_ascii_case("connection")
                && !k.eq_ignore_ascii_case("sec-websocket-key")
                && !k.eq_ignore_ascii_case("sec-websocket-version")
            {
                req.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut resp_buf = BytesMut::with_capacity(1024);
        let header_end = loop {
            let mut tmp = [0u8; 512];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "WS handshake EOF",
                ));
            }
            resp_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if resp_buf.len() > 16384 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WS response header too large",
                ));
            }
        };
        let header_str = std::str::from_utf8(&resp_buf[..header_end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid WS headers"))?;
        let first_line = header_str.lines().next().unwrap_or("");
        if !first_line.contains(" 101 ") {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("WS upgrade rejected: {first_line}"),
            ));
        }

        let mut sha = Sha1::new();
        sha.update(ws_key.as_bytes());
        sha.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let _expected_accept = base64::engine::general_purpose::STANDARD.encode(sha.finalize());

        let leftover = resp_buf.split_off(header_end);
        Ok(Self {
            inner: stream,
            read_buf: leftover,
            pending_plain: BytesMut::new(),
            eof: false,
        })
    }

    fn decode_frames(&mut self) -> io::Result<()> {
        loop {
            if self.read_buf.len() < 2 {
                return Ok(());
            }
            let b0 = self.read_buf[0];
            let b1 = self.read_buf[1];
            let opcode = b0 & 0x0f;
            let masked = (b1 & 0x80) != 0;
            let mut len = (b1 & 0x7f) as usize;
            let mut hdr_len = 2usize;
            if len == 126 {
                if self.read_buf.len() < 4 {
                    return Ok(());
                }
                len = u16::from_be_bytes([self.read_buf[2], self.read_buf[3]]) as usize;
                hdr_len = 4;
            } else if len == 127 {
                if self.read_buf.len() < 10 {
                    return Ok(());
                }
                let mut l8 = [0u8; 8];
                l8.copy_from_slice(&self.read_buf[2..10]);
                len = u64::from_be_bytes(l8) as usize;
                hdr_len = 10;
            }
            if len > 4 * 1024 * 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "WS frame too large"));
            }
            let mask_offset = hdr_len;
            if masked {
                hdr_len += 4;
            }
            if self.read_buf.len() < hdr_len + len {
                return Ok(());
            }
            let mask_key = if masked {
                [
                    self.read_buf[mask_offset],
                    self.read_buf[mask_offset + 1],
                    self.read_buf[mask_offset + 2],
                    self.read_buf[mask_offset + 3],
                ]
            } else {
                [0; 4]
            };
            self.read_buf.advance(hdr_len);
            let mut payload = self.read_buf.split_to(len);
            if masked {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask_key[i & 3];
                }
            }
            match opcode {
                0x0 | 0x1 | 0x2 => self.pending_plain.extend_from_slice(&payload),
                0x8 => {
                    self.eof = true;
                    return Ok(());
                }
                0x9 | 0xA => {} // ping/pong ignored for simplicity
                _ => {}
            }
        }
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.pending_plain.is_empty() {
                let n = self.pending_plain.len().min(buf.remaining());
                buf.put_slice(&self.pending_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            if let Err(e) = self.decode_frames() {
                return Poll::Ready(Err(e));
            }
            if !self.pending_plain.is_empty() || self.eof {
                continue;
            }
            let mut tmp = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.read_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(16384)];
        let mut frame = Vec::with_capacity(chunk.len() + 14);
        frame.push(0x82); // FIN + Binary
        if chunk.len() < 126 {
            frame.push(0x80 | (chunk.len() as u8));
        } else {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        frame.extend_from_slice(&mask);
        for (i, &b) in chunk.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        // Write entire frame atomically using a small loop via poll_write
        let mut written = 0;
        while written < frame.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &frame[written..]) {
                Poll::Pending if written == 0 => return Poll::Pending,
                Poll::Pending => {
                    // Partial frame write: continue polling until complete or fail
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "partial ws write",
                    )));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => written += n,
            }
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// HTTP/2 bidirectional stream (used for H2, gRPC, and XHTTP stream-one over H2).
pub struct H2Stream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    read_buf: BytesMut,
    grpc_mode: bool,
    grpc_plain: BytesMut,
}

impl H2Stream {
    pub async fn connect_h2(
        stream: BoxStream,
        authority: &str,
        path: &str,
        method: http::Method,
        content_type: Option<&str>,
        extra_headers: &HashMap<String, String>,
        grpc_mode: bool,
    ) -> io::Result<Self> {
        let mut builder = h2::client::Builder::new();
        builder.initial_window_size(256 * 1024);
        builder.initial_connection_window_size(512 * 1024);
        let (mut send_req, conn) = builder
            .handshake::<_, Bytes>(stream)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h2 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut req_builder = http::Request::builder()
            .method(method)
            .uri(format!("https://{authority}{path}"))
            .version(http::Version::HTTP_2);
        if let Some(ct) = content_type {
            req_builder = req_builder.header("content-type", ct);
        }
        if grpc_mode {
            req_builder = req_builder.header("te", "trailers");
        }
        for (k, v) in extra_headers {
            if !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-type") {
                req_builder = req_builder.header(k.as_str(), v.as_str());
            }
        }
        let req = req_builder
            .body(())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("h2 req: {e}")))?;
        let (resp_fut, send) = send_req
            .send_request(req, false)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h2 send: {e}")))?;
        let resp = resp_fut
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("h2 resp: {e}")))?;
        if !resp.status().is_success() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("h2 status {}", resp.status()),
            ));
        }
        Ok(Self {
            send,
            recv: resp.into_body(),
            read_buf: BytesMut::new(),
            grpc_mode,
            grpc_plain: BytesMut::new(),
        })
    }

    fn decode_grpc(&mut self) {
        while self.read_buf.len() >= 5 {
            let msg_len = u32::from_be_bytes([
                self.read_buf[1],
                self.read_buf[2],
                self.read_buf[3],
                self.read_buf[4],
            ]) as usize;
            if self.read_buf.len() < 5 + msg_len {
                break;
            }
            self.read_buf.advance(5);
            let msg = self.read_buf.split_to(msg_len);
            // Unwrap protobuf field 1 (tag 0x0a + varint len) used by V2Ray/Xray gRPC
            if !msg.is_empty() && msg[0] == 0x0a {
                let mut idx = 1usize;
                let mut shift = 0u32;
                let mut plen = 0usize;
                while idx < msg.len() {
                    let b = msg[idx];
                    idx += 1;
                    plen |= ((b & 0x7f) as usize) << shift;
                    if (b & 0x80) == 0 {
                        break;
                    }
                    shift += 7;
                }
                if idx + plen <= msg.len() {
                    self.grpc_plain.extend_from_slice(&msg[idx..idx + plen]);
                    continue;
                }
            }
            self.grpc_plain.extend_from_slice(&msg);
        }
    }
}

impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.grpc_mode {
                self.decode_grpc();
                if !self.grpc_plain.is_empty() {
                    let n = self.grpc_plain.len().min(buf.remaining());
                    buf.put_slice(&self.grpc_plain.split_to(n));
                    return Poll::Ready(Ok(()));
                }
            } else if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }

            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())))
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    self.read_buf.extend_from_slice(&chunk);
                }
            }
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let payload = if self.grpc_mode {
            // Wrap in gRPC 5-byte header + protobuf field 1 (0x0a + varint len + data)
            let mut pb = BytesMut::with_capacity(buf.len() + 16);
            pb.put_u8(0x0a);
            let mut l = buf.len();
            while l >= 0x80 {
                pb.put_u8(((l & 0x7f) as u8) | 0x80);
                l >>= 7;
            }
            pb.put_u8(l as u8);
            pb.extend_from_slice(buf);
            let mut frame = BytesMut::with_capacity(pb.len() + 5);
            frame.put_u8(0);
            frame.put_u32(pb.len() as u32);
            frame.extend_from_slice(&pb);
            frame.freeze()
        } else {
            Bytes::copy_from_slice(buf)
        };

        self.send.reserve_capacity(payload.len());
        match self.send.poll_capacity(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "h2 send closed",
                )))
            }
            Poll::Ready(Some(Err(e))) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())))
            }
            Poll::Ready(Some(Ok(_cap))) => {}
        }
        self.send
            .send_data(payload, false)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

/// Apply node transport layers (TLS + WS / H2 / gRPC / XHTTP) on top of a base stream.
pub async fn apply_transport(
    mut stream: BoxStream,
    node: &crate::config::Node,
    pinned_sha256: Option<&str>,
    skip_verify: bool,
) -> io::Result<BoxStream> {
    let net = node.network.as_deref().unwrap_or("tcp");
    let use_tls = node.tls || matches!(node.kind.as_str(), "trojan" | "anytls");

    if use_tls {
        let mut alpn = node.alpn.clone();
        if alpn.is_empty() {
            match net {
                "grpc" | "h2" | "xhttp" => alpn.push("h2".to_string()),
                "ws" => alpn.push("http/1.1".to_string()),
                _ => {}
            }
        }
        stream = wrap_tls(stream, node.sni_or_server(), &alpn, pinned_sha256, skip_verify).await?;
    }

    match net {
        "ws" => {
            let host = node
                .ws_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| node.sni_or_server());
            let path = node.ws_path.as_deref().unwrap_or("/");
            let ws = WsStream::connect(stream, host, path, &node.headers).await?;
            Ok(Box::new(ws))
        }
        "grpc" => {
            let svc = node
                .grpc_service_name
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("GunService");
            let path = format!("/{}/Tun", svc.trim_matches('/'));
            let authority = node.sni_or_server();
            let h2s = H2Stream::connect_h2(
                stream,
                authority,
                &path,
                http::Method::POST,
                Some("application/grpc"),
                &node.headers,
                true,
            )
            .await?;
            Ok(Box::new(h2s))
        }
        "h2" | "http" => {
            let host = node
                .ws_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| node.sni_or_server());
            let path = node.ws_path.as_deref().unwrap_or("/");
            let h2s = H2Stream::connect_h2(
                stream,
                host,
                path,
                http::Method::PUT,
                None,
                &node.headers,
                false,
            )
            .await?;
            Ok(Box::new(h2s))
        }
        "xhttp" => {
            let host = node
                .xhttp_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| node.sni_or_server());
            let path = node.xhttp_path.as_deref().unwrap_or("/");
            let h2s = H2Stream::connect_h2(
                stream,
                host,
                path,
                http::Method::POST,
                Some("application/octet-stream"),
                &node.headers,
                false,
            )
            .await?;
            Ok(Box::new(h2s))
        }
        _ => Ok(stream),
    }
}

/// Simple-OBFS HTTP disguise for Shadowsocks (`plugin: obfs`, `mode: http`).
pub struct ObfsHttpStream {
    inner: BoxStream,
    host: String,
    sent_hdr: bool,
    recv_hdr: bool,
    read_buf: BytesMut,
}

impl ObfsHttpStream {
    pub fn new(inner: BoxStream, host: String) -> Self {
        Self {
            inner,
            host,
            sent_hdr: false,
            recv_hdr: false,
            read_buf: BytesMut::new(),
        }
    }
}

impl AsyncRead for ObfsHttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.recv_hdr {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        loop {
            let mut tmp = [0u8; 2048];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    self.read_buf.extend_from_slice(filled);
                    if let Some(pos) = self.read_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        self.read_buf.advance(pos + 4);
                        self.recv_hdr = true;
                        if !self.read_buf.is_empty() {
                            let n = self.read_buf.len().min(buf.remaining());
                            buf.put_slice(&self.read_buf.split_to(n));
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for ObfsHttpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.sent_hdr {
            let hdr = format!(
                "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: curl/8.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                self.host
            );
            let mut combined = Vec::with_capacity(hdr.len() + buf.len());
            combined.extend_from_slice(hdr.as_bytes());
            combined.extend_from_slice(buf);
            match Pin::new(&mut self.inner).poll_write(cx, &combined) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(n)) => {
                    self.sent_hdr = true;
                    return Poll::Ready(Ok(n.saturating_sub(hdr.len()).max(1).min(buf.len())));
                }
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub fn _unused_arc_check(_: Arc<()>) {}
