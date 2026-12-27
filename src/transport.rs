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
/// Supports incremental write buffering (zero partial-write errors), Ping->Pong,
/// browser User-Agent, and Clash/Xray `early-data` (`Sec-WebSocket-Protocol`).
pub struct WsStream {
    inner: BoxStream,
    read_buf: BytesMut,
    pending_plain: BytesMut,
    write_buf: BytesMut,
    write_pending_plain: usize,
    pong_buf: BytesMut,
    eof: bool,
}

fn default_ua_for_fp(fp: Option<&str>) -> &'static str {
    match fp.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "safari" => "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
        "ios" => "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
        "firefox" => "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
        _ => "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    }
}

/// Parse `?ed=2048` suffix from `ws_path` (Xray/Mihomo convention) and combine with explicit `ws-opts`.
/// When `early-data-header-name` is explicitly empty `""`, Mihomo appends early data to the URI path.
pub fn resolve_ws_early_data(node: &crate::config::Node) -> (String, usize, String) {
    let raw_path = node.ws_path.as_deref().unwrap_or("/");
    let mut clean_path = if raw_path.is_empty() {
        "/".to_string()
    } else {
        raw_path.to_string()
    };
    let mut max_ed = node.ws_max_early_data.unwrap_or(0) as usize;
    let mut header_name = node
        .ws_early_data_header
        .clone()
        .unwrap_or_else(|| "Sec-WebSocket-Protocol".to_string());

    if let Some((base, q)) = clean_path.split_once('?') {
        let mut kept: Vec<&str> = Vec::new();
        for part in q.split('&') {
            if let Some(val) = part.strip_prefix("ed=") {
                if let Ok(n) = val.parse::<usize>() {
                    if max_ed == 0 {
                        max_ed = n;
                        header_name = "Sec-WebSocket-Protocol".to_string();
                    }
                    continue;
                }
            }
            if !part.is_empty() {
                kept.push(part);
            }
        }
        clean_path = if kept.is_empty() {
            if base.is_empty() { "/".to_string() } else { base.to_string() }
        } else {
            format!("{}?{}", if base.is_empty() { "/" } else { base }, kept.join("&"))
        };
    }
    (clean_path, max_ed.min(8192), header_name)
}

fn encode_ws_client_frame(opcode: u8, payload: &[u8], out: &mut BytesMut) {
    out.put_u8(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        out.put_u8(0x80 | (payload.len() as u8));
    } else if payload.len() <= 65535 {
        out.put_u8(0x80 | 126);
        out.put_u16(payload.len() as u16);
    } else {
        out.put_u8(0x80 | 127);
        out.put_u64(payload.len() as u64);
    }
    let mut mask = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask);
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.put_u8(b ^ mask[i & 3]);
    }
}

impl WsStream {
    pub async fn connect(
        stream: BoxStream,
        host: &str,
        path: &str,
        headers: &HashMap<String, String>,
    ) -> io::Result<Self> {
        Self::connect_ext(stream, host, path, headers, None, None, None).await
    }

    pub async fn connect_ext(
        mut stream: BoxStream,
        host: &str,
        path: &str,
        headers: &HashMap<String, String>,
        early_data_header: Option<&str>,
        early_data: Option<&[u8]>,
        client_fp: Option<&str>,
    ) -> io::Result<Self> {
        let mut key_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key_bytes);
        let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

        let ed_hdr = early_data_header.unwrap_or("Sec-WebSocket-Protocol");
        let send_ed = early_data.filter(|d| !d.is_empty());
        let encoded_ed = send_ed.map(|ed| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ed));

        let mut req_path = if path.is_empty() {
            "/".to_string()
        } else if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        if ed_hdr.is_empty() {
            if let Some(ref enc) = encoded_ed {
                if let Some((p, q)) = req_path.split_once('?') {
                    req_path = format!("{p}{enc}?{q}");
                } else {
                    req_path.push_str(enc);
                }
            }
        }
        let mut req = format!(
            "GET {req_path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n"
        );
        let mut has_ua = false;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            }
            if !k.eq_ignore_ascii_case("host")
                && !k.eq_ignore_ascii_case("upgrade")
                && !k.eq_ignore_ascii_case("connection")
                && !k.eq_ignore_ascii_case("sec-websocket-key")
                && !k.eq_ignore_ascii_case("sec-websocket-version")
                && !(!ed_hdr.is_empty() && encoded_ed.is_some() && k.eq_ignore_ascii_case(ed_hdr))
            {
                req.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        if !has_ua {
            req.push_str(&format!("User-Agent: {}\r\n", default_ua_for_fp(client_fp)));
        }
        if !ed_hdr.is_empty() {
            if let Some(ref enc) = encoded_ed {
                req.push_str(&format!("{ed_hdr}: {enc}\r\n"));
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
            write_buf: BytesMut::new(),
            write_pending_plain: 0,
            pong_buf: BytesMut::new(),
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
                0x9 => {
                    // Queue masked Pong reply (cap size to prevent abuse)
                    if payload.len() <= 125 && self.pong_buf.len() < 512 {
                        encode_ws_client_frame(0xA, &payload, &mut self.pong_buf);
                    }
                }
                0xA => {}
                _ => {}
            }
        }
    }

    fn flush_pending_writes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pong_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pong_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws pong write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.pong_buf.advance(n),
            }
        }
        while !self.write_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.write_buf.advance(n),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.pong_buf.is_empty() && self.write_buf.is_empty() {
                let _ = self.flush_pending_writes(cx);
            }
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
        match self.flush_pending_writes(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => {
                self.write_buf.clear();
                self.write_pending_plain = 0;
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(())) => {}
        }
        if self.write_pending_plain > 0 {
            let done = self.write_pending_plain;
            self.write_pending_plain = 0;
            return Poll::Ready(Ok(done));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(16384)];
        encode_ws_client_frame(0x2, chunk, &mut self.write_buf);
        self.write_pending_plain = chunk.len();
        match self.flush_pending_writes(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                self.write_buf.clear();
                self.write_pending_plain = 0;
                Poll::Ready(Err(e))
            }
            Poll::Ready(Ok(())) => {
                self.write_pending_plain = 0;
                Poll::Ready(Ok(chunk.len()))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_pending_writes(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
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

/// Connect outer TLS 1.3 stream capable of Vision direct-copy unwrap (REALITY or Browser TLS 1.3).
pub async fn connect_outer_tls_for_vision(
    stream: BoxStream,
    node: &crate::config::Node,
    pinned_sha256: Option<&str>,
    skip_verify: bool,
) -> io::Result<crate::reality::CustomTlsStream> {
    let mut alpn = node.alpn.clone();
    if alpn.is_empty() {
        alpn = vec!["h2".to_string(), "http/1.1".to_string()];
    }
    if let Some(pbk) = node.reality_public_key.as_deref().filter(|s| !s.trim().is_empty()) {
        crate::reality::connect_reality(
            stream,
            node.sni_or_server(),
            &alpn,
            node.client_fingerprint.as_deref(),
            pbk,
            node.reality_short_id.as_deref(),
        )
        .await
    } else {
        crate::reality::connect_browser_tls(
            stream,
            node.sni_or_server(),
            &alpn,
            node.client_fingerprint.as_deref(),
            pinned_sha256,
            skip_verify,
        )
        .await
    }
}

/// Raw HTTP/1.1 Upgrade stream (`ws-opts.v2ray-http-upgrade: true`): no WebSocket framing after 101.
struct HttpUpgradeStream {
    inner: BoxStream,
    read_buf: BytesMut,
}

impl HttpUpgradeStream {
    async fn connect(
        mut stream: BoxStream,
        host: &str,
        path: &str,
        headers: &HashMap<String, String>,
        client_fp: Option<&str>,
    ) -> io::Result<Self> {
        let req_path = if path.is_empty() {
            "/".to_string()
        } else if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let mut req = format!(
            "GET {req_path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        );
        let mut has_ua = false;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            }
            if !k.eq_ignore_ascii_case("host")
                && !k.eq_ignore_ascii_case("upgrade")
                && !k.eq_ignore_ascii_case("connection")
            {
                req.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        if !has_ua {
            req.push_str(&format!("User-Agent: {}\r\n", default_ua_for_fp(client_fp)));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut resp_buf = BytesMut::with_capacity(512);
        let header_end = loop {
            let mut tmp = [0u8; 512];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "HTTPUpgrade handshake EOF",
                ));
            }
            resp_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if resp_buf.len() > 16384 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTPUpgrade response header too large",
                ));
            }
        };
        let header_str = std::str::from_utf8(&resp_buf[..header_end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTPUpgrade headers"))?;
        let first_line = header_str.lines().next().unwrap_or("");
        if !first_line.contains(" 101 ") {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("HTTPUpgrade rejected: {first_line}"),
            ));
        }
        let leftover = resp_buf.split_off(header_end);
        Ok(Self {
            inner: stream,
            read_buf: leftover,
        })
    }
}

impl AsyncRead for HttpUpgradeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for HttpUpgradeStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Deferred 0-RTT WebSocket stream (`max-early-data > 0` / `?ed=N`), matching Mihomo's
/// `websocketWithEarlyDataConn`: carries the first write (up to `max_ed` bytes, e.g. VLESS header
/// + initial TLS ClientHello) inside the WS Upgrade header/path and sends any remainder in frames.
enum WsEarlyState {
    Pending {
        inner: BoxStream,
        host: String,
        path: String,
        headers: HashMap<String, String>,
        ed_hdr: String,
        max_ed: usize,
        client_fp: Option<String>,
    },
    Handshaking {
        fut: Pin<Box<dyn std::future::Future<Output = io::Result<(WsStream, BytesMut)>> + Send>>,
        pending_written: usize,
    },
    Connected {
        ws: WsStream,
        overflow: BytesMut,
        pending_written: usize,
    },
    Closed,
}

struct WsEarlyDataStream {
    state: WsEarlyState,
    read_waker: Option<std::task::Waker>,
}

impl WsEarlyDataStream {
    fn new(
        inner: BoxStream,
        host: String,
        path: String,
        headers: HashMap<String, String>,
        ed_hdr: String,
        max_ed: usize,
        client_fp: Option<String>,
    ) -> Self {
        Self {
            state: WsEarlyState::Pending {
                inner,
                host,
                path,
                headers,
                ed_hdr,
                max_ed,
                client_fp,
            },
            read_waker: None,
        }
    }

    fn wake_reader(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
    }
}

impl AsyncRead for WsEarlyDataStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match &mut me.state {
            WsEarlyState::Pending { .. } | WsEarlyState::Handshaking { .. } => {
                me.read_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            WsEarlyState::Connected { ws, .. } => Pin::new(ws).poll_read(cx, buf),
            WsEarlyState::Closed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WS early-data stream closed",
            ))),
        }
    }
}

impl AsyncWrite for WsEarlyDataStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        loop {
            match &mut me.state {
                WsEarlyState::Pending { .. } => {
                    let prev = std::mem::replace(&mut me.state, WsEarlyState::Closed);
                    let WsEarlyState::Pending {
                        inner,
                        host,
                        path,
                        headers,
                        ed_hdr,
                        max_ed,
                        client_fp,
                    } = prev
                    else {
                        unreachable!()
                    };
                    let ed_len = buf.len().min(max_ed);
                    let ed_bytes = buf[..ed_len].to_vec();
                    let overflow = BytesMut::from(&buf[ed_len..]);
                    let fut = Box::pin(async move {
                        let ws = WsStream::connect_ext(
                            inner,
                            &host,
                            &path,
                            &headers,
                            Some(&ed_hdr),
                            Some(&ed_bytes),
                            client_fp.as_deref(),
                        )
                        .await?;
                        Ok((ws, overflow))
                    });
                    me.state = WsEarlyState::Handshaking {
                        fut,
                        pending_written: buf.len(),
                    };
                }
                WsEarlyState::Handshaking {
                    fut,
                    pending_written,
                } => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        me.state = WsEarlyState::Closed;
                        me.wake_reader();
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok((ws, overflow))) => {
                        let pw = *pending_written;
                        me.state = WsEarlyState::Connected {
                            ws,
                            overflow,
                            pending_written: pw,
                        };
                        me.wake_reader();
                    }
                },
                WsEarlyState::Connected {
                    ws,
                    overflow,
                    pending_written,
                } => {
                    while !overflow.is_empty() {
                        match Pin::new(&mut *ws).poll_write(cx, overflow) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "WS early-data overflow write zero",
                                )))
                            }
                            Poll::Ready(Ok(n)) => overflow.advance(n),
                        }
                    }
                    if *pending_written > 0 {
                        let done = *pending_written;
                        *pending_written = 0;
                        return Poll::Ready(Ok(done));
                    }
                    return Pin::new(ws).poll_write(cx, buf);
                }
                WsEarlyState::Closed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WS early-data stream closed",
                    )))
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            match &mut me.state {
                WsEarlyState::Pending { .. } => return Poll::Ready(Ok(())),
                WsEarlyState::Handshaking {
                    fut,
                    pending_written,
                } => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        me.state = WsEarlyState::Closed;
                        me.wake_reader();
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok((ws, overflow))) => {
                        let pw = *pending_written;
                        me.state = WsEarlyState::Connected {
                            ws,
                            overflow,
                            pending_written: pw,
                        };
                        me.wake_reader();
                    }
                },
                WsEarlyState::Connected { ws, overflow, .. } => {
                    while !overflow.is_empty() {
                        match Pin::new(&mut *ws).poll_write(cx, overflow) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "WS early-data flush write zero",
                                )))
                            }
                            Poll::Ready(Ok(n)) => overflow.advance(n),
                        }
                    }
                    return Pin::new(ws).poll_flush(cx);
                }
                WsEarlyState::Closed => return Poll::Ready(Ok(())),
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match &mut me.state {
            WsEarlyState::Connected { ws, .. } => Pin::new(ws).poll_shutdown(cx),
            _ => {
                me.state = WsEarlyState::Closed;
                me.wake_reader();
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// Dial TCP and apply node transport layers; if a browser-fingerprinted TLS 1.3 handshake hits
/// a legacy TLS 1.2-only server (`Unsupported`), transparently re-dial once with standard `rustls`.
pub async fn dial_and_apply_transport(
    ctx: &crate::outbound::DialContext,
    node: &crate::config::Node,
) -> io::Result<BoxStream> {
    let base = ctx.dial_server(&node.server, node.port).await?;
    let has_reality = node
        .reality_public_key
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_stls = node
        .shadow_tls_password
        .as_deref()
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let has_browser_fp = node
        .client_fingerprint
        .as_deref()
        .map(|s| {
            let t = s.trim();
            !t.is_empty() && !t.eq_ignore_ascii_case("none")
        })
        .unwrap_or(false);

    match apply_transport_inner(
        base,
        node,
        ctx.pinned_sha256.as_deref(),
        ctx.skip_verify,
        false,
    )
    .await
    {
        Ok(s) => Ok(s),
        Err(e) if !has_reality && !has_stls && has_browser_fp && e.kind() == io::ErrorKind::Unsupported => {
            let base2 = ctx.dial_server(&node.server, node.port).await?;
            apply_transport_inner(
                base2,
                node,
                ctx.pinned_sha256.as_deref(),
                ctx.skip_verify,
                true,
            )
            .await
        }
        Err(e) => Err(e),
    }
}

async fn apply_transport_inner(
    mut stream: BoxStream,
    node: &crate::config::Node,
    pinned_sha256: Option<&str>,
    skip_verify: bool,
    force_std_tls: bool,
) -> io::Result<BoxStream> {
    let net = node.network.as_deref().unwrap_or("tcp");
    let has_reality = node
        .reality_public_key
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_stls = node
        .shadow_tls_password
        .as_deref()
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    let use_tls = has_reality || has_stls || node.tls || matches!(node.kind.as_str(), "trojan" | "anytls");
    let tls_sni = node.effective_tls_sni();
    let has_browser_fp = !force_std_tls
        && node
            .client_fingerprint
            .as_deref()
            .map(|s| {
                let t = s.trim();
                !t.is_empty() && !t.eq_ignore_ascii_case("none")
            })
            .unwrap_or(false);

    if use_tls {
        let mut alpn = node.alpn.clone();
        if net == "ws" {
            // WebSocket Upgrade runs over HTTP/1.1; strip h2 if a subscription set global ALPN
            alpn.retain(|p| !p.eq_ignore_ascii_case("h2"));
            if alpn.is_empty() {
                alpn.push("http/1.1".to_string());
            }
        } else if alpn.is_empty() {
            match net {
                "grpc" | "h2" | "xhttp" => alpn.push("h2".to_string()),
                _ if has_reality || has_stls => {
                    alpn.push("h2".to_string());
                    alpn.push("http/1.1".to_string());
                }
                _ => {}
            }
        }
        if has_stls {
            let stls_sni = node
                .shadow_tls_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(tls_sni);
            let stls_pw = node.shadow_tls_password.as_deref().unwrap_or("");
            let stls_ver = node.shadow_tls_version.unwrap_or(3);
            stream = crate::shadowtls::connect_shadow_tls(
                stream,
                stls_sni,
                stls_pw,
                stls_ver,
                &alpn,
                node.client_fingerprint.as_deref(),
                pinned_sha256,
                skip_verify,
            )
            .await?;
        } else if has_reality {
            let pbk = node.reality_public_key.as_deref().unwrap_or("");
            let rtls = crate::reality::connect_reality(
                stream,
                tls_sni,
                &alpn,
                node.client_fingerprint.as_deref(),
                pbk,
                node.reality_short_id.as_deref(),
            )
            .await?;
            stream = Box::new(rtls);
        } else if has_browser_fp {
            let btls = crate::reality::connect_browser_tls(
                stream,
                tls_sni,
                &alpn,
                node.client_fingerprint.as_deref(),
                pinned_sha256,
                skip_verify,
            )
            .await?;
            stream = Box::new(btls);
        } else {
            stream = wrap_tls(stream, tls_sni, &alpn, pinned_sha256, skip_verify).await?;
        }
    }

    match net {
        "ws" => {
            let host = node
                .ws_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(tls_sni);
            let (clean_path, max_ed, ed_hdr) = resolve_ws_early_data(node);
            if node.ws_v2ray_http_upgrade {
                let hu = HttpUpgradeStream::connect(
                    stream,
                    host,
                    &clean_path,
                    &node.headers,
                    node.client_fingerprint.as_deref(),
                )
                .await?;
                return Ok(Box::new(hu));
            }
            if max_ed > 0 {
                return Ok(Box::new(WsEarlyDataStream::new(
                    stream,
                    host.to_string(),
                    clean_path,
                    node.headers.clone(),
                    ed_hdr,
                    max_ed,
                    node.client_fingerprint.clone(),
                )));
            }
            let ws = WsStream::connect_ext(
                stream,
                host,
                &clean_path,
                &node.headers,
                None,
                None,
                node.client_fingerprint.as_deref(),
            )
            .await?;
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
        "http" => {
            let host = node
                .ws_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(tls_sni);
            let path = node.ws_path.as_deref().filter(|s| !s.is_empty()).unwrap_or("/");
            let method = node.http_method.as_deref().filter(|s| !s.is_empty()).unwrap_or("GET");
            Ok(Box::new(HttpObfsStream::new(
                stream,
                method.to_string(),
                host.to_string(),
                path.to_string(),
                node.headers.clone(),
            )))
        }
        "h2" => {
            let host = node
                .ws_host
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(tls_sni);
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

/// HTTP/1.1 disguise stream (`network: http` + `http-opts`, mirrors Mihomo `transport/vmess/http.go`).
pub struct HttpObfsStream {
    inner: BoxStream,
    method: String,
    host: String,
    path: String,
    headers: HashMap<String, String>,
    sent_hdr: bool,
    recv_hdr: bool,
    read_buf: BytesMut,
    write_buf: BytesMut,
    write_pending_user: usize,
}

impl HttpObfsStream {
    pub fn new(
        inner: BoxStream,
        method: String,
        host: String,
        path: String,
        headers: HashMap<String, String>,
    ) -> Self {
        Self {
            inner,
            method,
            host,
            path,
            headers,
            sent_hdr: false,
            recv_hdr: false,
            read_buf: BytesMut::with_capacity(512),
            write_buf: BytesMut::with_capacity(1024),
            write_pending_user: 0,
        }
    }
}

impl AsyncRead for HttpObfsStream {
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
            let mut tmp = [0u8; 512];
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

impl AsyncWrite for HttpObfsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    me.write_buf.clear();
                    me.write_pending_user = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "HTTP obfs write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.write_buf.advance(n),
            }
        }
        if me.write_pending_user > 0 {
            let done = me.write_pending_user;
            me.write_pending_user = 0;
            return Poll::Ready(Ok(done));
        }
        if !me.sent_hdr {
            me.sent_hdr = true;
            let req_path = if me.path.starts_with('/') {
                me.path.as_str()
            } else {
                "/"
            };
            let mut hdr = format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n",
                me.method, req_path, me.host
            );
            for (k, v) in &me.headers {
                if !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("connection") {
                    hdr.push_str(&format!("{k}: {v}\r\n"));
                }
            }
            hdr.push_str("\r\n");
            me.write_buf.extend_from_slice(hdr.as_bytes());
            me.write_buf.extend_from_slice(buf);
            me.write_pending_user = buf.len();
            while !me.write_buf.is_empty() {
                match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        me.write_buf.clear();
                        me.write_pending_user = 0;
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "HTTP obfs write zero",
                        )))
                    }
                    Poll::Ready(Ok(n)) => me.write_buf.advance(n),
                }
            }
            me.write_pending_user = 0;
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut me.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "HTTP obfs flush zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.write_buf.advance(n),
            }
        }
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Simple-OBFS TLS disguise (`plugin: obfs; mode: tls` and Snell `obfs-opts: { mode: tls }`).
pub struct ObfsTlsStream {
    inner: BoxStream,
    server_name: String,
    sent_hello: bool,
    recv_hello: bool,
    read_raw: BytesMut,
    read_plain: BytesMut,
    write_buf: BytesMut,
    write_pending_user: usize,
}

impl ObfsTlsStream {
    pub fn new(inner: BoxStream, server_name: String) -> Self {
        Self {
            inner,
            server_name,
            sent_hello: false,
            recv_hello: false,
            read_raw: BytesMut::with_capacity(4096),
            read_plain: BytesMut::with_capacity(4096),
            write_buf: BytesMut::with_capacity(4096),
            write_pending_user: 0,
        }
    }

    fn build_fake_client_hello(&self, payload: &[u8]) -> Vec<u8> {
        let mut rnd = [0u8; 32];
        let mut sid = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut rnd);
        rand::thread_rng().fill_bytes(&mut sid);
        let sni = self.server_name.as_bytes();
        // Extensions: session_ticket (0x0023 carrying payload) + server_name (0x0000) + ec_point_formats + supported_groups
        let mut exts = Vec::with_capacity(payload.len() + sni.len() + 48);
        // SessionTicket extension carries the obfuscated payload (simple-obfs TLS spec)
        exts.extend_from_slice(&[0x00, 0x23]);
        exts.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        exts.extend_from_slice(payload);
        if !sni.is_empty() {
            exts.extend_from_slice(&[0x00, 0x00]);
            exts.extend_from_slice(&((sni.len() + 5) as u16).to_be_bytes());
            exts.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            exts.extend_from_slice(sni);
        }
        exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
        exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

        let mut ch = Vec::with_capacity(128 + exts.len());
        ch.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        ch.extend_from_slice(&rnd);
        ch.push(32);
        ch.extend_from_slice(&sid);
        // Cipher suites
        ch.extend_from_slice(&[0x00, 0x06, 0xc0, 0x2f, 0xc0, 0x30, 0x00, 0x9c]);
        // Compression
        ch.extend_from_slice(&[0x01, 0x00]);
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let hs_len = ch.len();
        let mut rec = Vec::with_capacity(9 + hs_len);
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&((hs_len + 4) as u16).to_be_bytes());
        rec.push(0x01);
        rec.push(((hs_len >> 16) & 0xff) as u8);
        rec.push(((hs_len >> 8) & 0xff) as u8);
        rec.push((hs_len & 0xff) as u8);
        rec.extend_from_slice(&ch);
        rec
    }

    fn drain_records(&mut self) -> io::Result<()> {
        while self.read_raw.len() >= 5 {
            let rtype = self.read_raw[0];
            let rlen = u16::from_be_bytes([self.read_raw[3], self.read_raw[4]]) as usize;
            if self.read_raw.len() < 5 + rlen {
                break;
            }
            self.read_raw.advance(5);
            let body = self.read_raw.split_to(rlen);
            if !self.recv_hello {
                if rtype == 0x17 {
                    self.recv_hello = true;
                    self.read_plain.extend_from_slice(&body);
                }
                // Skip initial ServerHello (0x16) and ChangeCipherSpec (0x14)
            } else if rtype == 0x17 {
                self.read_plain.extend_from_slice(&body);
            }
        }
        Ok(())
    }
}

impl AsyncRead for ObfsTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_plain.is_empty() {
                let n = self.read_plain.len().min(buf.remaining());
                buf.put_slice(&self.read_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if let Err(e) = self.drain_records() {
                return Poll::Ready(Err(e));
            }
            if !self.read_plain.is_empty() {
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
                        return Poll::Ready(Ok(()));
                    }
                    self.read_raw.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for ObfsTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    me.write_buf.clear();
                    me.write_pending_user = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS obfs write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.write_buf.advance(n),
            }
        }
        if me.write_pending_user > 0 {
            let done = me.write_pending_user;
            me.write_pending_user = 0;
            return Poll::Ready(Ok(done));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(16384);
        if !me.sent_hello {
            me.sent_hello = true;
            let rec = me.build_fake_client_hello(&buf[..take]);
            me.write_buf.extend_from_slice(&rec);
        } else {
            me.write_buf.extend_from_slice(&[0x17, 0x03, 0x03]);
            me.write_buf.extend_from_slice(&(take as u16).to_be_bytes());
            me.write_buf.extend_from_slice(&buf[..take]);
        }
        me.write_pending_user = take;
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    me.write_buf.clear();
                    me.write_pending_user = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS obfs write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.write_buf.advance(n),
            }
        }
        me.write_pending_user = 0;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS obfs flush zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.write_buf.advance(n),
            }
        }
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Node;

    #[test]
    fn resolve_ws_early_data_strips_ed_query_param() {
        let mut node = Node {
            name: "cf-ws".into(),
            kind: "vless".into(),
            server: "cfyes.example.com".into(),
            port: 443,
            network: Some("ws".into()),
            ws_path: Some("/ws?ed=2048&foo=bar".into()),
            tls: true,
            sni: Some("custom.sni.example".into()),
            client_fingerprint: Some("safari".into()),
            ..Default::default()
        };
        let (path, max_ed, hdr) = resolve_ws_early_data(&node);
        assert_eq!(path, "/ws?foo=bar");
        assert_eq!(max_ed, 2048);
        assert_eq!(hdr, "Sec-WebSocket-Protocol");

        node.ws_path = Some("/?ed=2560".into());
        let (path2, max_ed2, _) = resolve_ws_early_data(&node);
        assert_eq!(path2, "/");
        assert_eq!(max_ed2, 2560);
    }

    #[tokio::test]
    async fn ws_stream_handles_early_data_partial_writes_and_ping_pong() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Small duplex buffer forces partial writes under backpressure!
        let (client_io, mut server_io) = tokio::io::duplex(256);
        let early = b"VLESS-HDR-EARLY";
        let server_task = tokio::spawn(async move {
            let mut req = Vec::new();
            let mut tmp = [0u8; 256];
            loop {
                let n = server_io.read(&mut tmp).await.unwrap();
                req.extend_from_slice(&tmp[..n]);
                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req_s = String::from_utf8_lossy(&req);
            assert!(req_s.contains("User-Agent: Mozilla/5.0"));
            let expected_ed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(early);
            assert!(req_s.contains(&format!("Sec-WebSocket-Protocol: {expected_ed}\r\n")));

            server_io
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                .await
                .unwrap();

            // Send Ping frame (opcode 0x9, payload "hi") followed by unmasked binary frame "ok"
            server_io
                .write_all(&[0x89, 0x02, b'h', b'i', 0x82, 0x02, b'o', b'k'])
                .await
                .unwrap();
            server_io.flush().await.unwrap();

            // Read all client frames (masked Pong + 4096B payload) until client shuts down
            let mut got = Vec::new();
            loop {
                let n = server_io.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&tmp[..n]);
            }
            got
        });

        let mut ws = WsStream::connect_ext(
            Box::new(client_io),
            "cfyes.example.com",
            "/ws",
            &HashMap::new(),
            Some("Sec-WebSocket-Protocol"),
            Some(early),
            Some("safari"),
        )
        .await
        .unwrap();

        let mut resp = [0u8; 2];
        ws.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"ok");

        // Write 4096 bytes through a 256-byte duplex buffer -> exercises incremental partial-write buffering
        let payload = vec![0x5Au8; 4096];
        ws.write_all(&payload).await.unwrap();
        ws.flush().await.unwrap();
        ws.shutdown().await.unwrap();

        let raw_frames = server_task.await.unwrap();
        // Verify masked Pong (0x8A) was sent and client payload frames arrived intact
        assert!(raw_frames.windows(2).any(|w| w[0] == 0x8A && (w[1] & 0x80) != 0));
        assert!(raw_frames.len() >= 4096);
    }

    #[tokio::test]
    async fn ws_early_data_defers_upgrade_splits_overflow_and_supports_path_append() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client_io, mut server_io) = tokio::io::duplex(2048);

        let server = tokio::spawn(async move {
            let mut req = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                let n = server_io.read(&mut tmp).await.unwrap();
                req.extend_from_slice(&tmp[..n]);
                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req_s = String::from_utf8_lossy(&req);
            // Empty early-data header name appends base64url(first 8 bytes) directly to path!
            let expected_ed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"01234567");
            assert!(
                req_s.starts_with(&format!("GET /ws/{expected_ed} HTTP/1.1\r\n")),
                "unexpected request line: {req_s}"
            );
            server_io
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                .await
                .unwrap();
            // Send unmasked reply "OK"
            server_io.write_all(&[0x82, 0x02, b'O', b'K']).await.unwrap();
            server_io.flush().await.unwrap();
            // Read overflow WS frame ("89AB")
            let n = server_io.read(&mut tmp).await.unwrap();
            assert!(n >= 6);
            assert_eq!(tmp[0], 0x82);
            assert_eq!(tmp[1] & 0x7f, 4);
        });

        let mut ed_ws = WsEarlyDataStream::new(
            Box::new(client_io),
            "cfyes.example.com".into(),
            "/ws/".into(),
            HashMap::new(),
            String::new(), // empty header name -> path-append
            8,
            Some("safari".into()),
        );
        // Write 12 bytes -> 8 bytes in early-data path + 4 bytes ("89AB") in overflow WS frame
        ed_ws.write_all(b"0123456789AB").await.unwrap();
        ed_ws.flush().await.unwrap();
        let mut resp = [0u8; 2];
        ed_ws.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"OK");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn v2ray_http_upgrade_passes_raw_unframed_stream_after_101() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client_io, mut server_io) = tokio::io::duplex(1024);

        let server = tokio::spawn(async move {
            let mut req = Vec::new();
            let mut tmp = [0u8; 256];
            loop {
                let n = server_io.read(&mut tmp).await.unwrap();
                req.extend_from_slice(&tmp[..n]);
                if req.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req_s = String::from_utf8_lossy(&req);
            assert!(req_s.contains("Upgrade: websocket\r\n"));
            assert!(!req_s.contains("Sec-WebSocket-Key"));
            server_io
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nRAW-PONG")
                .await
                .unwrap();
            let mut got = [0u8; 8];
            server_io.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"RAW-PING");
        });

        let mut hu = HttpUpgradeStream::connect(
            Box::new(client_io),
            "edge.example.com",
            "/hu",
            &HashMap::new(),
            Some("chrome"),
        )
        .await
        .unwrap();
        hu.write_all(b"RAW-PING").await.unwrap();
        hu.flush().await.unwrap();
        let mut out = [0u8; 8];
        hu.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"RAW-PONG");
        server.await.unwrap();
    }

    #[test]
    fn ws_effective_tls_sni_falls_back_to_ws_host() {
        let node = Node {
            kind: "vless".into(),
            server: "cfyes.example.com".into(),
            port: 443,
            tls: true,
            network: Some("ws".into()),
            ws_host: Some("origin.example.com".into()),
            ..Default::default()
        };
        assert_eq!(node.effective_tls_sni(), "origin.example.com");
    }
}
