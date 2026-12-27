//! Pure-Rust ShadowTLS v1 / v2 / v3 client transport (mirrors Mihomo `transport/shadowtls`).

use crate::reality::connect_shadowtls_v3_handshake;
use crate::transport::BoxStream;
use bytes::{Buf, BytesMut};
use hmac::{Hmac, Mac};
use rustls::pki_types::ServerName;
use sha1::Sha1;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsConnector;

const TLS_RECORD_ALERT: u8 = 0x15;
const TLS_RECORD_APP_DATA: u8 = 0x17;
const MAX_STLS_PAYLOAD: usize = 16384;

/// Tees every server byte received during TLS handshake into HMAC-SHA1(password) (ShadowTLS v2).
struct HashReadStream {
    inner: BoxStream,
    hmac: Hmac<Sha1>,
}

impl HashReadStream {
    fn new(inner: BoxStream, password: &str) -> io::Result<Self> {
        let hmac = Hmac::<Sha1>::new_from_slice(password.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid ShadowTLS key"))?;
        Ok(Self { inner, hmac })
    }

    fn into_parts(self) -> (BoxStream, [u8; 8]) {
        let digest = self.hmac.finalize().into_bytes();
        let mut tag = [0u8; 8];
        tag.copy_from_slice(&digest[..8]);
        (self.inner, tag)
    }
}

impl AsyncRead for HashReadStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let filled = buf.filled();
                if filled.len() > before {
                    self.hmac.update(&filled[before..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for HashReadStream {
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

/// ShadowTLS v2 framed stream: prefixes first write with 8-byte handshake HMAC-SHA1,
/// then frames all traffic inside TLS 1.2 ApplicationData (`0x17 0x03 0x03 len`) records.
struct ShadowTlsV2Stream {
    inner: BoxStream,
    first_tag: Option<[u8; 8]>,
    read_raw: BytesMut,
    read_plain: BytesMut,
    write_buf: BytesMut,
    write_pending_user: usize,
}

impl ShadowTlsV2Stream {
    fn new(inner: BoxStream, tag: [u8; 8]) -> Self {
        Self {
            inner,
            first_tag: Some(tag),
            read_raw: BytesMut::with_capacity(4096),
            read_plain: BytesMut::with_capacity(4096),
            write_buf: BytesMut::with_capacity(4096),
            write_pending_user: 0,
        }
    }

    fn drain_records(&mut self) -> io::Result<()> {
        while self.read_raw.len() >= 5 {
            let rtype = self.read_raw[0];
            let rlen = u16::from_be_bytes([self.read_raw[3], self.read_raw[4]]) as usize;
            if self.read_raw.len() < 5 + rlen {
                break;
            }
            self.read_raw.advance(5);
            let payload = self.read_raw.split_to(rlen);
            if rtype == TLS_RECORD_APP_DATA {
                self.read_plain.extend_from_slice(&payload);
            } else if rtype == TLS_RECORD_ALERT {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "ShadowTLS v2 remote alert",
                ));
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("ShadowTLS v2 unexpected record type 0x{rtype:02x}"),
                ));
            }
        }
        Ok(())
    }
}

impl AsyncRead for ShadowTlsV2Stream {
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

impl AsyncWrite for ShadowTlsV2Stream {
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
                        "ShadowTLS v2 write zero",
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
        let max_chunk = if me.first_tag.is_some() {
            MAX_STLS_PAYLOAD - 8
        } else {
            MAX_STLS_PAYLOAD
        };
        let take = buf.len().min(max_chunk);
        let tag_opt = me.first_tag.take();
        let rec_len = take + if tag_opt.is_some() { 8 } else { 0 };
        me.write_buf
            .extend_from_slice(&[TLS_RECORD_APP_DATA, 0x03, 0x03]);
        me.write_buf.extend_from_slice(&(rec_len as u16).to_be_bytes());
        if let Some(tag) = tag_opt {
            me.write_buf.extend_from_slice(&tag);
        }
        me.write_buf.extend_from_slice(&buf[..take]);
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
                        "ShadowTLS v2 write zero",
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
                        "ShadowTLS v2 flush zero",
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

/// ShadowTLS v3 verified ApplicationData stream (`0x17 0x03 0x03 len(2) hmac4(4) payload`).
pub struct ShadowTlsV3Stream {
    inner: BoxStream,
    hmac_add: Hmac<Sha1>,
    hmac_verify: Hmac<Sha1>,
    hmac_ignore: Option<Hmac<Sha1>>,
    read_raw: BytesMut,
    read_plain: BytesMut,
    write_buf: BytesMut,
    write_pending_user: usize,
}

impl ShadowTlsV3Stream {
    fn new(
        inner: BoxStream,
        password: &str,
        server_random: &[u8; 32],
        read_hmac: Hmac<Sha1>,
    ) -> io::Result<Self> {
        let mut hmac_add = Hmac::<Sha1>::new_from_slice(password.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid ShadowTLS key"))?;
        hmac_add.update(server_random);
        hmac_add.update(b"C");

        let mut hmac_verify = Hmac::<Sha1>::new_from_slice(password.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid ShadowTLS key"))?;
        hmac_verify.update(server_random);
        hmac_verify.update(b"S");

        Ok(Self {
            inner,
            hmac_add,
            hmac_verify,
            hmac_ignore: Some(read_hmac),
            read_raw: BytesMut::with_capacity(4096),
            read_plain: BytesMut::with_capacity(4096),
            write_buf: BytesMut::with_capacity(4096),
            write_pending_user: 0,
        })
    }

    fn verify_record(tag: &[u8], payload: &[u8], h: &mut Hmac<Sha1>, update_tag: bool) -> bool {
        let mut trial = h.clone();
        trial.update(payload);
        let digest = trial.finalize().into_bytes();
        if digest[..4] != tag[..4] {
            return false;
        }
        h.update(payload);
        if update_tag {
            h.update(&tag[..4]);
        }
        true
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
            match rtype {
                TLS_RECORD_ALERT => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "ShadowTLS v3 remote alert",
                    ));
                }
                TLS_RECORD_APP_DATA => {
                    if body.len() < 4 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ShadowTLS v3 short record",
                        ));
                    }
                    let tag = &body[..4];
                    let payload = &body[4..];
                    if let Some(ref mut ig) = self.hmac_ignore {
                        if Self::verify_record(tag, payload, ig, false) {
                            // Post-handshake server record (e.g. NewSessionTicket) from handshake peer
                            continue;
                        }
                        self.hmac_ignore = None;
                    }
                    if !Self::verify_record(tag, payload, &mut self.hmac_verify, true) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "ShadowTLS v3 data HMAC verification failed",
                        ));
                    }
                    self.read_plain.extend_from_slice(payload);
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("ShadowTLS v3 unexpected record type 0x{rtype:02x}"),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl AsyncRead for ShadowTlsV3Stream {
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

impl AsyncWrite for ShadowTlsV3Stream {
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
                        "ShadowTLS v3 write zero",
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
        let take = buf.len().min(MAX_STLS_PAYLOAD);
        let payload = &buf[..take];
        me.hmac_add.update(payload);
        let tag = me.hmac_add.clone().finalize().into_bytes();
        me.hmac_add.update(&tag[..4]);

        me.write_buf
            .extend_from_slice(&[TLS_RECORD_APP_DATA, 0x03, 0x03]);
        me.write_buf
            .extend_from_slice(&((4 + take) as u16).to_be_bytes());
        me.write_buf.extend_from_slice(&tag[..4]);
        me.write_buf.extend_from_slice(payload);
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
                        "ShadowTLS v3 write zero",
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
                        "ShadowTLS v3 flush zero",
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

/// Connect ShadowTLS v1 / v2 / v3 over a raw TCP stream.
pub async fn connect_shadow_tls(
    stream: BoxStream,
    sni: &str,
    password: &str,
    version: u8,
    alpn: &[String],
    client_fp: Option<&str>,
    pinned_sha256: Option<&str>,
    skip_verify: bool,
) -> io::Result<BoxStream> {
    let eff_alpn: Vec<String> = if alpn.is_empty() {
        vec!["h2".to_string(), "http/1.1".to_string()]
    } else {
        alpn.to_vec()
    };
    match version {
        1 => {
            let cfg = crate::tls::build_tls_config(&eff_alpn, pinned_sha256, skip_verify)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let server_name = ServerName::try_from(sni.to_string())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS SNI"))?;
            let tls_stream = TlsConnector::from(cfg).connect(server_name, stream).await?;
            let (raw, _) = tls_stream.into_inner();
            Ok(raw)
        }
        2 => {
            let hash_stream = HashReadStream::new(stream, password)?;
            let cfg = crate::tls::build_tls_config(&eff_alpn, pinned_sha256, skip_verify)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let server_name = ServerName::try_from(sni.to_string())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS SNI"))?;
            let tls_stream = TlsConnector::from(cfg)
                .connect(server_name, hash_stream)
                .await?;
            let (hs, _) = tls_stream.into_inner();
            let (raw, tag) = hs.into_parts();
            Ok(Box::new(ShadowTlsV2Stream::new(raw, tag)))
        }
        3 | 0 => {
            let hs = connect_shadowtls_v3_handshake(
                stream,
                sni,
                &eff_alpn,
                client_fp,
                password,
                pinned_sha256,
                skip_verify,
            )
            .await?;
            let stls = ShadowTlsV3Stream::new(
                hs.raw_stream,
                password,
                &hs.server_random,
                hs.read_hmac,
            )?;
            Ok(Box::new(stls))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("不支持的 ShadowTLS 版本: {other}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn shadowtls_v3_verified_stream_roundtrip_and_post_handshake_ignore() {
        let pw = "stls-v3-secret";
        let srv_rand = [0x42u8; 32];
        let (c_io, mut s_io) = tokio::io::duplex(4096);

        let mut read_hmac_c = Hmac::<Sha1>::new_from_slice(pw.as_bytes()).unwrap();
        read_hmac_c.update(&srv_rand);
        let mut read_hmac_s = read_hmac_c.clone();

        let mut client = ShadowTlsV3Stream::new(Box::new(c_io), pw, &srv_rand, read_hmac_c).unwrap();

        let server = tokio::spawn(async move {
            // Read client record and verify with HMAC-SHA1(pw, srv_rand || "C")
            let mut h_verify = Hmac::<Sha1>::new_from_slice(pw.as_bytes()).unwrap();
            h_verify.update(&srv_rand);
            h_verify.update(b"C");
            let mut hdr = [0u8; 5];
            s_io.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], TLS_RECORD_APP_DATA);
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; rlen];
            s_io.read_exact(&mut body).await.unwrap();
            h_verify.update(&body[4..]);
            let exp = h_verify.clone().finalize().into_bytes();
            assert_eq!(&body[..4], &exp[..4]);
            assert_eq!(&body[4..], b"hello shadowtls v3");

            // 1. Send a simulated post-handshake NewSessionTicket record signed by read_hmac_s (must be skipped!)
            let nst = b"fake-nst-payload";
            read_hmac_s.update(nst);
            let nst_tag = read_hmac_s.clone().finalize().into_bytes();
            let mut nst_rec = vec![TLS_RECORD_APP_DATA, 0x03, 0x03];
            nst_rec.extend_from_slice(&((4 + nst.len()) as u16).to_be_bytes());
            nst_rec.extend_from_slice(&nst_tag[..4]);
            nst_rec.extend_from_slice(nst);
            s_io.write_all(&nst_rec).await.unwrap();

            // 2. Send real server payload signed by HMAC-SHA1(pw, srv_rand || "S")
            let mut h_add = Hmac::<Sha1>::new_from_slice(pw.as_bytes()).unwrap();
            h_add.update(&srv_rand);
            h_add.update(b"S");
            let resp = b"world-ok";
            h_add.update(resp);
            let rtag = h_add.clone().finalize().into_bytes();
            h_add.update(&rtag[..4]);
            let mut rec = vec![TLS_RECORD_APP_DATA, 0x03, 0x03];
            rec.extend_from_slice(&((4 + resp.len()) as u16).to_be_bytes());
            rec.extend_from_slice(&rtag[..4]);
            rec.extend_from_slice(resp);
            s_io.write_all(&rec).await.unwrap();
            s_io.flush().await.unwrap();
        });

        client.write_all(b"hello shadowtls v3").await.unwrap();
        client.flush().await.unwrap();
        let mut out = [0u8; 8];
        client.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"world-ok");
        server.await.unwrap();
    }

    #[test]
    fn shadowtls_v3_client_hello_session_id_hmac() {
        let mut ch = vec![0x01u8; 128];
        crate::reality::seal_shadowtls_v3_session_id(&mut ch, "my-pass").unwrap();
        // Verify server-side check (zero ch[67..71], compute HMAC-SHA1, compare first 4 bytes)
        let tag = [ch[67], ch[68], ch[69], ch[70]];
        ch[67..71].fill(0);
        let mut mac = Hmac::<Sha1>::new_from_slice(b"my-pass").unwrap();
        mac.update(&ch);
        assert_eq!(&mac.finalize().into_bytes()[..4], &tag);
    }
}
