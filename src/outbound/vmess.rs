use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::TargetAddr;
use crate::transport::{apply_transport, BoxStream};
use aes::cipher::{BlockEncrypt, KeyInit as AesKeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::Aes128Gcm;
use bytes::{Buf, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha2::Sha256;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const KDF_SALT_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_HEADER_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_SALT_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_HEADER_IV: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";

/// Recursive HMAC-SHA256 KDF defined by VMess AEAD spec.
fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn nested_hmac(inner_key: &[u8], depth: &[&[u8]], data: &[u8]) -> [u8; 32] {
        if depth.is_empty() {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(inner_key).unwrap();
            mac.update(data);
            return mac.finalize().into_bytes().into();
        }
        // Standard recursive HMAC construction: H_k(m) = H((k^opad) || H((k^ipad) || m))
        let k = depth[depth.len() - 1];
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        let k_bytes = if k.len() > 64 {
            let mut h = Sha256::new();
            h.update(k);
            h.finalize().to_vec()
        } else {
            k.to_vec()
        };
        for (i, &b) in k_bytes.iter().enumerate() {
            ipad[i] ^= b;
            opad[i] ^= b;
        }
        let mut inner_data = Vec::with_capacity(64 + data.len());
        inner_data.extend_from_slice(&ipad);
        inner_data.extend_from_slice(data);
        let inner_out = nested_hmac(inner_key, &depth[..depth.len() - 1], &inner_data);
        let mut outer_data = Vec::with_capacity(64 + 32);
        outer_data.extend_from_slice(&opad);
        outer_data.extend_from_slice(&inner_out);
        nested_hmac(inner_key, &depth[..depth.len() - 1], &outer_data)
    }
    nested_hmac(b"VMess AEAD KDF", path, key)
}

fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&vmess_kdf(key, path)[..16]);
    out
}

fn kdf12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let mut out = [0u8; 12];
    out.copy_from_slice(&vmess_kdf(key, path)[..12]);
    out
}

fn sha256_16(data: &[u8]) -> [u8; 16] {
    let h = Sha256::digest(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h[..16]);
    out
}

fn chacha_key_from_16(k16: &[u8; 16]) -> [u8; 32] {
    let h1 = Md5::digest(k16);
    let h2 = Md5::digest(&h1);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&h1);
    out[16..].copy_from_slice(&h2);
    out
}

#[derive(Clone, Copy)]
enum SecMode {
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
}

impl SecMode {
    fn from_cipher(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "chacha20-poly1305" => Self::ChaCha20Poly1305,
            "none" | "zero" => Self::None,
            _ => Self::Aes128Gcm, // "auto", "aes-128-gcm"
        }
    }
    fn code(&self) -> u8 {
        match self {
            Self::Aes128Gcm => 3,
            Self::ChaCha20Poly1305 => 4,
            Self::None => 5,
        }
    }
}

pub struct VmessOutbound {
    node: Node,
    ctx: DialContext,
    cmd_key: [u8; 16],
    sec: SecMode,
}

impl VmessOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Result<Self, String> {
        let uid_str = node.uuid.as_deref().unwrap_or("");
        let parsed = uuid::Uuid::parse_str(uid_str).map_err(|_| "VMess UUID 格式无效".to_string())?;
        let mut md5 = Md5::new();
        md5.update(parsed.as_bytes());
        md5.update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let cmd_key: [u8; 16] = md5.finalize().into();
        let sec = SecMode::from_cipher(node.cipher.as_deref().unwrap_or("auto"));
        Ok(Self {
            node,
            ctx,
            cmd_key,
            sec,
        })
    }
}

impl Outbound for VmessOutbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "vmess"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let base = self.ctx.dial_server(&self.node.server, self.node.port).await?;
            let mut stream = apply_transport(
                base,
                &self.node,
                self.ctx.pinned_sha256.as_deref(),
                self.ctx.skip_verify,
            )
            .await?;

            let (pkt, req_key, req_iv, resp_v) = {
                let mut rng = rand::thread_rng();
                let mut req_iv = [0u8; 16];
                let mut req_key = [0u8; 16];
                rng.fill_bytes(&mut req_iv);
                rng.fill_bytes(&mut req_key);
                let resp_v: u8 = rng.next_u32() as u8;
                let pad_len: u8 = (rng.next_u32() & 0x0f) as u8;

                // Build VMess request header plaintext
                let mut hdr = Vec::with_capacity(128);
                hdr.push(1); // version
                hdr.extend_from_slice(&req_iv);
                hdr.extend_from_slice(&req_key);
                hdr.push(resp_v);
                hdr.push(0x01); // option: standard chunk stream
                hdr.push((pad_len << 4) | self.sec.code());
                hdr.push(0); // reserved
                hdr.push(1); // cmd = TCP
                hdr.extend_from_slice(&target.port().to_be_bytes());
                match target {
                    TargetAddr::Ip(SocketAddr::V4(v4)) => {
                        hdr.push(1);
                        hdr.extend_from_slice(&v4.ip().octets());
                    }
                    TargetAddr::Domain(host, _) => {
                        hdr.push(2);
                        let b = host.as_bytes();
                        let l = b.len().min(255);
                        hdr.push(l as u8);
                        hdr.extend_from_slice(&b[..l]);
                    }
                    TargetAddr::Ip(SocketAddr::V6(v6)) => {
                        hdr.push(3);
                        hdr.extend_from_slice(&v6.ip().octets());
                    }
                }
                if pad_len > 0 {
                    let mut pad = vec![0u8; pad_len as usize];
                    rng.fill_bytes(&mut pad);
                    hdr.extend_from_slice(&pad);
                }
                // FNV1a-32 checksum
                let mut fnv_hash: u32 = 0x811c_9dc5;
                for &b in &hdr {
                    fnv_hash ^= b as u32;
                    fnv_hash = fnv_hash.wrapping_mul(0x0100_0193);
                }
                hdr.extend_from_slice(&fnv_hash.to_be_bytes());

                // 1. AuthID = AES-128-ECB(kdf16(cmd_key, AUTH_ID), timestamp(8) || rand(4) || crc32(4))
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let mut auth_plain = [0u8; 16];
                auth_plain[0..8].copy_from_slice(&ts.to_be_bytes());
                rng.fill_bytes(&mut auth_plain[8..12]);
                let crc = crc32fast::hash(&auth_plain[0..12]);
                auth_plain[12..16].copy_from_slice(&crc.to_be_bytes());
                let auth_key = kdf16(&self.cmd_key, &[KDF_SALT_AUTH_ID]);
                let aes_ecb = Aes128::new_from_slice(&auth_key).unwrap();
                let mut auth_id = aes::Block::from(auth_plain);
                aes_ecb.encrypt_block(&mut auth_id);
                let auth_id_bytes: [u8; 16] = auth_id.into();

                // 2. Connection nonce (8 bytes)
                let mut conn_nonce = [0u8; 8];
                rng.fill_bytes(&mut conn_nonce);

                // 3. Encrypted header length (2 + 16 tag)
                let len_key = kdf16(
                    &self.cmd_key,
                    &[KDF_SALT_HEADER_LEN_KEY, &auth_id_bytes, &conn_nonce],
                );
                let len_iv = kdf12(
                    &self.cmd_key,
                    &[KDF_SALT_HEADER_LEN_IV, &auth_id_bytes, &conn_nonce],
                );
                let len_be = (hdr.len() as u16).to_be_bytes();
                let enc_len = Aes128Gcm::new_from_slice(&len_key)
                    .unwrap()
                    .encrypt(
                        (&len_iv).into(),
                        Payload {
                            msg: &len_be,
                            aad: &auth_id_bytes,
                        },
                    )
                    .unwrap();

                // 4. Encrypted header payload
                let hdr_key = kdf16(
                    &self.cmd_key,
                    &[KDF_SALT_HEADER_KEY, &auth_id_bytes, &conn_nonce],
                );
                let hdr_iv = kdf12(
                    &self.cmd_key,
                    &[KDF_SALT_HEADER_IV, &auth_id_bytes, &conn_nonce],
                );
                let enc_hdr = Aes128Gcm::new_from_slice(&hdr_key)
                    .unwrap()
                    .encrypt(
                        (&hdr_iv).into(),
                        Payload {
                            msg: &hdr,
                            aad: &auth_id_bytes,
                        },
                    )
                    .unwrap();

                let mut pkt = Vec::with_capacity(16 + enc_len.len() + 8 + enc_hdr.len());
                pkt.extend_from_slice(&auth_id_bytes);
                pkt.extend_from_slice(&enc_len);
                pkt.extend_from_slice(&conn_nonce);
                pkt.extend_from_slice(&enc_hdr);
                (pkt, req_key, req_iv, resp_v)
            };
            stream.write_all(&pkt).await?;
            stream.flush().await?;

            let resp_key = sha256_16(&req_key);
            let resp_iv = sha256_16(&req_iv);

            Ok(Box::new(VmessAeadStream {
                inner: stream,
                sec: self.sec,
                req_key,
                req_iv,
                resp_key,
                resp_iv,
                resp_v,
                enc_count: 0,
                dec_count: 0,
                resp_hdr_done: false,
                read_raw: BytesMut::with_capacity(4096),
                read_plain: BytesMut::new(),
                write_pending: BytesMut::new(),
            }) as BoxStream)
        })
    }
}

struct VmessAeadStream {
    inner: BoxStream,
    sec: SecMode,
    req_key: [u8; 16],
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_v: u8,
    enc_count: u16,
    dec_count: u16,
    resp_hdr_done: bool,
    read_raw: BytesMut,
    read_plain: BytesMut,
    write_pending: BytesMut,
}

impl VmessAeadStream {
    fn seal_chunk(&mut self, plain: &[u8]) -> Vec<u8> {
        let count = self.enc_count;
        self.enc_count = self.enc_count.wrapping_add(1);
        match self.sec {
            SecMode::None => {
                let mut out = Vec::with_capacity(2 + plain.len());
                out.extend_from_slice(&(plain.len() as u16).to_be_bytes());
                out.extend_from_slice(plain);
                out
            }
            SecMode::Aes128Gcm => {
                let mut nonce = [0u8; 12];
                nonce[0..2].copy_from_slice(&count.to_be_bytes());
                nonce[2..12].copy_from_slice(&self.req_iv[2..12]);
                let ct = Aes128Gcm::new_from_slice(&self.req_key)
                    .unwrap()
                    .encrypt((&nonce).into(), plain)
                    .unwrap();
                let mut out = Vec::with_capacity(2 + ct.len());
                out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
                out.extend_from_slice(&ct);
                out
            }
            SecMode::ChaCha20Poly1305 => {
                let mut nonce = [0u8; 12];
                nonce[0..2].copy_from_slice(&count.to_be_bytes());
                nonce[2..12].copy_from_slice(&self.req_iv[2..12]);
                let k32 = chacha_key_from_16(&self.req_key);
                let ct = ChaCha20Poly1305::new_from_slice(&k32)
                    .unwrap()
                    .encrypt((&nonce).into(), plain)
                    .unwrap();
                let mut out = Vec::with_capacity(2 + ct.len());
                out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
                out.extend_from_slice(&ct);
                out
            }
        }
    }

    fn try_decode(&mut self) -> io::Result<()> {
        if !self.resp_hdr_done {
            if self.read_raw.len() < 18 {
                return Ok(());
            }
            let len_key = kdf16(&self.resp_key, &[KDF_SALT_RESP_LEN_KEY]);
            let len_iv = kdf12(&self.resp_iv, &[KDF_SALT_RESP_LEN_IV]);
            let len_plain = Aes128Gcm::new_from_slice(&len_key)
                .unwrap()
                .decrypt((&len_iv).into(), &self.read_raw[..18])
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "VMess resp len decrypt failed")
                })?;
            let hdr_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
            if self.read_raw.len() < 18 + hdr_len + 16 {
                return Ok(());
            }
            self.read_raw.advance(18);
            let hdr_ct = self.read_raw.split_to(hdr_len + 16);
            let h_key = kdf16(&self.resp_key, &[KDF_SALT_RESP_KEY]);
            let h_iv = kdf12(&self.resp_iv, &[KDF_SALT_RESP_IV]);
            let hdr_plain = Aes128Gcm::new_from_slice(&h_key)
                .unwrap()
                .decrypt((&h_iv).into(), &hdr_ct[..])
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "VMess resp hdr decrypt failed")
                })?;
            if hdr_plain.is_empty() || hdr_plain[0] != self.resp_v {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "VMess resp V mismatch",
                ));
            }
            self.resp_hdr_done = true;
        }

        loop {
            if self.read_raw.len() < 2 {
                return Ok(());
            }
            let chunk_len = u16::from_be_bytes([self.read_raw[0], self.read_raw[1]]) as usize;
            if chunk_len == 0 {
                self.read_raw.advance(2);
                continue;
            }
            if self.read_raw.len() < 2 + chunk_len {
                return Ok(());
            }
            self.read_raw.advance(2);
            let ct = self.read_raw.split_to(chunk_len);
            let count = self.dec_count;
            self.dec_count = self.dec_count.wrapping_add(1);
            match self.sec {
                SecMode::None => self.read_plain.extend_from_slice(&ct),
                SecMode::Aes128Gcm => {
                    if ct.len() == 16 {
                        // EOF marker chunk
                        return Ok(());
                    }
                    let mut nonce = [0u8; 12];
                    nonce[0..2].copy_from_slice(&count.to_be_bytes());
                    nonce[2..12].copy_from_slice(&self.resp_iv[2..12]);
                    let plain = Aes128Gcm::new_from_slice(&self.resp_key)
                        .unwrap()
                        .decrypt((&nonce).into(), &ct[..])
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "VMess chunk decrypt failed")
                        })?;
                    self.read_plain.extend_from_slice(&plain);
                }
                SecMode::ChaCha20Poly1305 => {
                    if ct.len() == 16 {
                        return Ok(());
                    }
                    let mut nonce = [0u8; 12];
                    nonce[0..2].copy_from_slice(&count.to_be_bytes());
                    nonce[2..12].copy_from_slice(&self.resp_iv[2..12]);
                    let k32 = chacha_key_from_16(&self.resp_key);
                    let plain = ChaCha20Poly1305::new_from_slice(&k32)
                        .unwrap()
                        .decrypt((&nonce).into(), &ct[..])
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "VMess chunk decrypt failed")
                        })?;
                    self.read_plain.extend_from_slice(&plain);
                }
            }
        }
    }
}

impl AsyncRead for VmessAeadStream {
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
                    if let Err(e) = self.try_decode() {
                        return Poll::Ready(Err(e));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for VmessAeadStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        while !self.write_pending.is_empty() {
            let data = self.write_pending.clone();
            match Pin::new(&mut self.inner).poll_write(cx, &data) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.write_pending.advance(n),
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(16000)];
        let sealed = self.seal_chunk(chunk);
        self.write_pending.extend_from_slice(&sealed);
        while !self.write_pending.is_empty() {
            let data = self.write_pending.clone();
            match Pin::new(&mut self.inner).poll_write(cx, &data) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.write_pending.advance(n),
            }
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_pending.is_empty() {
            let data = self.write_pending.clone();
            match Pin::new(&mut self.inner).poll_write(cx, &data) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess flush zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.write_pending.advance(n),
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
