use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::TargetAddr;
use crate::transport::{wrap_tls, BoxStream, ObfsHttpStream, ObfsTlsStream, WsStream};
use aes::cipher::BlockEncrypt;
use aes::{Aes128, Aes256};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use base64::Engine;
use bytes::{Buf, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use md5::{Digest, Md5};
use rand::RngCore;
use sha1::Sha1;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

#[derive(Clone, Copy)]
enum CipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Ss2022Aes128Gcm,
    Ss2022Aes256Gcm,
    Ss2022ChaCha20Poly1305,
    Aes128Cfb,
    Aes256Cfb,
    PlainNone,
}

impl CipherKind {
    fn from_name(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" | "aead_aes_256_gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "aead_chacha20_poly1305" => Ok(Self::ChaCha20Poly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Ss2022Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Ss2022Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Ss2022ChaCha20Poly1305),
            "aes-128-cfb" => Ok(Self::Aes128Cfb),
            "aes-256-cfb" => Ok(Self::Aes256Cfb),
            "none" | "plain" => Ok(Self::PlainNone),
            other => Err(format!("不支持的 Shadowsocks 加密方式: {other}")),
        }
    }

    fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm | Self::Aes128Cfb => 16,
            Self::PlainNone => 0,
            _ => 32,
        }
    }

    fn salt_len(&self) -> usize {
        match self {
            Self::Aes128Cfb | Self::Aes256Cfb => 16,
            _ => self.key_len(),
        }
    }

    fn is_2022(&self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022ChaCha20Poly1305
        )
    }

    fn is_cfb(&self) -> bool {
        matches!(self, Self::Aes128Cfb | Self::Aes256Cfb)
    }
}

enum AesBlock {
    Aes128(Aes128),
    Aes256(Aes256),
}

impl AesBlock {
    fn new(kind: CipherKind, key: &[u8]) -> Self {
        match kind {
            CipherKind::Aes128Cfb => Self::Aes128(Aes128::new_from_slice(key).unwrap()),
            _ => Self::Aes256(Aes256::new_from_slice(key).unwrap()),
        }
    }

    fn encrypt_block_bytes(&self, state: &[u8; 16]) -> [u8; 16] {
        let mut blk = aes::Block::from(*state);
        match self {
            Self::Aes128(c) => c.encrypt_block(&mut blk),
            Self::Aes256(c) => c.encrypt_block(&mut blk),
        }
        blk.into()
    }
}

/// Byte-accurate NIST SP 800-38A AES-CFB-128 stream state (works across arbitrary chunk sizes).
struct Cfb128State {
    cipher: AesBlock,
    iv: [u8; 16],
    ks: [u8; 16],
    pos: usize,
}

impl Cfb128State {
    fn new(kind: CipherKind, key: &[u8], iv: &[u8; 16]) -> Self {
        Self {
            cipher: AesBlock::new(kind, key),
            iv: *iv,
            ks: [0u8; 16],
            pos: 16,
        }
    }

    fn encrypt(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            if self.pos == 16 {
                self.ks = self.cipher.encrypt_block_bytes(&self.iv);
                self.pos = 0;
            }
            let c = *b ^ self.ks[self.pos];
            self.iv[self.pos] = c;
            *b = c;
            self.pos += 1;
        }
    }

    fn decrypt(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            if self.pos == 16 {
                self.ks = self.cipher.encrypt_block_bytes(&self.iv);
                self.pos = 0;
            }
            let c = *b;
            let p = c ^ self.ks[self.pos];
            self.iv[self.pos] = c;
            *b = p;
            self.pos += 1;
        }
    }
}

type CfbEnc = Cfb128State;
type CfbDec = Cfb128State;

struct SsCfbStream {
    inner: BoxStream,
    kind: CipherKind,
    key: Vec<u8>,
    enc: CfbEnc,
    dec: Option<CfbDec>,
    iv_buf: BytesMut,
    write_buf: BytesMut,
    write_pending: usize,
}

impl AsyncRead for SsCfbStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if let Some(ref mut dec) = me.dec {
                if !me.iv_buf.is_empty() {
                    let n = me.iv_buf.len().min(buf.remaining());
                    let mut chunk = me.iv_buf.split_to(n);
                    dec.decrypt(&mut chunk);
                    buf.put_slice(&chunk);
                    return Poll::Ready(Ok(()));
                }
                let before = buf.filled().len();
                match Pin::new(&mut me.inner).poll_read(cx, buf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let filled = buf.filled_mut();
                        if filled.len() > before {
                            dec.decrypt(&mut filled[before..]);
                        }
                        return Poll::Ready(Ok(()));
                    }
                }
            }
            let mut tmp = [0u8; 64];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut me.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    me.iv_buf.extend_from_slice(filled);
                    if me.iv_buf.len() >= 16 {
                        let mut iv = [0u8; 16];
                        iv.copy_from_slice(&me.iv_buf.split_to(16));
                        me.dec = Some(CfbDec::new(me.kind, &me.key, &iv));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SsCfbStream {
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
                    me.write_pending = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SS CFB write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.write_buf.advance(n),
            }
        }
        if me.write_pending > 0 {
            let done = me.write_pending;
            me.write_pending = 0;
            return Poll::Ready(Ok(done));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(16384);
        let mut ct = buf[..take].to_vec();
        me.enc.encrypt(&mut ct);
        me.write_buf.extend_from_slice(&ct);
        me.write_pending = take;
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    me.write_buf.clear();
                    me.write_pending = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SS CFB write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => me.write_buf.advance(n),
            }
        }
        me.write_pending = 0;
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
                        "SS CFB flush zero",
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

enum AeadBox {
    Aes128(Aes128Gcm),
    Aes256(Aes256Gcm),
    ChaCha(ChaCha20Poly1305),
}

impl AeadBox {
    fn new(kind: CipherKind, key: &[u8]) -> Self {
        match kind {
            CipherKind::Aes128Gcm | CipherKind::Ss2022Aes128Gcm => {
                Self::Aes128(Aes128Gcm::new_from_slice(key).unwrap())
            }
            CipherKind::Aes256Gcm | CipherKind::Ss2022Aes256Gcm => {
                Self::Aes256(Aes256Gcm::new_from_slice(key).unwrap())
            }
            CipherKind::ChaCha20Poly1305 | CipherKind::Ss2022ChaCha20Poly1305 => {
                Self::ChaCha(ChaCha20Poly1305::new_from_slice(key).unwrap())
            }
            _ => unreachable!("non-AEAD cipher passed to AeadBox"),
        }
    }

    fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes128(c) => c.encrypt(nonce.into(), plain).unwrap(),
            Self::Aes256(c) => c.encrypt(nonce.into(), plain).unwrap(),
            Self::ChaCha(c) => c.encrypt(nonce.into(), plain).unwrap(),
        }
    }

    fn open(&self, nonce: &[u8; 12], ct: &[u8]) -> io::Result<Vec<u8>> {
        let res = match self {
            Self::Aes128(c) => c.decrypt(nonce.into(), ct),
            Self::Aes256(c) => c.decrypt(nonce.into(), ct),
            Self::ChaCha(c) => c.decrypt(nonce.into(), ct),
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS AEAD decrypt failed"))
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < key_len {
        let mut md5 = Md5::new();
        md5.update(&prev);
        md5.update(password);
        prev = md5.finalize().to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    key
}

fn derive_subkey(kind: CipherKind, master: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; kind.key_len()];
    if kind.is_2022() {
        let mut material = Vec::with_capacity(master.len() + salt.len());
        material.extend_from_slice(master);
        material.extend_from_slice(salt);
        let derived = blake3::derive_key("shadowsocks 2022 session subkey", &material);
        out.copy_from_slice(&derived[..kind.key_len()]);
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), master);
        hk.expand(b"ss-subkey", &mut out).unwrap();
    }
    out
}

fn inc_nonce(n: &mut [u8; 12]) {
    for b in n.iter_mut() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
}

pub struct ShadowsocksOutbound {
    node: Node,
    ctx: DialContext,
    cipher: CipherKind,
    master_key: Vec<u8>,
}

impl ShadowsocksOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Result<Self, String> {
        let cipher_name = node.cipher.as_deref().unwrap_or("aes-256-gcm");
        let cipher = CipherKind::from_name(cipher_name)?;
        let pass = node.password.as_deref().unwrap_or("");
        let master_key = if cipher.is_2022() {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(pass.trim())
                .map_err(|_| "SS-2022 密钥必须是有效 Base64".to_string())?;
            if decoded.len() != cipher.key_len() {
                return Err(format!(
                    "SS-2022 密钥长度应为 {} 字节",
                    cipher.key_len()
                ));
            }
            decoded
        } else {
            evp_bytes_to_key(pass.as_bytes(), cipher.key_len())
        };
        Ok(Self {
            node,
            ctx,
            cipher,
            master_key,
        })
    }
}

impl Outbound for ShadowsocksOutbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "ss"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let mut stream = self.ctx.dial_server(&self.node.server, self.node.port).await?;
            if let Some(stls_pw) = self.node.shadow_tls_password.as_deref().filter(|s| !s.is_empty()) {
                let sni = self
                    .node
                    .shadow_tls_host
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| self.node.sni_or_server());
                stream = crate::shadowtls::connect_shadow_tls(
                    stream,
                    sni,
                    stls_pw,
                    self.node.shadow_tls_version.unwrap_or(3),
                    &self.node.alpn,
                    self.node.client_fingerprint.as_deref(),
                    self.ctx.pinned_sha256.as_deref(),
                    self.ctx.skip_verify,
                )
                .await?;
            } else {
                match self.node.plugin.as_deref() {
                    Some("obfs") => {
                        let host = self
                            .node
                            .plugin_host
                            .clone()
                            .unwrap_or_else(|| self.node.server.clone());
                        if self.node.plugin_mode.as_deref() == Some("tls") {
                            stream = Box::new(ObfsTlsStream::new(stream, host));
                        } else {
                            stream = Box::new(ObfsHttpStream::new(stream, host));
                        }
                    }
                    Some("v2ray-plugin") => {
                        if self.node.plugin_tls {
                            stream = wrap_tls(
                                stream,
                                self.node
                                    .plugin_host
                                    .as_deref()
                                    .unwrap_or(&self.node.server),
                                &["http/1.1".to_string()],
                                self.ctx.pinned_sha256.as_deref(),
                                self.ctx.skip_verify,
                            )
                            .await?;
                        }
                        let host = self
                            .node
                            .plugin_host
                            .as_deref()
                            .unwrap_or(&self.node.server);
                        let path = self.node.plugin_path.as_deref().unwrap_or("/");
                        stream = Box::new(
                            WsStream::connect(stream, host, path, &self.node.headers).await?,
                        );
                    }
                    _ => {}
                }
            }

            let addr_bytes = target.to_socks5_bytes();
            if matches!(self.cipher, CipherKind::PlainNone) {
                stream.write_all(&addr_bytes).await?;
                stream.flush().await?;
                return Ok(stream);
            }
            if self.cipher.is_cfb() {
                let mut iv = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut iv);
                let mut enc = CfbEnc::new(self.cipher, &self.master_key, &iv);
                let mut addr_ct = addr_bytes;
                enc.encrypt(&mut addr_ct);
                let mut first = Vec::with_capacity(16 + addr_ct.len());
                first.extend_from_slice(&iv);
                first.extend_from_slice(&addr_ct);
                stream.write_all(&first).await?;
                stream.flush().await?;
                return Ok(Box::new(SsCfbStream {
                    inner: stream,
                    kind: self.cipher,
                    key: self.master_key.clone(),
                    enc,
                    dec: None,
                    iv_buf: BytesMut::with_capacity(64),
                    write_buf: BytesMut::with_capacity(1024),
                    write_pending: 0,
                }));
            }

            let mut salt = vec![0u8; self.cipher.salt_len()];
            rand::thread_rng().fill_bytes(&mut salt);
            let subkey = derive_subkey(self.cipher, &self.master_key, &salt);
            let enc = AeadBox::new(self.cipher, &subkey);
            let mut enc_nonce = [0u8; 12];

            let mut first_payload = Vec::new();
            first_payload.extend_from_slice(&salt);
            if self.cipher.is_2022() {
                // SS-2022 TCP Request Fixed Header (11 bytes): type(0) + timestamp(8) + var_len(2)
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let mut var_hdr = Vec::with_capacity(addr_bytes.len() + 2);
                var_hdr.extend_from_slice(&addr_bytes);
                var_hdr.extend_from_slice(&0u16.to_be_bytes()); // padding len = 0
                let mut fixed = [0u8; 11];
                fixed[0] = 0; // client stream
                fixed[1..9].copy_from_slice(&ts.to_be_bytes());
                fixed[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());
                let c_fixed = enc.seal(&enc_nonce, &fixed);
                inc_nonce(&mut enc_nonce);
                let c_var = enc.seal(&enc_nonce, &var_hdr);
                inc_nonce(&mut enc_nonce);
                first_payload.extend_from_slice(&c_fixed);
                first_payload.extend_from_slice(&c_var);
            } else {
                // Classic AEAD: length chunk + payload chunk containing target addr
                let len_be = (addr_bytes.len() as u16).to_be_bytes();
                let c_len = enc.seal(&enc_nonce, &len_be);
                inc_nonce(&mut enc_nonce);
                let c_addr = enc.seal(&enc_nonce, &addr_bytes);
                inc_nonce(&mut enc_nonce);
                first_payload.extend_from_slice(&c_len);
                first_payload.extend_from_slice(&c_addr);
            }

            stream.write_all(&first_payload).await?;
            stream.flush().await?;

            Ok(Box::new(SsAeadStream {
                inner: stream,
                kind: self.cipher,
                master_key: self.master_key.clone(),
                req_salt: salt,
                enc,
                enc_nonce,
                dec: None,
                dec_nonce: [0u8; 12],
                dec_2022_hdr_done: !self.cipher.is_2022(),
                read_raw: BytesMut::with_capacity(4096),
                read_plain: BytesMut::new(),
                write_pending: BytesMut::new(),
                expected_chunk_len: None,
            }) as BoxStream)
        })
    }
}

struct SsAeadStream {
    inner: BoxStream,
    kind: CipherKind,
    master_key: Vec<u8>,
    req_salt: Vec<u8>,
    enc: AeadBox,
    enc_nonce: [u8; 12],
    dec: Option<AeadBox>,
    dec_nonce: [u8; 12],
    dec_2022_hdr_done: bool,
    read_raw: BytesMut,
    read_plain: BytesMut,
    write_pending: BytesMut,
    expected_chunk_len: Option<usize>,
}

impl SsAeadStream {
    fn try_decrypt(&mut self) -> io::Result<()> {
        if self.dec.is_none() {
            let slen = self.kind.salt_len();
            if self.read_raw.len() < slen {
                return Ok(());
            }
            let srv_salt = self.read_raw.split_to(slen);
            let subkey = derive_subkey(self.kind, &self.master_key, &srv_salt);
            self.dec = Some(AeadBox::new(self.kind, &subkey));
        }

        if !self.dec_2022_hdr_done {
            // SS-2022 response fixed header: 1 (type) + 8 (ts) + salt_len (req_salt) + 2 (init_len) + 16 (tag)
            let hdr_plain_len = 1 + 8 + self.req_salt.len() + 2;
            let hdr_ct_len = hdr_plain_len + 16;
            if self.read_raw.len() < hdr_ct_len {
                return Ok(());
            }
            let ct = self.read_raw.split_to(hdr_ct_len);
            let plain = self.dec.as_ref().unwrap().open(&self.dec_nonce, &ct)?;
            inc_nonce(&mut self.dec_nonce);
            if plain[0] != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SS-2022 bad resp header type",
                ));
            }
            let init_len =
                u16::from_be_bytes([plain[hdr_plain_len - 2], plain[hdr_plain_len - 1]]) as usize;
            self.dec_2022_hdr_done = true;
            if init_len > 0 {
                self.expected_chunk_len = Some(init_len);
            }
        }

        loop {
            if let Some(clen) = self.expected_chunk_len {
                if self.read_raw.len() < clen + 16 {
                    return Ok(());
                }
                let ct = self.read_raw.split_to(clen + 16);
                let plain = self.dec.as_ref().unwrap().open(&self.dec_nonce, &ct)?;
                inc_nonce(&mut self.dec_nonce);
                self.read_plain.extend_from_slice(&plain);
                self.expected_chunk_len = None;
            } else {
                if self.read_raw.len() < 2 + 16 {
                    return Ok(());
                }
                let ct = self.read_raw.split_to(2 + 16);
                let plain = self.dec.as_ref().unwrap().open(&self.dec_nonce, &ct)?;
                inc_nonce(&mut self.dec_nonce);
                let clen = (u16::from_be_bytes([plain[0], plain[1]]) & 0x3fff) as usize;
                self.expected_chunk_len = Some(clen);
            }
        }
    }
}

impl AsyncRead for SsAeadStream {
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
                    if let Err(e) = self.try_decrypt() {
                        return Poll::Ready(Err(e));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SsAeadStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.write_pending.is_empty() {
            while !self.write_pending.is_empty() {
                let data = self.write_pending.clone();
                match Pin::new(&mut self.inner).poll_write(cx, &data) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "ss write zero",
                        )))
                    }
                    Poll::Ready(Ok(n)) => self.write_pending.advance(n),
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(0x3fff)];
        let len_be = (chunk.len() as u16).to_be_bytes();
        let c_len = self.enc.seal(&self.enc_nonce, &len_be);
        inc_nonce(&mut self.enc_nonce);
        let c_data = self.enc.seal(&self.enc_nonce, chunk);
        inc_nonce(&mut self.enc_nonce);
        self.write_pending.extend_from_slice(&c_len);
        self.write_pending.extend_from_slice(&c_data);
        while !self.write_pending.is_empty() {
            let data = self.write_pending.clone();
            match Pin::new(&mut self.inner).poll_write(cx, &data) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss write zero",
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
                        "ss flush zero",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_cfb128_roundtrip_across_unaligned_chunks() {
        for (kind, key) in [
            (CipherKind::Aes128Cfb, vec![0x11u8; 16]),
            (CipherKind::Aes256Cfb, vec![0x22u8; 32]),
        ] {
            let iv = [0x33u8; 16];
            let mut enc = Cfb128State::new(kind, &key, &iv);
            let mut dec = Cfb128State::new(kind, &key, &iv);
            let msg = b"Shadowsocks AES-CFB-128 arbitrary chunk boundary test 0123456789!";
            let mut ct = msg.to_vec();
            // Encrypt in odd-sized slices (3, 7, rest)
            enc.encrypt(&mut ct[..3]);
            enc.encrypt(&mut ct[3..10]);
            enc.encrypt(&mut ct[10..]);
            assert_ne!(&ct[..], &msg[..]);
            // Decrypt 1 byte at a time
            for b in ct.iter_mut() {
                dec.decrypt(std::slice::from_mut(b));
            }
            assert_eq!(&ct[..], &msg[..]);
        }
    }
}
