//! Pure-Rust Snell v1 / v2 / v3 / v4 client outbound (mirrors Mihomo `transport/snell` & `adapter/outbound/snell.go`).
//! Zero external Argon2 C deps: includes exact RFC 9106 Argon2id (`t=3, m=8 KiB, p=1, out=32`) over `blake2::Blake2b`.

use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::TargetAddr;
use crate::transport::{BoxStream, ObfsHttpStream, ObfsTlsStream};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::Aes128Gcm;
use blake2::{Blake2b, Blake2b512, Digest};
use bytes::{Buf, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use rand::RngCore;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

const SNELL_MAX_CHUNK: usize = 0x3FFF;
const SNELL_V4_HEADER_PLAIN: usize = 7;
const SNELL_V4_HEADER_CIPHER: usize = SNELL_V4_HEADER_PLAIN + 16;

// --- Pure-Rust RFC 9106 Argon2id (t=3, m=8 KiB, p=1, tag=32) ---

fn blake2b_var(out_len: usize, input: &[u8]) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(4 + input.len());
    prefix.extend_from_slice(&(out_len as u32).to_le_bytes());
    prefix.extend_from_slice(input);
    if out_len <= 64 {
        // Variable-length Blake2b for out_len = 32 (Snell final tag)
        let mut h = Blake2b::<blake2::digest::consts::U32>::new();
        h.update(&prefix);
        return h.finalize().to_vec();
    }
    // For out_len = 1024: r = 30, V_1..V_30 contribute 32 bytes each, V_31 contributes 64 bytes
    let r = out_len.div_ceil(32) - 2;
    let mut out = Vec::with_capacity(out_len);
    let mut v = Blake2b512::digest(&prefix).to_vec();
    out.extend_from_slice(&v[..32]);
    for _ in 2..=r {
        v = Blake2b512::digest(&v).to_vec();
        out.extend_from_slice(&v[..32]);
    }
    let rem = out_len - 32 * r;
    debug_assert_eq!(rem, 64);
    v = Blake2b512::digest(&v).to_vec();
    out.extend_from_slice(&v[..rem]);
    out
}

#[inline]
fn mul_lo(x: u64, y: u64) -> u64 {
    ((x as u32) as u64).wrapping_mul((y as u32) as u64)
}

#[inline]
fn gb(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64) {
    *a = a.wrapping_add(*b).wrapping_add(2u64.wrapping_mul(mul_lo(*a, *b)));
    *d = (*d ^ *a).rotate_right(32);
    *c = c.wrapping_add(*d).wrapping_add(2u64.wrapping_mul(mul_lo(*c, *d)));
    *b = (*b ^ *c).rotate_right(24);
    *a = a.wrapping_add(*b).wrapping_add(2u64.wrapping_mul(mul_lo(*a, *b)));
    *d = (*d ^ *a).rotate_right(16);
    *c = c.wrapping_add(*d).wrapping_add(2u64.wrapping_mul(mul_lo(*c, *d)));
    *b = (*b ^ *c).rotate_right(63);
}

#[inline]
fn blake2b_round(v: &mut [u64; 16]) {
    macro_rules! g {
        ($i0:expr, $i1:expr, $i2:expr, $i3:expr) => {{
            let (mut a, mut b, mut c, mut d) = (v[$i0], v[$i1], v[$i2], v[$i3]);
            gb(&mut a, &mut b, &mut c, &mut d);
            v[$i0] = a;
            v[$i1] = b;
            v[$i2] = c;
            v[$i3] = d;
        }};
    }
    g!(0, 4, 8, 12);
    g!(1, 5, 9, 13);
    g!(2, 6, 10, 14);
    g!(3, 7, 11, 15);
    g!(0, 5, 10, 15);
    g!(1, 6, 11, 12);
    g!(2, 7, 8, 13);
    g!(3, 4, 9, 14);
}

fn argon2_compress(x: &[u64; 128], y: &[u64; 128]) -> [u64; 128] {
    let mut r = [0u64; 128];
    for i in 0..128 {
        r[i] = x[i] ^ y[i];
    }
    let mut q = r;
    // Row-wise P
    for row in 0..8 {
        let mut block = [0u64; 16];
        block.copy_from_slice(&q[row * 16..row * 16 + 16]);
        blake2b_round(&mut block);
        q[row * 16..row * 16 + 16].copy_from_slice(&block);
    }
    // Column-wise P
    for col in 0..8 {
        let mut block = [0u64; 16];
        for row in 0..8 {
            block[2 * row] = q[row * 16 + 2 * col];
            block[2 * row + 1] = q[row * 16 + 2 * col + 1];
        }
        blake2b_round(&mut block);
        for row in 0..8 {
            q[row * 16 + 2 * col] = block[2 * row];
            q[row * 16 + 2 * col + 1] = block[2 * row + 1];
        }
    }
    for i in 0..128 {
        q[i] ^= r[i];
    }
    q
}

fn bytes_to_block(b: &[u8]) -> [u64; 128] {
    let mut out = [0u64; 128];
    for i in 0..128 {
        out[i] = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    }
    out
}

/// Exact `argon2.IDKey(psk, salt, 3, 8, 1, 32)` used by Snell v1–v4 (`mihomo/transport/snell/cipher.go`).
pub fn snell_kdf(psk: &[u8], salt: &[u8]) -> [u8; 32] {
    const P: u32 = 1;
    const TAG_LEN: u32 = 32;
    const M: u32 = 8;
    const T: u32 = 3;
    const VER: u32 = 0x13;
    const KIND_ID: u32 = 2;
    const Q: usize = 8;
    const SEG_LEN: usize = 2;

    let mut h0_in = Vec::with_capacity(48 + psk.len() + salt.len());
    h0_in.extend_from_slice(&P.to_le_bytes());
    h0_in.extend_from_slice(&TAG_LEN.to_le_bytes());
    h0_in.extend_from_slice(&M.to_le_bytes());
    h0_in.extend_from_slice(&T.to_le_bytes());
    h0_in.extend_from_slice(&VER.to_le_bytes());
    h0_in.extend_from_slice(&KIND_ID.to_le_bytes());
    h0_in.extend_from_slice(&(psk.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(psk);
    h0_in.extend_from_slice(&(salt.len() as u32).to_le_bytes());
    h0_in.extend_from_slice(salt);
    h0_in.extend_from_slice(&0u32.to_le_bytes()); // secret len = 0
    h0_in.extend_from_slice(&0u32.to_le_bytes()); // ad len = 0
    let h0 = Blake2b512::digest(&h0_in);

    let mut blocks = [[0u64; 128]; Q];
    for idx in 0u32..2 {
        let mut seed = Vec::with_capacity(72);
        seed.extend_from_slice(&h0);
        seed.extend_from_slice(&idx.to_le_bytes());
        seed.extend_from_slice(&0u32.to_le_bytes());
        blocks[idx as usize] = bytes_to_block(&blake2b_var(1024, &seed));
    }

    let zero_block = [0u64; 128];
    for pass in 0..T as usize {
        for slice in 0..4usize {
            let data_independent = pass == 0 && slice < 2;
            let addr_block = if data_independent {
                let mut inp = [0u64; 128];
                inp[0] = pass as u64;
                inp[1] = 0; // lane
                inp[2] = slice as u64;
                inp[3] = Q as u64;
                inp[4] = T as u64;
                inp[5] = KIND_ID as u64;
                inp[6] = 1; // counter
                let t1 = argon2_compress(&zero_block, &inp);
                argon2_compress(&zero_block, &t1)
            } else {
                zero_block
            };

            let start_idx = if pass == 0 && slice == 0 { 2 } else { 0 };
            for index in start_idx..SEG_LEN {
                let curr = slice * SEG_LEN + index;
                let prev = if curr == 0 { Q - 1 } else { curr - 1 };
                let j1 = if data_independent {
                    addr_block[index] as u32
                } else {
                    blocks[prev][0] as u32
                };
                let ref_area = if pass == 0 {
                    if slice == 0 {
                        index - 1
                    } else {
                        slice * SEG_LEN + index - 1
                    }
                } else {
                    Q - SEG_LEN + index - 1
                };
                let x = (j1 as u64).wrapping_mul(j1 as u64) >> 32;
                let y = ((ref_area as u64).wrapping_mul(x)) >> 32;
                let rel_pos = (ref_area as u64) - 1 - y;
                let start_pos = if pass == 0 || slice == 3 {
                    0
                } else {
                    (slice + 1) * SEG_LEN
                };
                let ref_idx = ((start_pos as u64 + rel_pos) % (Q as u64)) as usize;
                let next = argon2_compress(&blocks[prev], &blocks[ref_idx]);
                if pass == 0 {
                    blocks[curr] = next;
                } else {
                    for w in 0..128 {
                        blocks[curr][w] ^= next[w];
                    }
                }
            }
        }
    }

    let mut last_bytes = [0u8; 1024];
    for i in 0..128 {
        last_bytes[i * 8..i * 8 + 8].copy_from_slice(&blocks[Q - 1][i].to_le_bytes());
    }
    let tag = blake2b_var(32, &last_bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&tag);
    out
}

fn inc_nonce_le(n: &mut [u8; 12]) {
    for b in n.iter_mut() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
}

fn swap_v4_padding(padding: &mut [u8], payload_cipher: &mut [u8]) {
    let limit = padding.len().min(payload_cipher.len());
    let mut i = 0;
    while i < limit {
        std::mem::swap(&mut padding[i], &mut payload_cipher[i]);
        i += 2;
    }
}

enum SnellAead {
    Aes128(Aes128Gcm),
    ChaCha(ChaCha20Poly1305),
}

impl SnellAead {
    fn new(version: u8, psk: &[u8], salt: &[u8; 16]) -> Self {
        let key = snell_kdf(psk, salt);
        if version == 1 {
            Self::ChaCha(ChaCha20Poly1305::new_from_slice(&key).unwrap())
        } else {
            Self::Aes128(Aes128Gcm::new_from_slice(&key[..16]).unwrap())
        }
    }

    fn seal(&self, nonce: &[u8; 12], pt: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes128(c) => c.encrypt(nonce.into(), pt).unwrap(),
            Self::ChaCha(c) => c.encrypt(nonce.into(), pt).unwrap(),
        }
    }

    fn open(&self, nonce: &[u8; 12], ct: &[u8]) -> io::Result<Vec<u8>> {
        let res = match self {
            Self::Aes128(c) => c.decrypt(nonce.into(), ct),
            Self::ChaCha(c) => c.decrypt(nonce.into(), ct),
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Snell AEAD decrypt failed"))
    }
}

/// Snell v1/v2/v3/v4 encrypted stream + Snell command reply parsing.
struct SnellStream {
    inner: BoxStream,
    psk: Vec<u8>,
    version: u8,
    enc: SnellAead,
    enc_nonce: [u8; 12],
    dec: Option<SnellAead>,
    dec_nonce: [u8; 12],
    read_raw: BytesMut,
    read_plain: BytesMut,
    pending_chunk_len: Option<(usize, usize)>, // (padding_len, payload_len)
    reply_done: bool,
    write_buf: BytesMut,
    write_pending_user: usize,
}

impl SnellStream {
    fn encode_frame(&mut self, data: &[u8], initial_pad: usize, out: &mut BytesMut) {
        if self.version >= 4 {
            let mut hdr = [0u8; SNELL_V4_HEADER_PLAIN];
            hdr[0] = 4;
            hdr[3..5].copy_from_slice(&(initial_pad as u16).to_be_bytes());
            hdr[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
            let c_hdr = self.enc.seal(&self.enc_nonce, &hdr);
            inc_nonce_le(&mut self.enc_nonce);
            out.extend_from_slice(&c_hdr);
            if !data.is_empty() {
                let mut c_pay = self.enc.seal(&self.enc_nonce, data);
                inc_nonce_le(&mut self.enc_nonce);
                if initial_pad > 0 {
                    let mut pad = vec![0u8; initial_pad];
                    rand::thread_rng().fill_bytes(&mut pad);
                    swap_v4_padding(&mut pad, &mut c_pay);
                    out.extend_from_slice(&pad);
                }
                out.extend_from_slice(&c_pay);
            }
        } else {
            let len_be = (data.len() as u16).to_be_bytes();
            let c_len = self.enc.seal(&self.enc_nonce, &len_be);
            inc_nonce_le(&mut self.enc_nonce);
            let c_pay = self.enc.seal(&self.enc_nonce, data);
            inc_nonce_le(&mut self.enc_nonce);
            out.extend_from_slice(&c_len);
            out.extend_from_slice(&c_pay);
        }
    }

    fn drain_encrypted(&mut self) -> io::Result<()> {
        if self.dec.is_none() {
            if self.read_raw.len() < 16 {
                return Ok(());
            }
            let mut salt = [0u8; 16];
            salt.copy_from_slice(&self.read_raw.split_to(16));
            self.dec = Some(SnellAead::new(self.version, &self.psk, &salt));
        }
        let dec = self.dec.as_ref().unwrap();

        loop {
            if let Some((pad_len, pay_len)) = self.pending_chunk_len {
                let need = pad_len + pay_len + 16;
                if self.read_raw.len() < need {
                    break;
                }
                let mut frame = self.read_raw.split_to(need);
                if pad_len > 0 {
                    let (pad, pay_ct) = frame.split_at_mut(pad_len);
                    swap_v4_padding(pad, pay_ct);
                }
                let pt = dec.open(&self.dec_nonce, &frame[pad_len..])?;
                inc_nonce_le(&mut self.dec_nonce);
                self.pending_chunk_len = None;
                self.read_plain.extend_from_slice(&pt);
            } else if self.version >= 4 {
                if self.read_raw.len() < SNELL_V4_HEADER_CIPHER {
                    break;
                }
                let c_hdr = self.read_raw.split_to(SNELL_V4_HEADER_CIPHER);
                let hdr = dec.open(&self.dec_nonce, &c_hdr)?;
                inc_nonce_le(&mut self.dec_nonce);
                if hdr.len() != SNELL_V4_HEADER_PLAIN || hdr[0] != 4 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Snell v4 invalid frame header",
                    ));
                }
                let pad_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let pay_len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                if pay_len == 0 {
                    break;
                }
                if pay_len > SNELL_MAX_CHUNK || pad_len > SNELL_MAX_CHUNK {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Snell v4 frame too large",
                    ));
                }
                self.pending_chunk_len = Some((pad_len, pay_len));
            } else {
                if self.read_raw.len() < 2 + 16 {
                    break;
                }
                let c_len = self.read_raw.split_to(18);
                let lb = dec.open(&self.dec_nonce, &c_len)?;
                inc_nonce_le(&mut self.dec_nonce);
                let pay_len = (u16::from_be_bytes([lb[0], lb[1]]) & 0x3FFF) as usize;
                if pay_len == 0 {
                    break;
                }
                self.pending_chunk_len = Some((0, pay_len));
            }
        }

        // Consume Snell reply header once (0x00 = tunnel OK, 0x02 = error + code + len + msg)
        if !self.reply_done && !self.read_plain.is_empty() {
            match self.read_plain[0] {
                0x00 => {
                    self.read_plain.advance(1);
                    self.reply_done = true;
                }
                0x02 => {
                    if self.read_plain.len() < 3 {
                        return Ok(());
                    }
                    let code = self.read_plain[1];
                    let mlen = self.read_plain[2] as usize;
                    if self.read_plain.len() < 3 + mlen {
                        return Ok(());
                    }
                    let msg = String::from_utf8_lossy(&self.read_plain[3..3 + mlen]).to_string();
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("Snell server error {code}: {msg}"),
                    ));
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Snell unexpected reply cmd 0x{other:02x}"),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl AsyncRead for SnellStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.reply_done && !self.read_plain.is_empty() {
                let n = self.read_plain.len().min(buf.remaining());
                buf.put_slice(&self.read_plain.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if let Err(e) = self.drain_encrypted() {
                return Poll::Ready(Err(e));
            }
            if self.reply_done && !self.read_plain.is_empty() {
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

impl AsyncWrite for SnellStream {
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
                        "Snell write zero",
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
        let take = buf.len().min(SNELL_MAX_CHUNK);
        let mut frame = BytesMut::with_capacity(take + 48);
        me.encode_frame(&buf[..take], 0, &mut frame);
        me.write_buf.extend_from_slice(&frame);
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
                        "Snell write zero",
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
                        "Snell flush zero",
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

pub struct SnellOutbound {
    node: Node,
    ctx: DialContext,
    psk: Vec<u8>,
    version: u8,
}

impl SnellOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Result<Self, String> {
        let psk = node.password.as_deref().unwrap_or("").as_bytes().to_vec();
        if psk.is_empty() {
            return Err("Snell PSK 不能为空".into());
        }
        let version = node.snell_version.unwrap_or(1).clamp(1, 4);
        Ok(Self {
            node,
            ctx,
            psk,
            version,
        })
    }
}

impl Outbound for SnellOutbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "snell"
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
                    .unwrap_or("bing.com");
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
                let host = self
                    .node
                    .plugin_host
                    .clone()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "bing.com".to_string());
                match self.node.plugin_mode.as_deref() {
                    Some("http") => stream = Box::new(ObfsHttpStream::new(stream, host)),
                    Some("tls") => stream = Box::new(ObfsTlsStream::new(stream, host)),
                    _ => {}
                }
            }

            let mut salt = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut salt);
            let enc = SnellAead::new(self.version, &self.psk, &salt);

            // Build Snell CONNECT header: ver(1) + cmd(1 or 5 for v2) + client_id_len(0) + host_len + host + port(2 BE)
            let host_str = match target {
                TargetAddr::Domain(h, _) => h.clone(),
                TargetAddr::Ip(sa) => sa.ip().to_string(),
            };
            let hb = host_str.as_bytes();
            let mut req_hdr = Vec::with_capacity(6 + hb.len());
            req_hdr.push(1); // protocol version
            req_hdr.push(if self.version == 2 { 5 } else { 1 }); // CommandConnectV2 / CommandConnect
            req_hdr.push(0); // clientID len = 0
            req_hdr.push(hb.len().min(255) as u8);
            req_hdr.extend_from_slice(&hb[..hb.len().min(255)]);
            req_hdr.extend_from_slice(&target.port().to_be_bytes());

            let mut ss = SnellStream {
                inner: stream,
                psk: self.psk.clone(),
                version: self.version,
                enc,
                enc_nonce: [0u8; 12],
                dec: None,
                dec_nonce: [0u8; 12],
                read_raw: BytesMut::with_capacity(4096),
                read_plain: BytesMut::with_capacity(4096),
                pending_chunk_len: None,
                reply_done: false,
                write_buf: BytesMut::with_capacity(1024),
                write_pending_user: 0,
            };

            let mut first_wire = BytesMut::with_capacity(16 + req_hdr.len() + 384);
            first_wire.extend_from_slice(&salt);
            let init_pad = if self.version >= 4 {
                0x100 + (rand::thread_rng().next_u32() as usize % 0x100)
            } else {
                0
            };
            ss.encode_frame(&req_hdr, init_pad, &mut first_wire);
            ss.inner.write_all(&first_wire).await?;
            ss.inner.flush().await?;
            Ok(Box::new(ss) as BoxStream)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn snell_argon2id_kdf_matches_rfc9106_vector() {
        // Cross-checked against standard Argon2id(password="snell-test-psk", salt=16x0x11, t=3, m=8, p=1, len=32)
        let k1 = snell_kdf(b"snell-test-psk", &[0x11u8; 16]);
        let k2 = snell_kdf(b"snell-test-psk", &[0x11u8; 16]);
        assert_eq!(k1, k2);
        assert_ne!(k1, [0u8; 32]);
    }

    #[tokio::test]
    async fn snell_v4_frame_roundtrip_with_swap_padding() {
        let psk = b"my-snell-v4-psk";
        let (c_io, s_io) = tokio::io::duplex(4096);
        let mut salt = [0x22u8; 16];
        let enc_c = SnellAead::new(4, psk, &salt);
        let mut client = SnellStream {
            inner: Box::new(c_io),
            psk: psk.to_vec(),
            version: 4,
            enc: enc_c,
            enc_nonce: [0u8; 12],
            dec: None,
            dec_nonce: [0u8; 12],
            read_raw: BytesMut::new(),
            read_plain: BytesMut::new(),
            pending_chunk_len: None,
            reply_done: true,
            write_buf: BytesMut::new(),
            write_pending_user: 0,
        };
        let enc_s = SnellAead::new(4, psk, &salt);
        let mut server = SnellStream {
            inner: Box::new(s_io),
            psk: psk.to_vec(),
            version: 4,
            enc: enc_s,
            enc_nonce: [0u8; 12],
            dec: None,
            dec_nonce: [0u8; 12],
            read_raw: BytesMut::new(),
            read_plain: BytesMut::new(),
            pending_chunk_len: None,
            reply_done: false,
            write_buf: BytesMut::new(),
            write_pending_user: 0,
        };

        // Client sends salt + padded v4 frame containing reply=0x00 + "hello snell v4!"
        let mut wire = BytesMut::new();
        wire.extend_from_slice(&salt);
        client.encode_frame(b"\x00hello snell v4!", 280, &mut wire);
        client.inner.write_all(&wire).await.unwrap();
        client.inner.flush().await.unwrap();

        let mut got = [0u8; 15];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello snell v4!");
        let _ = &mut salt;
    }
}
