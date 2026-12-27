//! Pure-Rust TLS 1.3 client supporting:
//! 1. XTLS REALITY (`public-key`, `short-id`, HMAC-SHA512 Ed25519 leaf cert verification)
//! 2. Browser ClientHello fingerprinting (`chrome`, `safari`, `ios`, `firefox`, `edge`, `random`)
//! 3. Zero-copy raw TCP direct-copy switching for `xtls-rprx-vision`.

use crate::transport::BoxStream;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use base64::Engine;
use bytes::{Buf, BytesMut};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use x509_parser::prelude::{FromDer, X509Certificate};

const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const X25519_GROUP: u16 = 0x001d;
const MAX_TLS_PLAINTEXT: usize = 16384;

/// Trait for outer TLS 1.3 streams that support XTLS Vision direct-copy switching.
pub trait DirectCopyStream: AsyncRead + AsyncWrite + Unpin + Send {
    fn switch_to_direct_read(&mut self);
    fn switch_to_direct_write(&mut self);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum HashAlg {
    Sha256,
    Sha384,
}

impl HashAlg {
    fn len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => Sha256::digest(data).to_vec(),
            HashAlg::Sha384 => Sha384::digest(data).to_vec(),
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => {
                let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
            HashAlg::Sha384 => {
                let mut m = <Hmac<Sha384> as Mac>::new_from_slice(key).expect("hmac key");
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
        }
    }

    fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => Hkdf::<Sha256>::extract(Some(salt), ikm).0.to_vec(),
            HashAlg::Sha384 => Hkdf::<Sha384>::extract(Some(salt), ikm).0.to_vec(),
        }
    }

    fn hkdf_expand_label(self, secret: &[u8], label: &[u8], context: &[u8], length: usize) -> Vec<u8> {
        let full_label_len = 6 + label.len();
        let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
        hkdf_label.extend_from_slice(&(length as u16).to_be_bytes());
        hkdf_label.push(full_label_len as u8);
        hkdf_label.extend_from_slice(b"tls13 ");
        hkdf_label.extend_from_slice(label);
        hkdf_label.push(context.len() as u8);
        hkdf_label.extend_from_slice(context);
        let mut out = vec![0u8; length];
        match self {
            HashAlg::Sha256 => {
                Hkdf::<Sha256>::from_prk(secret)
                    .expect("prk")
                    .expand(&hkdf_label, &mut out)
                    .expect("expand");
            }
            HashAlg::Sha384 => {
                Hkdf::<Sha384>::from_prk(secret)
                    .expect("prk")
                    .expand(&hkdf_label, &mut out)
                    .expect("expand");
            }
        }
        out
    }

    fn derive_secret(self, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        self.hkdf_expand_label(secret, label, transcript_hash, self.len())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl CipherKind {
    fn from_suite(suite: u16) -> Option<(Self, HashAlg)> {
        match suite {
            TLS_AES_128_GCM_SHA256 => Some((CipherKind::Aes128Gcm, HashAlg::Sha256)),
            TLS_AES_256_GCM_SHA384 => Some((CipherKind::Aes256Gcm, HashAlg::Sha384)),
            TLS_CHACHA20_POLY1305_SHA256 => Some((CipherKind::ChaCha20Poly1305, HashAlg::Sha256)),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            CipherKind::Aes128Gcm => 16,
            CipherKind::Aes256Gcm | CipherKind::ChaCha20Poly1305 => 32,
        }
    }
}

struct TrafficCipher {
    kind: CipherKind,
    key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficCipher {
    fn new(kind: CipherKind, hash: HashAlg, traffic_secret: &[u8]) -> Self {
        let key = hash.hkdf_expand_label(traffic_secret, b"key", &[], kind.key_len());
        let iv_vec = hash.hkdf_expand_label(traffic_secret, b"iv", &[], 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        Self {
            kind,
            key,
            iv,
            seq: 0,
        }
    }

    fn next_nonce(&mut self) -> io::Result<[u8; 12]> {
        if self.seq == u64::MAX {
            return Err(io::Error::new(io::ErrorKind::Other, "TLS sequence overflow"));
        }
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        self.seq += 1;
        Ok(nonce)
    }

    fn encrypt_record(&mut self, content_type: u8, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = self.next_nonce()?;
        let inner_len = plaintext.len() + 1;
        let cipher_len = inner_len + 16;
        let aad = [
            0x17u8,
            0x03,
            0x03,
            ((cipher_len >> 8) & 0xff) as u8,
            (cipher_len & 0xff) as u8,
        ];
        let mut buf = Vec::with_capacity(5 + cipher_len);
        buf.extend_from_slice(&aad);
        buf.extend_from_slice(plaintext);
        buf.push(content_type);
        let body = &mut buf[5..];
        let tag = match self.kind {
            CipherKind::Aes128Gcm => {
                let c = Aes128Gcm::new_from_slice(&self.key).expect("aes128");
                c.encrypt_in_place_detached(AesNonce::from_slice(&nonce), &aad, body)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "TLS encrypt failed"))?
                    .to_vec()
            }
            CipherKind::Aes256Gcm => {
                let c = Aes256Gcm::new_from_slice(&self.key).expect("aes256");
                c.encrypt_in_place_detached(AesNonce::from_slice(&nonce), &aad, body)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "TLS encrypt failed"))?
                    .to_vec()
            }
            CipherKind::ChaCha20Poly1305 => {
                let c = ChaCha20Poly1305::new_from_slice(&self.key).expect("chacha");
                c.encrypt_in_place_detached(ChaChaNonce::from_slice(&nonce), &aad, body)
                    .map_err(|_| io::Error::new(io::ErrorKind::Other, "TLS encrypt failed"))?
                    .to_vec()
            }
        };
        buf.extend_from_slice(&tag);
        Ok(buf)
    }

    fn decrypt_record(&mut self, aad: &[u8; 5], ciphertext_and_tag: &[u8]) -> io::Result<(u8, Vec<u8>)> {
        if ciphertext_and_tag.len() < 17 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "TLS record too short"));
        }
        let nonce = self.next_nonce()?;
        let split = ciphertext_and_tag.len() - 16;
        let mut pt = ciphertext_and_tag[..split].to_vec();
        let tag = &ciphertext_and_tag[split..];
        let res = match self.kind {
            CipherKind::Aes128Gcm => {
                let c = Aes128Gcm::new_from_slice(&self.key).expect("aes128");
                c.decrypt_in_place_detached(AesNonce::from_slice(&nonce), aad, &mut pt, tag.into())
            }
            CipherKind::Aes256Gcm => {
                let c = Aes256Gcm::new_from_slice(&self.key).expect("aes256");
                c.decrypt_in_place_detached(AesNonce::from_slice(&nonce), aad, &mut pt, tag.into())
            }
            CipherKind::ChaCha20Poly1305 => {
                let c = ChaCha20Poly1305::new_from_slice(&self.key).expect("chacha");
                c.decrypt_in_place_detached(
                    ChaChaNonce::from_slice(&nonce),
                    aad,
                    &mut pt,
                    tag.into(),
                )
            }
        };
        res.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS decrypt MAC failed"))?;
        // Strip trailing zero padding per RFC 8446 §5.4
        while pt.last() == Some(&0) {
            pt.pop();
        }
        let inner_type = pt
            .pop()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty TLS inner plaintext"))?;
        Ok((inner_type, pt))
    }
}

#[derive(Clone, Copy, Debug)]
enum BrowserProfile {
    Chrome,
    Safari,
    Firefox,
}

impl BrowserProfile {
    fn from_name(fp: Option<&str>) -> Self {
        let lower = fp.unwrap_or("chrome").trim().to_ascii_lowercase();
        if lower.starts_with("safari") || lower == "ios" {
            BrowserProfile::Safari
        } else if lower.starts_with("firefox") {
            BrowserProfile::Firefox
        } else if lower == "random" || lower == "randomized" {
            match rand::thread_rng().next_u32() % 3 {
                1 => BrowserProfile::Safari,
                2 => BrowserProfile::Firefox,
                _ => BrowserProfile::Chrome,
            }
        } else {
            BrowserProfile::Chrome // chrome, chrome120, edge, android, 360, qq, default
        }
    }
}

fn push_ext(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn grease_value() -> u16 {
    const VALS: [u16; 16] = [
        0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa,
        0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
    ];
    VALS[(rand::thread_rng().next_u32() as usize) % VALS.len()]
}

/// Build a browser-fingerprinted TLS 1.3 ClientHello handshake message (without the 5-byte TLS record header).
/// Session ID sits at fixed byte offset `39..71` (32 bytes), matching Go uTLS / XTLS REALITY.
fn build_client_hello(
    profile: BrowserProfile,
    sni: &str,
    alpn: &[String],
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    x25519_pub: &[u8; 32],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(512);
    // legacy_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(client_random);
    body.push(32);
    body.extend_from_slice(session_id);

    // Cipher suites (authentic browser ordering; TLS 1.3 suites always offered first)
    let g_cipher = grease_value();
    let suites: Vec<u16> = match profile {
        BrowserProfile::Chrome => vec![
            g_cipher,
            TLS_AES_128_GCM_SHA256,
            TLS_AES_256_GCM_SHA384,
            TLS_CHACHA20_POLY1305_SHA256,
            0xc02b,
            0xc02f,
            0xc02c,
            0xc030,
            0xcca9,
            0xcca8,
            0xc013,
            0xc014,
            0x009c,
            0x009d,
            0x002f,
            0x0035,
        ],
        BrowserProfile::Safari => vec![
            g_cipher,
            TLS_AES_128_GCM_SHA256,
            TLS_AES_256_GCM_SHA384,
            TLS_CHACHA20_POLY1305_SHA256,
            0xc02c,
            0xc02b,
            0xcca9,
            0xc030,
            0xc02f,
            0xcca8,
            0xc00a,
            0xc009,
            0xc014,
            0xc013,
            0x009d,
            0x009c,
        ],
        BrowserProfile::Firefox => vec![
            TLS_AES_128_GCM_SHA256,
            TLS_CHACHA20_POLY1305_SHA256,
            TLS_AES_256_GCM_SHA384,
            0xc02b,
            0xc02f,
            0xcca9,
            0xcca8,
            0xc02c,
            0xc030,
            0xc00a,
            0xc009,
            0xc013,
            0xc014,
            0x009c,
            0x009d,
        ],
    };
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    // legacy_compression_methods = [0]
    body.extend_from_slice(&[0x01, 0x00]);

    // Extensions
    let mut exts = Vec::with_capacity(320);
    let g_ext1 = grease_value();
    let mut g_ext2 = grease_value();
    if g_ext2 == g_ext1 {
        g_ext2 = 0x5a5a;
    }
    let g_group = grease_value();
    let g_ver = grease_value();

    if !matches!(profile, BrowserProfile::Firefox) {
        push_ext(&mut exts, g_ext1, &[]);
    }

    // 1. server_name (0x0000)
    if !sni.is_empty() && sni.parse::<std::net::IpAddr>().is_err() {
        let sb = sni.as_bytes();
        let mut sni_ext = Vec::with_capacity(sb.len() + 5);
        sni_ext.extend_from_slice(&((sb.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(sb.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sb);
        push_ext(&mut exts, 0x0000, &sni_ext);
    }

    // 2. extended_master_secret (0x0017) & renegotiation_info (0xff01)
    push_ext(&mut exts, 0x0017, &[]);
    push_ext(&mut exts, 0xff01, &[0x00]);

    // 3. supported_groups (0x000a)
    let mut groups = Vec::new();
    let g_list: Vec<u16> = if matches!(profile, BrowserProfile::Firefox) {
        vec![X25519_GROUP, 0x0017, 0x0018]
    } else {
        vec![g_group, X25519_GROUP, 0x0017, 0x0018]
    };
    groups.extend_from_slice(&((g_list.len() * 2) as u16).to_be_bytes());
    for g in g_list {
        groups.extend_from_slice(&g.to_be_bytes());
    }
    push_ext(&mut exts, 0x000a, &groups);

    // 4. ec_point_formats (0x000b)
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);

    // 5. session_ticket (0x0023)
    push_ext(&mut exts, 0x0023, &[]);

    // 6. ALPN (0x0010)
    if !alpn.is_empty() {
        let mut proto_list = Vec::new();
        for p in alpn {
            let pb = p.as_bytes();
            proto_list.push(pb.len() as u8);
            proto_list.extend_from_slice(pb);
        }
        let mut alpn_ext = Vec::with_capacity(proto_list.len() + 2);
        alpn_ext.extend_from_slice(&(proto_list.len() as u16).to_be_bytes());
        alpn_ext.extend_from_slice(&proto_list);
        push_ext(&mut exts, 0x0010, &alpn_ext);
    }

    // 7. status_request (0x0005) & signed_certificate_timestamp (0x0012)
    push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);
    push_ext(&mut exts, 0x0012, &[]);

    // 8. signature_algorithms (0x000d)
    let sig_algs: &[u16] = &[
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0401, // rsa_pkcs1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0501, // rsa_pkcs1_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0601, // rsa_pkcs1_sha512
        0x0807, // ed25519
    ];
    let mut sa_ext = Vec::with_capacity(2 + sig_algs.len() * 2);
    sa_ext.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for s in sig_algs {
        sa_ext.extend_from_slice(&s.to_be_bytes());
    }
    push_ext(&mut exts, 0x000d, &sa_ext);

    // 9. psk_key_exchange_modes (0x002d): psk_dhe_ke (1)
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    // 10. supported_versions (0x002b): TLS 1.3 + TLS 1.2 (+ GREASE for Chrome/Safari, matching real browser JA4)
    if matches!(profile, BrowserProfile::Firefox) {
        push_ext(&mut exts, 0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03]);
    } else {
        let mut sv = vec![0x06];
        sv.extend_from_slice(&g_ver.to_be_bytes());
        sv.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);
        push_ext(&mut exts, 0x002b, &sv);
    }

    // 11. key_share (0x0033): X25519 (+ GREASE entry for Chrome/Safari)
    let mut ks_entries = Vec::new();
    if !matches!(profile, BrowserProfile::Firefox) {
        ks_entries.extend_from_slice(&g_group.to_be_bytes());
        ks_entries.extend_from_slice(&1u16.to_be_bytes());
        ks_entries.push(0x00);
    }
    ks_entries.extend_from_slice(&X25519_GROUP.to_be_bytes());
    ks_entries.extend_from_slice(&32u16.to_be_bytes());
    ks_entries.extend_from_slice(x25519_pub);
    let mut ks_ext = Vec::with_capacity(2 + ks_entries.len());
    ks_ext.extend_from_slice(&(ks_entries.len() as u16).to_be_bytes());
    ks_ext.extend_from_slice(&ks_entries);
    push_ext(&mut exts, 0x0033, &ks_ext);

    if !matches!(profile, BrowserProfile::Firefox) {
        push_ext(&mut exts, g_ext2, &[0x00]);
    }

    // Pad Chrome/Safari ClientHello to 512 bytes if in the F5-bug range (256..512)
    let cur_len = 4 + body.len() + 2 + exts.len();
    if (256..512).contains(&cur_len) {
        let pad_len = (512 - cur_len).saturating_sub(4);
        let pad = vec![0u8; pad_len];
        push_ext(&mut exts, 0x0015, &pad);
    }

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // HandshakeType::ClientHello
    let bl = body.len();
    hs.push(((bl >> 16) & 0xff) as u8);
    hs.push(((bl >> 8) & 0xff) as u8);
    hs.push((bl & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

/// Decode REALITY public key (base64url no-pad, base64url padded, std base64, or 64-hex).
pub fn decode_reality_pubkey(raw: &str) -> Result<[u8; 32], String> {
    let s = raw.trim();
    let bytes = if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(s).map_err(|_| "REALITY public-key hex 无效".to_string())?
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
            .or_else(|_| base64::engine::general_purpose::STANDARD.decode(s))
            .map_err(|_| "REALITY public-key base64 格式无效".to_string())?
    };
    if bytes.len() != 32 {
        return Err(format!("REALITY public-key 长度无效（期望 32 字节，实际 {}）", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Decode REALITY short-id (0..=16 hex chars, padded with trailing zeroes to 8 bytes).
pub fn decode_reality_short_id(raw: Option<&str>) -> Result<[u8; 8], String> {
    let s = raw.unwrap_or("").trim();
    let mut out = [0u8; 8];
    if s.is_empty() {
        return Ok(out);
    }
    if s.len() > 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("REALITY short-id 须为 0 至 16 位十六进制字符".into());
    }
    let padded = if s.len() % 2 == 1 {
        format!("{s}0")
    } else {
        s.to_string()
    };
    let bytes = hex::decode(&padded).map_err(|_| "REALITY short-id hex 无效".to_string())?;
    let n = bytes.len().min(8);
    out[..n].copy_from_slice(&bytes[..n]);
    Ok(out)
}

/// Seal the 16-byte REALITY SessionId payload in-place at `hello_raw[39..71]`.
/// Returns the 32-byte `auth_key` used later to verify the server's HMAC-SHA512 Ed25519 certificate.
fn seal_reality_session_id(
    hello_raw: &mut [u8],
    client_random: &[u8; 32],
    eph_secret: &X25519Secret,
    server_pubkey: &[u8; 32],
    short_id: &[u8; 8],
) -> io::Result<[u8; 32]> {
    if hello_raw.len() < 71 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "ClientHello too short"));
    }
    // Zero out SessionId slot before using hello_raw as AAD (matches XTLS/REALITY)
    hello_raw[39..71].fill(0);

    let shared = eph_secret.diffie_hellman(&X25519PublicKey::from(*server_pubkey));
    let mut auth_key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&client_random[..20]), shared.as_bytes())
        .expand(b"REALITY", &mut auth_key)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "REALITY HKDF failed"))?;

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let mut pt = [0u8; 16];
    pt[0] = 1; // Xray version major
    pt[1] = 8; // Xray version minor
    pt[2] = 24; // Xray version patch
    pt[3] = 0; // reserved
    pt[4..8].copy_from_slice(&now_ts.to_be_bytes());
    pt[8..16].copy_from_slice(short_id);

    let cipher = Aes256Gcm::new_from_slice(&auth_key).expect("aes256");
    let nonce = AesNonce::from_slice(&client_random[20..32]);
    let mut sealed = pt.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(nonce, hello_raw, &mut sealed)
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "REALITY AES-GCM seal failed"))?;
    hello_raw[39..55].copy_from_slice(&sealed);
    hello_raw[55..71].copy_from_slice(&tag);
    Ok(auth_key)
}

async fn read_tls_record<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<(u8, [u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let rtype = hdr[0];
    let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if rlen > 18432 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "TLS record oversized"));
    }
    let mut payload = vec![0u8; rlen];
    stream.read_exact(&mut payload).await?;
    Ok((rtype, hdr, payload))
}

struct ParsedServerHello {
    cipher_suite: u16,
    server_x25519_pub: [u8; 32],
    is_tls13: bool,
}

fn parse_server_hello(hs_msg: &[u8]) -> io::Result<ParsedServerHello> {
    if hs_msg.len() < 42 || hs_msg[0] != 0x02 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected ServerHello"));
    }
    let body = &hs_msg[4..];
    // legacy_version(2) + random(32) + session_id_len(1)
    let sid_len = body[34] as usize;
    let mut pos = 35 + sid_len;
    if pos + 3 > body.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated ServerHello"));
    }
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 3; // cipher_suite(2) + compression(1)
    let mut is_tls13 = false;
    let mut server_pub: Option<[u8; 32]> = None;

    if pos + 2 <= body.len() {
        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let end = (pos + exts_len).min(body.len());
        while pos + 4 <= end {
            let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + elen > end {
                break;
            }
            let edata = &body[pos..pos + elen];
            if etype == 0x002b && elen >= 2 && edata[0] == 0x03 && edata[1] == 0x04 {
                is_tls13 = true;
            } else if etype == 0x0033 && elen >= 4 {
                let grp = u16::from_be_bytes([edata[0], edata[1]]);
                let klen = u16::from_be_bytes([edata[2], edata[3]]) as usize;
                if grp == X25519_GROUP && klen == 32 && 4 + klen <= elen {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&edata[4..36]);
                    server_pub = Some(pk);
                }
            }
            pos += elen;
        }
    }

    let server_x25519_pub = server_pub.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            if is_tls13 {
                "ServerHello missing X25519 key_share"
            } else {
                "server negotiated TLS 1.2 (not TLS 1.3)"
            },
        )
    })?;
    Ok(ParsedServerHello {
        cipher_suite,
        server_x25519_pub,
        is_tls13,
    })
}

fn parse_certificate_msg(body: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    if body.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty Certificate msg"));
    }
    let ctx_len = body[0] as usize;
    let mut pos = 1 + ctx_len;
    if pos + 3 > body.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated Certificate list"));
    }
    let list_len = ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | body[pos + 2] as usize;
    pos += 3;
    let end = (pos + list_len).min(body.len());
    let mut certs = Vec::new();
    while pos + 3 <= end {
        let clen = ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | body[pos + 2] as usize;
        pos += 3;
        if pos + clen > end {
            break;
        }
        certs.push(body[pos..pos + clen].to_vec());
        pos += clen;
        if pos + 2 > end {
            break;
        }
        let ext_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2 + ext_len;
    }
    Ok(certs)
}

/// Verify REALITY synthetic Ed25519 leaf certificate: `HMAC-SHA512(auth_key, ed25519_pubkey) == cert.signature_value`.
fn verify_reality_cert(leaf_der: &[u8], auth_key: &[u8; 32]) -> Result<(), String> {
    let (_, cert) = X509Certificate::from_der(leaf_der)
        .map_err(|_| "REALITY 证书解析失败".to_string())?;
    let spki = cert.public_key();
    // Ed25519 OID = 1.3.101.112, raw public key is 32 bytes
    if spki.algorithm.algorithm.to_id_string() != "1.3.101.112" {
        return Err("REALITY 握手校验失败（服务端返回非 REALITY 证书，请核对 public-key / short-id / servername）".into());
    }
    let pub_bytes = spki.subject_public_key.as_ref();
    let sig_bytes = cert.signature_value.as_ref();
    if pub_bytes.len() != 32 || sig_bytes.len() != 64 {
        return Err("REALITY 证书密钥或签名长度异常".into());
    }
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).expect("hmac512");
    mac.update(pub_bytes);
    mac.verify_slice(sig_bytes).map_err(|_| {
        "REALITY 握手校验失败（HMAC 不匹配，请核对 public-key / short-id）".to_string()
    })?;
    Ok(())
}

/// Custom pure-Rust TLS 1.3 stream supporting REALITY, Browser ClientHello fingerprinting,
/// and zero-copy raw TCP direct-copy switching for XTLS Vision.
pub struct CustomTlsStream {
    inner: BoxStream,
    read_cipher: TrafficCipher,
    write_cipher: TrafficCipher,
    read_direct: bool,
    write_direct: bool,
    read_raw: BytesMut,
    read_plain: BytesMut,
    read_eof: bool,
    write_buf: BytesMut,
    write_pending_plain: usize,
}

impl DirectCopyStream for CustomTlsStream {
    fn switch_to_direct_read(&mut self) {
        self.read_direct = true;
    }

    fn switch_to_direct_write(&mut self) {
        self.write_direct = true;
    }
}

impl CustomTlsStream {
    fn drain_encrypted_records(&mut self) -> io::Result<()> {
        while !self.read_direct {
            if self.read_raw.len() < 5 {
                return Ok(());
            }
            let rtype = self.read_raw[0];
            let rlen = u16::from_be_bytes([self.read_raw[3], self.read_raw[4]]) as usize;
            if rlen > 18432 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "TLS record too large"));
            }
            if self.read_raw.len() < 5 + rlen {
                return Ok(());
            }
            let mut aad = [0u8; 5];
            aad.copy_from_slice(&self.read_raw[..5]);
            self.read_raw.advance(5);
            let payload = self.read_raw.split_to(rlen);
            match rtype {
                0x14 => continue, // ChangeCipherSpec ignored
                0x15 => {
                    // Plaintext alert
                    self.read_eof = true;
                    return Ok(());
                }
                0x17 => {
                    let (inner_type, pt) = self.read_cipher.decrypt_record(&aad, &payload)?;
                    match inner_type {
                        0x17 => {
                            self.read_plain.extend_from_slice(&pt);
                            // Stop after yielding one decrypted application-data record so
                            // Vision can inspect it and call switch_to_direct_read() BEFORE
                            // we accidentally try to decrypt subsequent raw inner-TLS records!
                            return Ok(());
                        }
                        0x16 => continue, // Post-handshake (e.g. NewSessionTicket)
                        0x15 => {
                            // Alert: close_notify (level=1, desc=0) or fatal
                            if pt.len() >= 2 && pt[1] == 0 {
                                self.read_eof = true;
                                return Ok(());
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                format!("TLS alert {:?}", pt),
                            ));
                        }
                        _ => continue,
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS record type 0x{rtype:02x}"),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl AsyncRead for CustomTlsStream {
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
            if self.read_direct {
                if !self.read_raw.is_empty() {
                    let n = self.read_raw.len().min(buf.remaining());
                    buf.put_slice(&self.read_raw.split_to(n));
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut self.inner).poll_read(cx, buf);
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            if let Err(e) = self.drain_encrypted_records() {
                return Poll::Ready(Err(e));
            }
            if !self.read_plain.is_empty() || self.read_eof {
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
                        self.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.read_raw.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for CustomTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        // First finish flushing any previously encoded TLS record
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    me.write_buf.advance(n);
                }
            }
        }
        if me.write_pending_plain > 0 {
            let done = me.write_pending_plain;
            me.write_pending_plain = 0;
            return Poll::Ready(Ok(done));
        }

        if me.write_direct {
            return Pin::new(&mut me.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_TLS_PLAINTEXT);
        let rec = match me.write_cipher.encrypt_record(0x17, &buf[..take]) {
            Ok(r) => r,
            Err(e) => return Poll::Ready(Err(e)),
        };
        me.write_buf.extend_from_slice(&rec);
        me.write_pending_plain = take;
        while !me.write_buf.is_empty() {
            match Pin::new(&mut me.inner).poll_write(cx, &me.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    me.write_buf.clear();
                    me.write_pending_plain = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    me.write_buf.advance(n);
                }
            }
        }
        me.write_pending_plain = 0;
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
                        "TLS flush zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    me.write_buf.advance(n);
                }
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

enum HandshakeMode<'a> {
    Reality {
        public_key: [u8; 32],
        short_id: [u8; 8],
    },
    BrowserTls {
        pinned_sha256: Option<&'a str>,
        skip_verify: bool,
    },
    ShadowTlsV3 {
        password: &'a str,
        pinned_sha256: Option<&'a str>,
        skip_verify: bool,
    },
}

/// Output of a verified ShadowTLS v3 TLS 1.3 handshake, ready to wrap raw TCP records.
pub struct ShadowTlsV3HandshakeResult {
    pub raw_stream: BoxStream,
    pub server_random: [u8; 32],
    pub read_hmac: Hmac<Sha1>,
}

/// Seal the 32-byte ShadowTLS v3 SessionId at `ch_msg[39..71]`:
/// `28 random bytes || HMAC-SHA1(password, ch_msg_with_last_4_sid_zeroed)[..4]`.
pub(crate) fn seal_shadowtls_v3_session_id(ch_msg: &mut [u8], password: &str) -> io::Result<()> {
    if ch_msg.len() < 71 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ClientHello too short for ShadowTLS v3",
        ));
    }
    ch_msg[67..71].fill(0);
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(password.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid ShadowTLS key"))?;
    mac.update(ch_msg);
    let tag = mac.finalize().into_bytes();
    ch_msg[67..71].copy_from_slice(&tag[..4]);
    Ok(())
}

fn stls_v3_unmask_record(
    aad: &mut [u8; 5],
    payload: &mut Vec<u8>,
    read_hmac: &mut Hmac<Sha1>,
    read_key: &[u8; 32],
) -> io::Result<()> {
    if payload.len() <= 4 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ShadowTLS v3 handshake record too short",
        ));
    }
    let tag = [payload[0], payload[1], payload[2], payload[3]];
    let body = &mut payload[4..];
    read_hmac.update(body);
    let expected = read_hmac.clone().finalize().into_bytes();
    if expected[..4] != tag {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ShadowTLS v3 handshake HMAC mismatch",
        ));
    }
    for (i, b) in body.iter_mut().enumerate() {
        *b ^= read_key[i % 32];
    }
    payload.drain(..4);
    let new_len = payload.len() as u16;
    aad[3..5].copy_from_slice(&new_len.to_be_bytes());
    Ok(())
}

async fn perform_tls13_handshake(
    mut stream: BoxStream,
    sni: &str,
    alpn: &[String],
    fingerprint: Option<&str>,
    mode: HandshakeMode<'_>,
) -> io::Result<(CustomTlsStream, Option<([u8; 32], Hmac<Sha1>)>)> {
    let profile = BrowserProfile::from_name(fingerprint);
    let mut client_random = [0u8; 32];
    let mut session_id = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut client_random);
    rand::thread_rng().fill_bytes(&mut session_id);

    let eph_secret = X25519Secret::random_from_rng(rand::thread_rng());
    let eph_pub = X25519PublicKey::from(&eph_secret);

    let mut ch_msg = build_client_hello(
        profile,
        sni,
        alpn,
        &client_random,
        &session_id,
        eph_pub.as_bytes(),
    );

    let reality_auth_key = match mode {
        HandshakeMode::Reality {
            public_key,
            short_id,
        } => Some(seal_reality_session_id(
            &mut ch_msg,
            &client_random,
            &eph_secret,
            &public_key,
            &short_id,
        )?),
        HandshakeMode::ShadowTlsV3 { password, .. } => {
            seal_shadowtls_v3_session_id(&mut ch_msg, password)?;
            None
        }
        HandshakeMode::BrowserTls { .. } => None,
    };

    // Send ClientHello record (TLS 1.0 legacy record version 0x0301)
    let mut ch_rec = Vec::with_capacity(5 + ch_msg.len());
    ch_rec.extend_from_slice(&[
        0x16,
        0x03,
        0x01,
        ((ch_msg.len() >> 8) & 0xff) as u8,
        (ch_msg.len() & 0xff) as u8,
    ]);
    ch_rec.extend_from_slice(&ch_msg);
    stream.write_all(&ch_rec).await?;
    stream.flush().await?;

    // Read ServerHello record
    let (sh_rtype, _, sh_payload) = read_tls_record(&mut stream).await?;
    if sh_rtype == 0x15 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("TLS alert on ServerHello: {:?}", sh_payload),
        ));
    }
    if sh_rtype != 0x16 || sh_payload.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected record waiting for ServerHello",
        ));
    }
    let sh_len = ((sh_payload[1] as usize) << 16)
        | ((sh_payload[2] as usize) << 8)
        | (sh_payload[3] as usize);
    if 4 + sh_len > sh_payload.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "fragmented ServerHello"));
    }
    let sh_msg = &sh_payload[..4 + sh_len];
    let sh = parse_server_hello(sh_msg)?;
    if !sh.is_tls13 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "server negotiated TLS 1.2 (not TLS 1.3)",
        ));
    }
    let mut stls_state: Option<([u8; 32], Hmac<Sha1>, [u8; 32], bool)> = match mode {
        HandshakeMode::ShadowTlsV3 { password, .. } => {
            if sh_msg.len() < 38 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "short ServerHello"));
            }
            let mut srv_rand = [0u8; 32];
            srv_rand.copy_from_slice(&sh_msg[6..38]);
            let mut read_hmac = <Hmac<Sha1> as Mac>::new_from_slice(password.as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid ShadowTLS key"))?;
            read_hmac.update(&srv_rand);
            let mut kh = Sha256::new();
            kh.update(password.as_bytes());
            kh.update(&srv_rand);
            let mut key = [0u8; 32];
            key.copy_from_slice(&kh.finalize());
            Some((srv_rand, read_hmac, key, false))
        }
        _ => None,
    };
    let (cipher_kind, hash_alg) = CipherKind::from_suite(sh.cipher_suite).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported TLS 1.3 cipher 0x{:04x}", sh.cipher_suite),
        )
    })?;

    // RFC 8446 §7.1 TLS 1.3 Key Schedule
    let zeros = vec![0u8; hash_alg.len()];
    let empty_hash = hash_alg.digest(&[]);
    let early_secret = hash_alg.hkdf_extract(&zeros, &zeros);
    let derived1 = hash_alg.derive_secret(&early_secret, b"derived", &empty_hash);
    let ecdhe_shared = eph_secret.diffie_hellman(&X25519PublicKey::from(sh.server_x25519_pub));
    let handshake_secret = hash_alg.hkdf_extract(&derived1, ecdhe_shared.as_bytes());

    let mut transcript = Vec::with_capacity(ch_msg.len() + sh_msg.len() + 2048);
    transcript.extend_from_slice(&ch_msg);
    transcript.extend_from_slice(sh_msg);
    let ch_sh_hash = hash_alg.digest(&transcript);

    let c_hs_secret = hash_alg.derive_secret(&handshake_secret, b"c hs traffic", &ch_sh_hash);
    let s_hs_secret = hash_alg.derive_secret(&handshake_secret, b"s hs traffic", &ch_sh_hash);

    let mut hs_read = TrafficCipher::new(cipher_kind, hash_alg, &s_hs_secret);
    let mut hs_write = TrafficCipher::new(cipher_kind, hash_alg, &c_hs_secret);

    // Read encrypted handshake messages: EncryptedExtensions, Certificate, CertificateVerify, Finished
    let mut hs_buf = BytesMut::new();
    let mut certs_der: Vec<Vec<u8>> = Vec::new();
    let mut cert_verify_ok = false;
    let mut server_finished_ok = false;

    while !server_finished_ok {
        while hs_buf.len() < 4 {
            let (rtype, mut aad, mut payload) = read_tls_record(&mut stream).await?;
            match rtype {
                0x14 => continue, // ChangeCipherSpec
                0x15 => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("TLS alert during handshake: {:?}", payload),
                    ));
                }
                0x17 => {
                    if let Some((_, ref mut rh, ref rk, ref mut auth)) = stls_state {
                        stls_v3_unmask_record(&mut aad, &mut payload, rh, rk)?;
                        *auth = true;
                    }
                    let (inner_type, pt) = hs_read.decrypt_record(&aad, &payload)?;
                    if inner_type == 0x16 {
                        hs_buf.extend_from_slice(&pt);
                    } else if inner_type == 0x15 {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            format!("TLS encrypted alert: {:?}", pt),
                        ));
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS record 0x{rtype:02x} in handshake"),
                    ));
                }
            }
        }
        let msg_len = ((hs_buf[1] as usize) << 16)
            | ((hs_buf[2] as usize) << 8)
            | (hs_buf[3] as usize);
        while hs_buf.len() < 4 + msg_len {
            let (rtype, mut aad, mut payload) = read_tls_record(&mut stream).await?;
            if rtype == 0x14 {
                continue;
            }
            if rtype != 0x17 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "expected encrypted handshake"));
            }
            if let Some((_, ref mut rh, ref rk, ref mut auth)) = stls_state {
                stls_v3_unmask_record(&mut aad, &mut payload, rh, rk)?;
                *auth = true;
            }
            let (inner_type, pt) = hs_read.decrypt_record(&aad, &payload)?;
            if inner_type == 0x16 {
                hs_buf.extend_from_slice(&pt);
            } else {
                return Err(io::Error::new(io::ErrorKind::ConnectionReset, "TLS handshake alert"));
            }
        }
        let msg = hs_buf.split_to(4 + msg_len);
        let msg_type = msg[0];
        let body = &msg[4..];

        match msg_type {
            0x08 => {
                // EncryptedExtensions
                transcript.extend_from_slice(&msg);
            }
            0x0b => {
                // Certificate
                certs_der = parse_certificate_msg(body)?;
                if let Some(ref auth_key) = reality_auth_key {
                    let leaf = certs_der
                        .first()
                        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "REALITY 服务端未返回证书"))?;
                    verify_reality_cert(leaf, auth_key)
                        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
                }
                transcript.extend_from_slice(&msg);
            }
            0x0f => {
                // CertificateVerify (RFC 8446 §4.4.3)
                if body.len() < 4 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "short CertificateVerify"));
                }
                let sig_scheme = u16::from_be_bytes([body[0], body[1]]);
                let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                if 4 + sig_len > body.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated CertificateVerify"));
                }
                let sig_bytes = &body[4..4 + sig_len];
                let th = hash_alg.digest(&transcript);
                let mut verify_msg = Vec::with_capacity(64 + 34 + th.len());
                verify_msg.extend_from_slice(&[0x20u8; 64]);
                verify_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                verify_msg.extend_from_slice(&th);

                match mode {
                    HandshakeMode::Reality { .. } => {
                        let leaf = certs_der.first().ok_or_else(|| {
                            io::Error::new(io::ErrorKind::PermissionDenied, "missing REALITY cert")
                        })?;
                        crate::tls::verify_tls13_handshake_sig(
                            leaf,
                            sig_scheme,
                            sig_bytes,
                            &verify_msg,
                        )
                        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
                    }
                    HandshakeMode::BrowserTls {
                        pinned_sha256,
                        skip_verify,
                    }
                    | HandshakeMode::ShadowTlsV3 {
                        pinned_sha256,
                        skip_verify,
                        ..
                    } => {
                        crate::tls::verify_tls13_server_cert(
                            &certs_der,
                            sni,
                            pinned_sha256,
                            skip_verify,
                            sig_scheme,
                            sig_bytes,
                            &verify_msg,
                        )
                        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
                    }
                }
                cert_verify_ok = true;
                transcript.extend_from_slice(&msg);
            }
            0x14 => {
                // Server Finished
                if !cert_verify_ok {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "TLS Server Finished received before CertificateVerify",
                    ));
                }
                let finished_key = hash_alg.hkdf_expand_label(&s_hs_secret, b"finished", &[], hash_alg.len());
                let expected = hash_alg.hmac(&finished_key, &hash_alg.digest(&transcript));
                if body.len() != expected.len()
                    || body.iter().zip(expected.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) != 0
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "TLS Server Finished MAC mismatch",
                    ));
                }
                transcript.extend_from_slice(&msg);
                server_finished_ok = true;
            }
            _ => {
                transcript.extend_from_slice(&msg);
            }
        }
    }

    // Derive Application Traffic Secrets
    let sf_hash = hash_alg.digest(&transcript);
    let derived2 = hash_alg.derive_secret(&handshake_secret, b"derived", &empty_hash);
    let master_secret = hash_alg.hkdf_extract(&derived2, &zeros);
    let c_ap_secret = hash_alg.derive_secret(&master_secret, b"c ap traffic", &sf_hash);
    let s_ap_secret = hash_alg.derive_secret(&master_secret, b"s ap traffic", &sf_hash);

    // Send ChangeCipherSpec + encrypted Client Finished
    let c_fin_key = hash_alg.hkdf_expand_label(&c_hs_secret, b"finished", &[], hash_alg.len());
    let c_verify_data = hash_alg.hmac(&c_fin_key, &sf_hash);
    let mut c_fin_msg = Vec::with_capacity(4 + c_verify_data.len());
    c_fin_msg.push(0x14);
    c_fin_msg.push(0);
    c_fin_msg.push(0);
    c_fin_msg.push(c_verify_data.len() as u8);
    c_fin_msg.extend_from_slice(&c_verify_data);
    let c_fin_rec = hs_write.encrypt_record(0x16, &c_fin_msg)?;

    let mut wire = Vec::with_capacity(6 + c_fin_rec.len());
    wire.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    wire.extend_from_slice(&c_fin_rec);
    stream.write_all(&wire).await?;
    stream.flush().await?;

    let stls_out = match stls_state {
        Some((srv_rand, rh, _, true)) => Some((srv_rand, rh)),
        Some((_, _, _, false)) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "ShadowTLS v3 未通过服务端认证",
            ));
        }
        None => None,
    };

    Ok((
        CustomTlsStream {
            inner: stream,
            read_cipher: TrafficCipher::new(cipher_kind, hash_alg, &s_ap_secret),
            write_cipher: TrafficCipher::new(cipher_kind, hash_alg, &c_ap_secret),
            read_direct: false,
            write_direct: false,
            read_raw: BytesMut::new(),
            read_plain: BytesMut::new(),
            read_eof: false,
            write_buf: BytesMut::new(),
            write_pending_plain: 0,
        },
        stls_out,
    ))
}

/// Connect using XTLS REALITY (TLS 1.3 + X25519 + encrypted SessionId + HMAC-SHA512 cert verification).
pub async fn connect_reality(
    stream: BoxStream,
    sni: &str,
    alpn: &[String],
    fingerprint: Option<&str>,
    public_key_str: &str,
    short_id_str: Option<&str>,
) -> io::Result<CustomTlsStream> {
    let public_key = decode_reality_pubkey(public_key_str)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let short_id = decode_reality_short_id(short_id_str)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let (tls, _) = perform_tls13_handshake(
        stream,
        sni,
        alpn,
        fingerprint,
        HandshakeMode::Reality {
            public_key,
            short_id,
        },
    )
    .await?;
    Ok(tls)
}

/// Connect using browser-fingerprinted TLS 1.3 (`client-fingerprint`: chrome/safari/ios/firefox/edge).
pub async fn connect_browser_tls(
    stream: BoxStream,
    sni: &str,
    alpn: &[String],
    fingerprint: Option<&str>,
    pinned_sha256: Option<&str>,
    skip_verify: bool,
) -> io::Result<CustomTlsStream> {
    let (tls, _) = perform_tls13_handshake(
        stream,
        sni,
        alpn,
        fingerprint,
        HandshakeMode::BrowserTls {
            pinned_sha256,
            skip_verify,
        },
    )
    .await?;
    Ok(tls)
}

/// Run a ShadowTLS v3 authenticated TLS 1.3 handshake and return the raw TCP stream + HMAC state.
pub async fn connect_shadowtls_v3_handshake(
    stream: BoxStream,
    sni: &str,
    alpn: &[String],
    fingerprint: Option<&str>,
    password: &str,
    pinned_sha256: Option<&str>,
    skip_verify: bool,
) -> io::Result<ShadowTlsV3HandshakeResult> {
    let (tls, stls) = perform_tls13_handshake(
        stream,
        sni,
        alpn,
        fingerprint,
        HandshakeMode::ShadowTlsV3 {
            password,
            pinned_sha256,
            skip_verify,
        },
    )
    .await?;
    let (server_random, read_hmac) = stls.ok_or_else(|| {
        io::Error::new(io::ErrorKind::PermissionDenied, "ShadowTLS v3 state missing")
    })?;
    Ok(ShadowTlsV3HandshakeResult {
        raw_stream: tls.inner,
        server_random,
        read_hmac,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reality_pubkey_and_short_id_decoding() {
        let raw = [7u8; 32];
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        assert_eq!(decode_reality_pubkey(&b64).unwrap(), raw);
        assert_eq!(decode_reality_short_id(Some("a1b2c3")).unwrap(), [0xa1, 0xb2, 0xc3, 0, 0, 0, 0, 0]);
        assert_eq!(decode_reality_short_id(None).unwrap(), [0u8; 8]);
    }

    #[test]
    fn reality_session_id_seal_matches_server_decrypt() {
        let server_secret = X25519Secret::random_from_rng(rand::thread_rng());
        let server_pub = X25519PublicKey::from(&server_secret);
        let client_secret = X25519Secret::random_from_rng(rand::thread_rng());
        let client_pub = X25519PublicKey::from(&client_secret);

        let mut client_random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut client_random);
        let dummy_sid = [0u8; 32];
        let short_id = [0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0];

        let mut ch = build_client_hello(
            BrowserProfile::Chrome,
            "www.apple.com",
            &["h2".into(), "http/1.1".into()],
            &client_random,
            &dummy_sid,
            client_pub.as_bytes(),
        );
        // Verify SessionId offset is strictly 39..71 (byte 38 = len 32)
        assert_eq!(ch[0], 0x01);
        assert_eq!(ch[38], 32);

        let client_auth = seal_reality_session_id(
            &mut ch,
            &client_random,
            &client_secret,
            server_pub.as_bytes(),
            &short_id,
        )
        .unwrap();

        // Server side: extract sealed SessionId at 39..71, zero it for AAD, derive AuthKey, decrypt!
        let sealed = ch[39..71].to_vec();
        let mut aad = ch.clone();
        aad[39..71].fill(0);
        let shared = server_secret.diffie_hellman(&client_pub);
        let mut srv_auth = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&client_random[..20]), shared.as_bytes())
            .expand(b"REALITY", &mut srv_auth)
            .unwrap();
        assert_eq!(client_auth, srv_auth);

        let cipher = Aes256Gcm::new_from_slice(&srv_auth).unwrap();
        let mut pt = sealed[..16].to_vec();
        cipher
            .decrypt_in_place_detached(
                AesNonce::from_slice(&client_random[20..32]),
                &aad,
                &mut pt,
                sealed[16..32].into(),
            )
            .unwrap();
        assert_eq!(&pt[0..4], &[1, 8, 24, 0]);
        assert_eq!(&pt[8..16], &short_id);
    }

    #[test]
    fn tls13_record_roundtrip_all_three_suites() {
        for suite in [
            TLS_AES_128_GCM_SHA256,
            TLS_AES_256_GCM_SHA384,
            TLS_CHACHA20_POLY1305_SHA256,
        ] {
            let (kind, hash) = CipherKind::from_suite(suite).unwrap();
            let secret = vec![0x42u8; hash.len()];
            let mut enc = TrafficCipher::new(kind, hash, &secret);
            let mut dec = TrafficCipher::new(kind, hash, &secret);
            let rec = enc.encrypt_record(0x17, b"hello reality tls13").unwrap();
            let mut aad = [0u8; 5];
            aad.copy_from_slice(&rec[..5]);
            let (ty, pt) = dec.decrypt_record(&aad, &rec[5..]).unwrap();
            assert_eq!(ty, 0x17);
            assert_eq!(pt, b"hello reality tls13");
        }
    }

    #[tokio::test]
    #[ignore]
    async fn live_browser_tls_cloudflare_and_gstatic() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (host, fp) in [
            ("www.cloudflare.com", "safari"),
            ("www.cloudflare.com", "chrome"),
            ("www.gstatic.com", "ios"),
        ] {
            let tcp = tokio::net::TcpStream::connect((host, 443)).await.unwrap();
            let mut tls = connect_browser_tls(
                Box::new(tcp),
                host,
                &["http/1.1".into()],
                Some(fp),
                None,
                false,
            )
            .await
            .unwrap_or_else(|e| panic!("browser TLS ({fp}) -> {host} failed: {e}"));
            let req = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            tls.write_all(req.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = [0u8; 64];
            let n = tls.read(&mut resp).await.unwrap();
            let head = String::from_utf8_lossy(&resp[..n]);
            assert!(head.starts_with("HTTP/1.1 "), "unexpected response from {host}: {head}");
        }
    }
}
