use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes::{Aes128, Aes256, Block};
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use bytes::BytesMut;
use chacha20poly1305::ChaCha20Poly1305;
use quinn_proto::crypto::{
    self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Session,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectionId, Side, TransportError, TransportErrorCode};
use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::pki_types::ServerName;
use rustls::quic::{self, ClientConnection, Connection, KeyChange, Version};
use rustls::{CipherSuite, SupportedCipherSuite, Tls13CipherSuite};
use std::any::Any;
use std::sync::Arc;

/// Attach pure-Rust RFC 9001 QUIC header/packet protection suites to a `rustls::crypto::CryptoProvider`
/// whose TLS 1.3 suites do not ship built-in QUIC algorithms (such as `rustls-rustcrypto 0.0.2-alpha`).
/// Called once behind `OnceLock` in `tls::crypto_provider()`.
pub fn enable_quic_suites(
    mut provider: rustls::crypto::CryptoProvider,
) -> rustls::crypto::CryptoProvider {
    provider.cipher_suites = provider
        .cipher_suites
        .into_iter()
        .map(|cs| match cs {
            SupportedCipherSuite::Tls13(suite) if suite.quic.is_none() => {
                let quic_alg: Option<&'static dyn quic::Algorithm> = match suite.common.suite {
                    CipherSuite::TLS13_AES_128_GCM_SHA256 => Some(&PURE_QUIC_AES128_GCM),
                    CipherSuite::TLS13_AES_256_GCM_SHA384 => Some(&PURE_QUIC_AES256_GCM),
                    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => {
                        Some(&PURE_QUIC_CHACHA20_POLY1305)
                    }
                    _ => None,
                };
                if let Some(alg) = quic_alg {
                    let patched: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
                        common: rustls::CipherSuiteCommon {
                            suite: suite.common.suite,
                            hash_provider: suite.common.hash_provider,
                            confidentiality_limit: suite.common.confidentiality_limit,
                        },
                        hkdf_provider: suite.hkdf_provider,
                        aead_alg: suite.aead_alg,
                        quic: Some(alg),
                    }));
                    SupportedCipherSuite::Tls13(patched)
                } else {
                    SupportedCipherSuite::Tls13(suite)
                }
            }
            other => other,
        })
        .collect();
    provider
}

#[derive(Clone, Copy)]
enum PureQuicAlg {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

static PURE_QUIC_AES128_GCM: PureQuicAlg = PureQuicAlg::Aes128Gcm;
static PURE_QUIC_AES256_GCM: PureQuicAlg = PureQuicAlg::Aes256Gcm;
static PURE_QUIC_CHACHA20_POLY1305: PureQuicAlg = PureQuicAlg::ChaCha20Poly1305;

impl quic::Algorithm for PureQuicAlg {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        let mut iv_bytes = [0u8; 12];
        iv_bytes.copy_from_slice(iv.as_ref());
        let cipher = match self {
            PureQuicAlg::Aes128Gcm => {
                PurePacketCipher::Aes128Gcm(Aes128Gcm::new_from_slice(key.as_ref()).unwrap())
            }
            PureQuicAlg::Aes256Gcm => {
                PurePacketCipher::Aes256Gcm(Aes256Gcm::new_from_slice(key.as_ref()).unwrap())
            }
            PureQuicAlg::ChaCha20Poly1305 => PurePacketCipher::ChaCha20Poly1305(
                ChaCha20Poly1305::new_from_slice(key.as_ref()).unwrap(),
            ),
        };
        Box::new(PureQuicPacketKey {
            cipher,
            iv: iv_bytes,
        })
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        let hp = match self {
            PureQuicAlg::Aes128Gcm => {
                PureHeaderCipher::Aes128(Aes128::new_from_slice(key.as_ref()).unwrap())
            }
            PureQuicAlg::Aes256Gcm => {
                PureHeaderCipher::Aes256(Aes256::new_from_slice(key.as_ref()).unwrap())
            }
            PureQuicAlg::ChaCha20Poly1305 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(key.as_ref());
                PureHeaderCipher::ChaCha20(k)
            }
        };
        Box::new(PureHeaderProtectionKey(hp))
    }

    fn aead_key_len(&self) -> usize {
        match self {
            PureQuicAlg::Aes128Gcm => 16,
            PureQuicAlg::Aes256Gcm | PureQuicAlg::ChaCha20Poly1305 => 32,
        }
    }
}

enum PurePacketCipher {
    Aes128Gcm(Aes128Gcm),
    Aes256Gcm(Aes256Gcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

struct PureQuicPacketKey {
    cipher: PurePacketCipher,
    iv: [u8; 12],
}

#[inline]
fn quic_nonce(iv: &[u8; 12], packet_number: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let pn = packet_number.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn[i];
    }
    nonce
}

#[inline]
fn quic_path_nonce(iv: &[u8; 12], path_id: u32, packet_number: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let pid = path_id.to_be_bytes();
    let pn = packet_number.to_be_bytes();
    for i in 0..4 {
        nonce[i] ^= pid[i];
    }
    for i in 0..8 {
        nonce[4 + i] ^= pn[i];
    }
    nonce
}

impl PureQuicPacketKey {
    fn seal_with_nonce(
        &self,
        nonce: [u8; 12],
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, rustls::Error> {
        let tag_bytes: [u8; 16] = match &self.cipher {
            PurePacketCipher::Aes128Gcm(c) => c
                .encrypt_in_place_detached((&nonce).into(), header, payload)
                .map_err(|_| rustls::Error::EncryptError)?
                .into(),
            PurePacketCipher::Aes256Gcm(c) => c
                .encrypt_in_place_detached((&nonce).into(), header, payload)
                .map_err(|_| rustls::Error::EncryptError)?
                .into(),
            PurePacketCipher::ChaCha20Poly1305(c) => c
                .encrypt_in_place_detached((&nonce).into(), header, payload)
                .map_err(|_| rustls::Error::EncryptError)?
                .into(),
        };
        Ok(quic::Tag::from(tag_bytes.as_slice()))
    }

    fn open_with_nonce<'a>(
        &self,
        nonce: [u8; 12],
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        if payload.len() < 16 {
            return Err(rustls::Error::DecryptError);
        }
        let plain_len = payload.len() - 16;
        let (ciphertext, tag_slice) = payload.split_at_mut(plain_len);
        let tag_ref: &[u8] = tag_slice;
        match &self.cipher {
            PurePacketCipher::Aes128Gcm(c) => c
                .decrypt_in_place_detached((&nonce).into(), header, ciphertext, tag_ref.into())
                .map_err(|_| rustls::Error::DecryptError)?,
            PurePacketCipher::Aes256Gcm(c) => c
                .decrypt_in_place_detached((&nonce).into(), header, ciphertext, tag_ref.into())
                .map_err(|_| rustls::Error::DecryptError)?,
            PurePacketCipher::ChaCha20Poly1305(c) => c
                .decrypt_in_place_detached((&nonce).into(), header, ciphertext, tag_ref.into())
                .map_err(|_| rustls::Error::DecryptError)?,
        }
        Ok(&payload[..plain_len])
    }
}

impl quic::PacketKey for PureQuicPacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, rustls::Error> {
        self.seal_with_nonce(quic_nonce(&self.iv, packet_number), header, payload)
    }

    fn encrypt_in_place_for_path(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Result<quic::Tag, rustls::Error> {
        self.seal_with_nonce(
            quic_path_nonce(&self.iv, path_id, packet_number),
            header,
            payload,
        )
    }

    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        self.open_with_nonce(quic_nonce(&self.iv, packet_number), header, payload)
    }

    fn decrypt_in_place_for_path<'a>(
        &self,
        path_id: u32,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
    ) -> Result<&'a [u8], rustls::Error> {
        self.open_with_nonce(
            quic_path_nonce(&self.iv, path_id, packet_number),
            header,
            payload,
        )
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn confidentiality_limit(&self) -> u64 {
        // RFC 9001 Section 6.6
        match &self.cipher {
            PurePacketCipher::Aes128Gcm(_) | PurePacketCipher::Aes256Gcm(_) => 1 << 23,
            PurePacketCipher::ChaCha20Poly1305(_) => u64::MAX,
        }
    }

    fn integrity_limit(&self) -> u64 {
        // RFC 9001 Section 6.6
        match &self.cipher {
            PurePacketCipher::Aes128Gcm(_) | PurePacketCipher::Aes256Gcm(_) => 1 << 52,
            PurePacketCipher::ChaCha20Poly1305(_) => 1 << 36,
        }
    }
}

enum PureHeaderCipher {
    Aes128(Aes128),
    Aes256(Aes256),
    ChaCha20([u8; 32]),
}

struct PureHeaderProtectionKey(PureHeaderCipher);

/// RFC 9001 Section 5.4.4 / RFC 8439 Section 2.3 ChaCha20 header protection mask.
fn chacha20_hp_mask(key: &[u8; 32], sample: &[u8; 16]) -> [u8; 5] {
    let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
    let mut state = [
        0x6170_7865u32,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        counter,
        u32::from_le_bytes([sample[4], sample[5], sample[6], sample[7]]),
        u32::from_le_bytes([sample[8], sample[9], sample[10], sample[11]]),
        u32::from_le_bytes([sample[12], sample[13], sample[14], sample[15]]),
    ];
    let initial = state;
    #[inline(always)]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(7);
    }
    for _ in 0..10 {
        qr(&mut state, 0, 4, 8, 12);
        qr(&mut state, 1, 5, 9, 13);
        qr(&mut state, 2, 6, 10, 14);
        qr(&mut state, 3, 7, 11, 15);
        qr(&mut state, 0, 5, 10, 15);
        qr(&mut state, 1, 6, 11, 12);
        qr(&mut state, 2, 7, 8, 13);
        qr(&mut state, 3, 4, 9, 14);
    }
    let w0 = state[0].wrapping_add(initial[0]).to_le_bytes();
    let w1 = state[1].wrapping_add(initial[1]).to_le_bytes();
    [w0[0], w0[1], w0[2], w0[3], w1[0]]
}

impl PureHeaderProtectionKey {
    fn new_mask(&self, sample: &[u8]) -> Result<[u8; 5], rustls::Error> {
        let sample_arr: &[u8; 16] = sample
            .try_into()
            .map_err(|_| rustls::Error::General("QUIC header protection sample invalid length".into()))?;
        match &self.0 {
            PureHeaderCipher::Aes128(c) => {
                let mut block = Block::clone_from_slice(sample_arr);
                c.encrypt_block(&mut block);
                Ok([block[0], block[1], block[2], block[3], block[4]])
            }
            PureHeaderCipher::Aes256(c) => {
                let mut block = Block::clone_from_slice(sample_arr);
                c.encrypt_block(&mut block);
                Ok([block[0], block[1], block[2], block[3], block[4]])
            }
            PureHeaderCipher::ChaCha20(key) => Ok(chacha20_hp_mask(key, sample_arr)),
        }
    }

    fn xor_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
        masked: bool,
    ) -> Result<(), rustls::Error> {
        let mask = self.new_mask(sample)?;
        let (first_mask, pn_mask) = mask.split_first().unwrap();
        if packet_number.len() > pn_mask.len() {
            return Err(rustls::Error::General("QUIC packet number too long".into()));
        }
        let bits = if (*first & 0x80) != 0 { 0x0f } else { 0x1f };
        let first_plain = if masked {
            *first ^ (first_mask & bits)
        } else {
            *first
        };
        let pn_len = (first_plain & 0x03) as usize + 1;

        *first ^= first_mask & bits;
        for (dst, m) in packet_number.iter_mut().zip(pn_mask).take(pn_len) {
            *dst ^= m;
        }
        Ok(())
    }
}

impl quic::HeaderProtectionKey for PureHeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        self.xor_in_place(sample, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), rustls::Error> {
        self.xor_in_place(sample, first, packet_number, true)
    }

    fn sample_len(&self) -> usize {
        16
    }
}

pub struct PureHmacKey([u8; 32]);

impl PureHmacKey {
    pub fn random() -> Self {
        use rand::RngCore;
        let mut k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        Self(k)
    }
}

impl crypto::HmacKey for PureHmacKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).unwrap();
        mac.update(data);
        let tag = mac.finalize().into_bytes();
        let n = signature_out.len().min(tag.len());
        signature_out[..n].copy_from_slice(&tag[..n]);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0).unwrap();
        mac.update(data);
        mac.verify_slice(signature).map_err(|_| CryptoError)
    }
}

/// Pure-Rust Quinn crypto adapter backed by `rustls::quic` + `rustls-rustcrypto`.
/// Zero C dependencies — compiles natively for aarch64-unknown-linux-musl.
pub struct PureQuicClientConfig {
    inner: Arc<rustls::ClientConfig>,
    initial_suite: quic::Suite,
}

impl PureQuicClientConfig {
    pub fn new(inner: Arc<rustls::ClientConfig>) -> Result<Self, String> {
        let initial_suite = inner
            .crypto_provider()
            .cipher_suites
            .iter()
            .find_map(|cs| match (cs.suite(), cs.tls13()) {
                (rustls::CipherSuite::TLS13_AES_128_GCM_SHA256, Some(suite)) => {
                    suite.quic_suite()
                }
                _ => None,
            })
            .ok_or_else(|| "TLS13_AES_128_GCM_SHA256 QUIC suite unavailable".to_string())?;
        Ok(Self {
            inner,
            initial_suite,
        })
    }
}

impl crypto::ClientConfig for PureQuicClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, quinn_proto::ConnectError> {
        let qver = quic_version(version);
        let mut params_buf = Vec::with_capacity(64);
        params.write(&mut params_buf);
        let sni = ServerName::try_from(server_name.to_string())
            .map_err(|_| quinn_proto::ConnectError::InvalidServerName(server_name.to_string()))?;
        let conn = ClientConnection::new(self.inner.clone(), qver, sni, params_buf)
            .map_err(|_| quinn_proto::ConnectError::InvalidServerName(server_name.to_string()))?;
        Ok(Box::new(PureTlsSession {
            version: qver,
            got_handshake_data: false,
            next_secrets: None,
            inner: Connection::Client(conn),
            initial_suite: self.initial_suite,
        }))
    }
}

struct PureTlsSession {
    version: Version,
    got_handshake_data: bool,
    next_secrets: Option<quic::Secrets>,
    inner: Connection,
    initial_suite: quic::Suite,
}

impl Session for PureTlsSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        let keys = self.initial_suite.keys(
            dst_cid,
            match side {
                Side::Client => rustls::Side::Client,
                Side::Server => rustls::Side::Server,
            },
            self.version,
        );
        Keys {
            header: KeyPair {
                local: Box::new(RustlsHeaderKey(keys.local.header)),
                remote: Box::new(RustlsHeaderKey(keys.remote.header)),
            },
            packet: KeyPair {
                local: Box::new(RustlsPacketKey(keys.local.packet)),
                remote: Box::new(RustlsPacketKey(keys.remote.packet)),
            },
        }
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.got_handshake_data {
            return None;
        }
        Some(Box::new(HandshakeData {
            protocol: self.inner.alpn_protocol().map(|x| x.to_vec()),
        }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner
            .peer_certificates()
            .map(|v| Box::new(v.to_vec()) as Box<dyn Any>)
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        let keys = self.inner.zero_rtt_keys()?;
        Some((
            Box::new(RustlsHeaderKey(keys.header)),
            Box::new(RustlsPacketKey(keys.packet)),
        ))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        match &self.inner {
            Connection::Client(c) => Some(c.is_early_data_accepted()),
            _ => None,
        }
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    #[allow(deprecated)]
    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.inner.read_hs(buf).map_err(|e| {
            if let Some(alert) = self.inner.alert() {
                TransportError {
                    code: TransportErrorCode::crypto(u8::from(alert)),
                    frame: None,
                    reason: e.to_string(),
                }
            } else {
                TransportError {
                    code: TransportErrorCode::PROTOCOL_VIOLATION,
                    frame: None,
                    reason: e.to_string(),
                }
            }
        })?;
        if !self.got_handshake_data
            && (self.inner.alpn_protocol().is_some() || !self.is_handshaking())
        {
            self.got_handshake_data = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        match self.inner.quic_transport_parameters() {
            None => Ok(None),
            Some(buf) => match TransportParameters::read(Side::Client, &mut &buf[..]) {
                Ok(params) => Ok(Some(params)),
                Err(e) => Err(e.into()),
            },
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let keys = match self.inner.write_hs(buf)? {
            KeyChange::Handshake { keys } => keys,
            KeyChange::OneRtt { keys, next } => {
                self.next_secrets = Some(next);
                keys
            }
        };
        Some(Keys {
            header: KeyPair {
                local: Box::new(RustlsHeaderKey(keys.local.header)),
                remote: Box::new(RustlsHeaderKey(keys.remote.header)),
            },
            packet: KeyPair {
                local: Box::new(RustlsPacketKey(keys.local.packet)),
                remote: Box::new(RustlsPacketKey(keys.remote.packet)),
            },
        })
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let secrets = self.next_secrets.as_mut()?;
        let keys = secrets.next_packet_keys();
        Some(KeyPair {
            local: Box::new(RustlsPacketKey(keys.local)),
            remote: Box::new(RustlsPacketKey(keys.remote)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let tag_start = match payload.len().checked_sub(16) {
            Some(x) => x,
            None => return false,
        };
        let mut pseudo_packet = Vec::with_capacity(header.len() + payload.len() + orig_dst_cid.len() + 1);
        pseudo_packet.push(orig_dst_cid.len() as u8);
        pseudo_packet.extend_from_slice(orig_dst_cid);
        pseudo_packet.extend_from_slice(header);
        let tag_start_in_pseudo = pseudo_packet.len() + tag_start;
        pseudo_packet.extend_from_slice(payload);
        let (nonce, key) = match self.version {
            Version::V1 => (RETRY_INTEGRITY_NONCE_V1, RETRY_INTEGRITY_KEY_V1),
            Version::V2 => (RETRY_INTEGRITY_NONCE_V2, RETRY_INTEGRITY_KEY_V2),
            _ => (RETRY_INTEGRITY_NONCE_V1, RETRY_INTEGRITY_KEY_V1),
        };
        use aes_gcm::aead::{AeadInPlace, KeyInit};
        use aes_gcm::{Aes128Gcm, Nonce, Tag};
        let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
        let aad = &pseudo_packet[..tag_start_in_pseudo];
        let tag = Tag::from_slice(&pseudo_packet[tag_start_in_pseudo..]);
        cipher
            .decrypt_in_place_detached(Nonce::from_slice(&nonce), aad, &mut [], tag)
            .is_ok()
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner
            .export_keying_material(output, label, Some(context))
            .map(|_| ())
            .map_err(|_| ExportKeyingMaterialError)
    }
}

pub struct HandshakeData {
    #[allow(dead_code)]
    pub protocol: Option<Vec<u8>>,
}

struct RustlsHeaderKey(Box<dyn quic::HeaderProtectionKey>);

impl HeaderKey for RustlsHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = rest.len().min(pn_offset + 4 - 1);
        let pn_start = pn_offset.saturating_sub(1);
        let _ = self.0.decrypt_in_place(
            &sample[..self.sample_size()],
            &mut first[0],
            &mut rest[pn_start..pn_end],
        );
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        let (header, sample) = packet.split_at_mut(pn_offset + 4);
        let (first, rest) = header.split_at_mut(1);
        let pn_end = rest.len().min(pn_offset + 4 - 1);
        let pn_start = pn_offset.saturating_sub(1);
        let _ = self.0.encrypt_in_place(
            &sample[..self.sample_size()],
            &mut first[0],
            &mut rest[pn_start..pn_end],
        );
    }

    fn sample_size(&self) -> usize {
        self.0.sample_len()
    }
}

struct RustlsPacketKey(Box<dyn quic::PacketKey>);

impl PacketKey for RustlsPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let tag_len = self.0.tag_len();
        let payload_len = payload_tag.len() - tag_len;
        let (payload, tag_storage) = payload_tag.split_at_mut(payload_len);
        let tag = self.0.encrypt_in_place(packet, header, payload).unwrap();
        tag_storage.copy_from_slice(tag.as_ref());
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain = self
            .0
            .decrypt_in_place(packet, header, payload.as_mut())
            .map_err(|_| CryptoError)?;
        let plain_len = plain.len();
        payload.truncate(plain_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        self.0.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.0.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.0.integrity_limit()
    }
}

fn quic_version(v: u32) -> Version {
    match v {
        0x6b33_43cf => Version::V2,
        _ => Version::V1,
    }
}

const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_INTEGRITY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];
const RETRY_INTEGRITY_KEY_V2: [u8; 16] = [
    0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92,
];
const RETRY_INTEGRITY_NONCE_V2: [u8; 12] = [
    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
];

#[cfg(test)]
mod tests {
    use super::*;
    use quinn_proto::crypto::ClientConfig as QuinnClientConfig;
    use rustls::quic::Algorithm;

    #[test]
    fn provider_exposes_all_three_tls13_quic_suites_and_builds_client_config() {
        let provider = crate::tls::crypto_provider();
        for expected in [
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            let suite = provider
                .cipher_suites
                .iter()
                .find_map(|cs| match cs {
                    SupportedCipherSuite::Tls13(s) if s.common.suite == expected => s.quic_suite(),
                    _ => None,
                });
            assert!(suite.is_some(), "missing QUIC suite for {expected:?}");
        }

        let tls_cfg = crate::tls::build_quic_tls_config(&["h3"], None, true).unwrap();
        let qcfg = Arc::new(PureQuicClientConfig::new(tls_cfg).expect("PureQuicClientConfig::new"));
        let tp = TransportParameters::read(Side::Client, &mut &[][..]).unwrap();
        let mut session = qcfg
            .start_session(0x0000_0001, "example.com", &tp)
            .expect("start_session");
        let mut hs = Vec::new();
        assert!(session.write_handshake(&mut hs).is_none());
        assert!(!hs.is_empty(), "ClientHello CRYPTO frame payload must be emitted");
    }

    #[test]
    fn rfc9001_appendix_a2_client_initial_packet_and_hp() {
        // RFC 9001 Appendix A.1 / A.2 official Client Initial test vector
        let provider = crate::tls::crypto_provider();
        let suite = provider
            .cipher_suites
            .iter()
            .find_map(|cs| match cs {
                SupportedCipherSuite::Tls13(s)
                    if s.common.suite == CipherSuite::TLS13_AES_128_GCM_SHA256 =>
                {
                    s.quic_suite()
                }
                _ => None,
            })
            .unwrap();
        let dcid = hex::decode("8394c8f03e515708").unwrap();
        let keys = suite.keys(&dcid, rustls::Side::Client, Version::V1);

        // Encrypt & header-protect a sample Initial packet header + payload, then verify
        // server-side keys (which are symmetric peer keys) decrypt it cleanly AND verify
        // RFC 9001 A.2 header protection mask on sample `d1b1c98dd7689fb8ec11d242b123dc9b`.
        let sample = hex::decode("d1b1c98dd7689fb8ec11d242b123dc9b").unwrap();
        let mut first = 0xc3u8; // long header, pn_len = 4
        let mut pn = [0x00, 0x00, 0x00, 0x02];
        keys.local
            .header
            .encrypt_in_place(&sample, &mut first, &mut pn)
            .unwrap();
        // RFC 9001 A.2: mask = 437b9aec36 -> first = 0xc3 ^ (0x43 & 0x0f) = 0xc0,
        // pn = 00000002 ^ 7b9aec36 = 7b9aec34
        assert_eq!(first, 0xc0);
        assert_eq!(pn, [0x7b, 0x9a, 0xec, 0x34]);

        // Unmask with server's remote header key (identical key material)
        let srv_keys = suite.keys(&dcid, rustls::Side::Server, Version::V1);
        srv_keys
            .remote
            .header
            .decrypt_in_place(&sample, &mut first, &mut pn)
            .unwrap();
        assert_eq!(first, 0xc3);
        assert_eq!(pn, [0x00, 0x00, 0x00, 0x02]);
    }

    #[test]
    fn rfc9001_appendix_a5_chacha20_short_header_vector() {
        // RFC 9001 Appendix A.5 official ChaCha20-Poly1305 1-RTT packet vector
        let key = AeadKey::from(
            <[u8; 32]>::try_from(
                hex::decode("c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8")
                    .unwrap(),
            )
            .unwrap(),
        );
        let iv = Iv::copy(
            &hex::decode("e0459b3474bdd0e44a41c144").unwrap(),
        );
        let hp = AeadKey::from(
            <[u8; 32]>::try_from(
                hex::decode("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
                    .unwrap(),
            )
            .unwrap(),
        );

        let pkt_key = PURE_QUIC_CHACHA20_POLY1305.packet_key(key, iv);
        let hp_key = PURE_QUIC_CHACHA20_POLY1305.header_protection_key(hp);

        let mut header = hex::decode("4200bff4").unwrap(); // short header, 3-byte pn = 0x00bff4 (pn=654360564)
        let mut payload = vec![0x01u8]; // PING frame
        let tag = pkt_key
            .encrypt_in_place(654_360_564, &header, &mut payload)
            .unwrap();
        let mut full = Vec::new();
        full.extend_from_slice(&header);
        full.extend_from_slice(&payload);
        full.extend_from_slice(tag.as_ref());

        // RFC 9001 A.5: sample starts at pn_offset(1) + 4 = offset 5 -> 16 bytes
        let sample: Vec<u8> = full[5..21].to_vec();
        assert_eq!(
            hex::encode(&sample),
            "5e5cd55c41f69080575d7999c25a5bfb"
        );
        // Apply header protection on first byte + 3-byte packet number (padded to 4-byte slice as Quinn does)
        let (first_slice, rest) = full.split_at_mut(1);
        hp_key
            .encrypt_in_place(&sample, &mut first_slice[0], &mut rest[0..4])
            .unwrap();
        assert_eq!(
            hex::encode(&full),
            "4cfe4189655e5cd55c41f69080575d7999c25a5bfb"
        );

        // Reverse: remove header protection + decrypt payload
        let sample_rx = full[5..21].to_vec();
        let (first_rx, rest_rx) = full.split_at_mut(1);
        hp_key
            .decrypt_in_place(&sample_rx, &mut first_rx[0], &mut rest_rx[0..4])
            .unwrap();
        assert_eq!(&full[0..4], header.as_slice());
        header.copy_from_slice(&full[0..4]);
        let plain = pkt_key
            .decrypt_in_place(654_360_564, &header, &mut full[4..])
            .unwrap();
        assert_eq!(plain, &[0x01]);
    }

    #[test]
    fn all_three_suites_roundtrip_packet_and_header_protection() {
        let provider = crate::tls::crypto_provider();
        let dcid = [0x12u8, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        for expected in [
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ] {
            let suite = provider
                .cipher_suites
                .iter()
                .find_map(|cs| match cs {
                    SupportedCipherSuite::Tls13(s) if s.common.suite == expected => s.quic_suite(),
                    _ => None,
                })
                .unwrap();

            for ver in [Version::V1, Version::V2] {
                let cli = suite.keys(&dcid, rustls::Side::Client, ver);
                let srv = suite.keys(&dcid, rustls::Side::Server, ver);
                let cli_hk = RustlsHeaderKey(cli.local.header);
                let srv_hk = RustlsHeaderKey(srv.remote.header);

                for (is_long, pn_len) in [(true, 1usize), (true, 4), (false, 2), (false, 3)] {
                    let first_orig = (if is_long { 0xc0u8 } else { 0x40u8 }) | ((pn_len as u8) - 1);
                    let mut hdr = vec![first_orig, 0xaa, 0xbb, 0xcc, 0xdd];
                    let pn_offset = hdr.len();
                    hdr.extend_from_slice(&[0x01, 0x02, 0x03, 0x04][..pn_len]);
                    let mut payload = b"hello hysteria2 & tuic v5 over pure rust quic!".to_vec();
                    let orig_payload = payload.clone();
                    let tag = cli
                        .local
                        .packet
                        .encrypt_in_place(0x123456, &hdr, &mut payload)
                        .unwrap();

                    let mut packet = Vec::new();
                    packet.extend_from_slice(&hdr);
                    packet.extend_from_slice(&payload);
                    packet.extend_from_slice(tag.as_ref());

                    let before_hp = packet.clone();
                    cli_hk.encrypt(pn_offset, &mut packet);
                    srv_hk.decrypt(pn_offset, &mut packet);
                    assert_eq!(packet, before_hp);

                    let plain = srv
                        .remote
                        .packet
                        .decrypt_in_place(0x123456, &hdr, &mut packet[hdr.len()..])
                        .unwrap();
                    assert_eq!(plain, orig_payload.as_slice());
                }
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires live internet UDP/443 access"]
    async fn live_quic_handshake_h3() {
        let tls_cfg = crate::tls::build_quic_tls_config(&["h3"], None, false).unwrap();
        let qcfg = PureQuicClientConfig::new(tls_cfg).unwrap();
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(qcfg));
        let mut tp = quinn::TransportConfig::default();
        tp.initial_mtu(1200);
        client_cfg.transport_config(Arc::new(tp));

        let std_sock = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let ep_cfg = quinn::EndpointConfig::new(Arc::new(PureHmacKey::random()));
        let mut endpoint =
            quinn::Endpoint::new(ep_cfg, None, std_sock, Arc::new(quinn::TokioRuntime)).unwrap();
        endpoint.set_default_client_config(client_cfg);

        // Try AliDNS DoH3 (domestic China UDP/443) and Cloudflare (global UDP/443)
        let mut ok = false;
        for (addr, sni) in [
            ("223.5.5.5:443", "dns.alidns.com"),
            ("1.1.1.1:443", "cloudflare-dns.com"),
        ] {
            let remote: std::net::SocketAddr = addr.parse().unwrap();
            let started = std::time::Instant::now();
            match tokio::time::timeout(
                std::time::Duration::from_secs(6),
                endpoint.connect(remote, sni).unwrap(),
            )
            .await
            {
                Ok(Ok(conn)) => {
                    let hd = conn
                        .handshake_data()
                        .and_then(|d| d.downcast::<HandshakeData>().ok())
                        .expect("handshake data");
                    println!(
                        "LIVE QUIC HANDSHAKE OK: {sni} ({addr}) ALPN={:?} in {}ms",
                        hd.protocol.as_deref().map(|b| String::from_utf8_lossy(b).into_owned()),
                        started.elapsed().as_millis()
                    );
                    assert_eq!(hd.protocol.as_deref(), Some(b"h3".as_slice()));
                    conn.close(0u32.into(), b"done");
                    ok = true;
                    break;
                }
                Ok(Err(e)) => println!("QUIC {sni} ({addr}) error: {e}"),
                Err(_) => println!("QUIC {sni} ({addr}) timed out"),
            }
        }
        endpoint.wait_idle().await;
        assert!(ok, "no live QUIC/H3 endpoint succeeded");
    }
}
