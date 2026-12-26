use bytes::BytesMut;
use quinn_proto::crypto::{
    self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, Session,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectionId, Side, TransportError, TransportErrorCode};
use rustls::pki_types::ServerName;
use rustls::quic::{self, ClientConnection, Connection, KeyChange, Version};
use std::any::Any;
use std::sync::Arc;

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
        if !self.got_handshake_data && self.inner.alpn_protocol().is_some() {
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
