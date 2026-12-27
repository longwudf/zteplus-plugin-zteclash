use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use x509_parser::prelude::*;

static GLOBAL_ROOTS: OnceLock<(Arc<RootCertStore>, bool)> = OnceLock::new();

pub fn init_roots(data_dir: &str) -> bool {
    let (_, host_loaded) = GLOBAL_ROOTS.get_or_init(|| load_root_store(data_dir));
    *host_loaded
}

pub fn root_store() -> Arc<RootCertStore> {
    GLOBAL_ROOTS
        .get_or_init(|| load_root_store(""))
        .0
        .clone()
}

pub fn host_roots_loaded() -> bool {
    GLOBAL_ROOTS.get().map(|(_, loaded)| *loaded).unwrap_or(false)
}

fn load_root_store(data_dir: &str) -> (Arc<RootCertStore>, bool) {
    let mut store = RootCertStore::empty();
    let mut host_loaded = false;

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(p) = std::env::var("SSL_CERT_FILE") {
        if !p.is_empty() {
            candidates.push(PathBuf::from(p));
        }
    }
    if !data_dir.is_empty() {
        let p = Path::new(data_dir);
        if let Some(base) = p.parent().and_then(|x| x.parent()).and_then(|x| x.parent()) {
            candidates.push(base.join("config").join("ca-certificates.crt"));
            if let Some(up) = base.parent() {
                candidates.push(up.join("config").join("ca-certificates.crt"));
            }
        }
    }
    candidates.push(PathBuf::from("/Plugin/zteplus/config/ca-certificates.crt"));
    candidates.push(PathBuf::from("/etc/ssl/certs/ca-certificates.crt"));

    for path in candidates {
        if let Ok(meta) = fs::metadata(&path) {
            if meta.len() > 0 && meta.len() <= 2 * 1024 * 1024 {
                if let Ok(file) = fs::File::open(&path) {
                    let mut reader = BufReader::new(file);
                    let mut count = 0usize;
                    for cert in rustls_pemfile::certs(&mut reader).flatten() {
                        if store.add(cert).is_ok() {
                            count += 1;
                        }
                    }
                    if count > 0 {
                        host_loaded = true;
                        break;
                    }
                }
            }
        }
    }

    // Always merge webpki-roots as a safe fallback so HTTPS works on fresh stock firmware.
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    (Arc::new(store), host_loaded)
}

pub fn normalize_fingerprint(raw: &str) -> Result<String, String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("证书指纹必须为 64 位 SHA-256 十六进制字符串".into());
    }
    Ok(clean)
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct LeafCertInfo {
    pub fingerprint: String,
    pub subject: String,
    pub issuer: String,
    pub expires: String,
    pub not_before: String,
}

pub fn inspect_leaf_pem(pem_text: &str) -> Result<LeafCertInfo, String> {
    let trimmed = pem_text.trim();
    if trimmed.len() > 32 * 1024 {
        return Err("证书文件超过 32 KiB 上限".into());
    }
    if trimmed.contains("PRIVATE KEY") {
        return Err("禁止提交私钥，请只提供公钥 PEM 叶证书".into());
    }
    let mut reader = BufReader::new(trimmed.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "无法解析 PEM 证书格式".to_string())?;
    if certs.len() != 1 {
        return Err("仅支持单张服务器叶证书（不支持多证书链）".into());
    }
    let der = certs[0].as_ref();
    let (_, cert) = X509Certificate::from_der(der).map_err(|_| "X.509 证书结构无效".to_string())?;
    if cert.is_ca() {
        return Err("检测到 CA 证书，请提交服务器叶证书而非 CA 根证书".into());
    }
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let nb = cert.validity().not_before.timestamp();
    let na = cert.validity().not_after.timestamp();
    if now_ts > 0 && (now_ts < nb || now_ts > na) {
        return Err("证书已过期或尚未生效".into());
    }
    Ok(LeafCertInfo {
        fingerprint: sha256_hex(der),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: cert.validity().not_before.to_string(),
        expires: cert.validity().not_after.to_string(),
    })
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_hex: String,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let got = sha256_hex(end_entity.as_ref());
        if got == self.expected_hex {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(
                "certificate fingerprints do not match".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct SkipCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for SkipCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            Arc::new(crate::quic_crypto::enable_quic_suites(
                rustls_rustcrypto::provider(),
            ))
        })
        .clone()
}

pub fn build_tls_config(
    alpn: &[String],
    pinned_sha256: Option<&str>,
    skip_verify: bool,
) -> Result<Arc<ClientConfig>, String> {
    let provider = crypto_provider();
    let mut cfg = if let Some(fp) = pinned_sha256 {
        let norm = normalize_fingerprint(fp)?;
        ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS 初始化失败: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier {
                expected_hex: norm,
                provider,
            }))
            .with_no_client_auth()
    } else if skip_verify {
        ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS 初始化失败: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipCertVerifier { provider }))
            .with_no_client_auth()
    } else {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS 初始化失败: {e}"))?
            .with_root_certificates(root_store())
            .with_no_client_auth()
    };
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    Ok(Arc::new(cfg))
}

/// Verify a server certificate chain and optional TLS 1.3 CertificateVerify signature
/// using the exact same trust policy (`pinned_sha256` / `skip_verify` / WebPKI root store)
/// as `build_tls_config`.
pub fn verify_tls13_server_cert(
    certs_der: &[Vec<u8>],
    sni: &str,
    pinned_sha256: Option<&str>,
    skip_verify: bool,
    sig_scheme: u16,
    sig_bytes: &[u8],
    verify_message: &[u8],
) -> Result<(), String> {
    if certs_der.is_empty() {
        return Err("服务端未提供证书".into());
    }
    let provider = crypto_provider();
    let end_entity = CertificateDer::from(certs_der[0].as_slice());
    let intermediates: Vec<CertificateDer<'_>> = certs_der[1..]
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let server_name =
        ServerName::try_from(sni.to_string()).map_err(|_| "invalid TLS SNI".to_string())?;
    let now = UnixTime::now();

    if let Some(fp) = pinned_sha256 {
        let norm = normalize_fingerprint(fp)?;
        let got = sha256_hex(end_entity.as_ref());
        if got != norm {
            return Err("certificate fingerprints do not match".into());
        }
    } else if !skip_verify {
        let verifier =
            rustls::client::WebPkiServerVerifier::builder_with_provider(root_store(), provider.clone())
                .build()
                .map_err(|e| format!("TLS verifier init failed: {e}"))?;
        verifier
            .verify_server_cert(&end_entity, &intermediates, &server_name, &[], now)
            .map_err(|e| format!("{e}"))?;
    }

    verify_tls13_handshake_sig(&certs_der[0], sig_scheme, sig_bytes, verify_message)
        .map_err(|e| format!("TLS CertificateVerify failed: {e}"))
}

/// Verify TLS 1.3 CertificateVerify signature against an arbitrary leaf cert (used by REALITY and browser-fingerprinted TLS 1.3).
pub fn verify_tls13_handshake_sig(
    leaf_der: &[u8],
    sig_scheme: u16,
    sig_bytes: &[u8],
    verify_message: &[u8],
) -> Result<(), String> {
    let (_, cert) = X509Certificate::from_der(leaf_der)
        .map_err(|e| format!("invalid leaf certificate DER: {e}"))?;
    let pub_key = cert.public_key().subject_public_key.as_ref();
    let scheme = SignatureScheme::from(sig_scheme);
    let provider = crypto_provider();
    let algs = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(s, _)| *s == scheme)
        .map(|(_, list)| *list)
        .ok_or_else(|| format!("unsupported TLS signature scheme 0x{sig_scheme:04x}"))?;
    for alg in algs {
        if alg.verify_signature(pub_key, verify_message, sig_bytes).is_ok() {
            return Ok(());
        }
    }
    Err(format!("signature verification failed for scheme 0x{sig_scheme:04x}"))
}

pub fn build_quic_tls_config(
    alpn: &[&str],
    pinned_sha256: Option<&str>,
    skip_verify: bool,
) -> Result<Arc<ClientConfig>, String> {
    let provider = crypto_provider();
    let mut cfg = if let Some(fp) = pinned_sha256 {
        let norm = normalize_fingerprint(fp)?;
        ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("QUIC TLS 初始化失败: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier {
                expected_hex: norm,
                provider,
            }))
            .with_no_client_auth()
    } else if skip_verify {
        ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("QUIC TLS 初始化失败: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipCertVerifier { provider }))
            .with_no_client_auth()
    } else {
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("QUIC TLS 初始化失败: {e}"))?
            .with_root_certificates(root_store())
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    Ok(Arc::new(cfg))
}
