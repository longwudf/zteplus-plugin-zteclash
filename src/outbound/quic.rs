use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::{is_public_ip, resolve_host_ips, TargetAddr};
use crate::quic_crypto::PureQuicClientConfig;
use crate::transport::BoxStream;
use blake2::{Blake2b, Digest};
use quinn::{
    AsyncUdpSocket, ClientConfig, Connection, Endpoint, RecvStream, Runtime, SendStream,
    TransportConfig, UdpPoller,
};
use rand::RngCore;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;

type Blake2b256 = Blake2b<blake2::digest::consts::U32>;

fn encode_quic_varint(out: &mut Vec<u8>, v: u64) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

async fn read_quic_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    let mut b0 = [0u8; 1];
    r.read_exact(&mut b0).await?;
    let tag = b0[0] >> 6;
    let first = (b0[0] & 0x3f) as u64;
    match tag {
        0 => Ok(first),
        1 => {
            let mut rest = [0u8; 1];
            r.read_exact(&mut rest).await?;
            Ok((first << 8) | rest[0] as u64)
        }
        2 => {
            let mut rest = [0u8; 3];
            r.read_exact(&mut rest).await?;
            Ok((first << 24)
                | ((rest[0] as u64) << 16)
                | ((rest[1] as u64) << 8)
                | (rest[2] as u64))
        }
        _ => {
            let mut rest = [0u8; 7];
            r.read_exact(&mut rest).await?;
            let mut v = first;
            for x in rest {
                v = (v << 8) | (x as u64);
            }
            Ok(v)
        }
    }
}

/// Wrapper combining Quinn's SendStream + RecvStream into a single BoxStream.
struct QuicBiStream {
    send: SendStream,
    recv: RecvStream,
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Parse Hysteria2 port-hopping spec like "20000-30000,40000,50000-50010" and pick a random port.
pub fn pick_hop_port(ports_spec: Option<&str>, default_port: u16) -> u16 {
    let Some(spec) = ports_spec.filter(|s| !s.trim().is_empty()) else {
        return default_port;
    };
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for part in spec.split([',', '/']) {
        let p = part.trim();
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(s), Ok(e)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if s >= 1 && e >= s {
                    ranges.push((s, e));
                }
            }
        } else if let Ok(v) = p.parse::<u16>() {
            if v >= 1 {
                ranges.push((v, v));
            }
        }
    }
    if ranges.is_empty() {
        return default_port;
    }
    let total: u32 = ranges.iter().map(|(s, e)| (*e as u32 - *s as u32) + 1).sum();
    let mut idx = rand::thread_rng().next_u32() % total;
    for (s, e) in ranges {
        let span = (e as u32 - s as u32) + 1;
        if idx < span {
            return s + idx as u16;
        }
        idx -= span;
    }
    default_port
}

/// Salamander obfuscation XOR encoder (salt8 || payload ^ BLAKE2b-256(psk || salt8)).
pub fn salamander_encode(psk: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut salt = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut salt);
    let mut h = Blake2b256::new();
    h.update(psk);
    h.update(salt);
    let key = h.finalize();
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&salt);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    out
}

/// Salamander obfuscation XOR decoder in-place; returns plaintext length or None if truncated.
pub fn salamander_decode_in_place(psk: &[u8], packet: &mut [u8]) -> Option<usize> {
    if packet.len() < 8 {
        return None;
    }
    let mut h = Blake2b256::new();
    h.update(psk);
    h.update(&packet[..8]);
    let key = h.finalize();
    let plain_len = packet.len() - 8;
    for i in 0..plain_len {
        packet[i] = packet[8 + i] ^ key[i % 32];
    }
    Some(plain_len)
}

/// Quinn `AsyncUdpSocket` wrapper implementing Hysteria2 Salamander obfuscation.
struct SalamanderUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    psk: Vec<u8>,
}

impl fmt::Debug for SalamanderUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderUdpSocket").finish()
    }
}

impl AsyncUdpSocket for SalamanderUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        let obfs = salamander_encode(&self.psk, transmit.contents);
        let wrapped = quinn::udp::Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &obfs,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&wrapped)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(count)) => {
                for i in 0..count {
                    let len = meta[i].len;
                    let buf: &mut [u8] = &mut bufs[i];
                    if len <= buf.len() {
                        if let Some(plain_len) =
                            salamander_decode_in_place(&self.psk, &mut buf[..len])
                        {
                            meta[i].len = plain_len;
                            meta[i].stride = plain_len;
                        } else {
                            meta[i].len = 0;
                            meta[i].stride = 0;
                        }
                    }
                }
                Poll::Ready(Ok(count))
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

async fn connect_quic_endpoint(
    node: &Node,
    ctx: &DialContext,
    alpn: &[&str],
    port: u16,
    salamander_psk: Option<&[u8]>,
) -> io::Result<(Endpoint, Connection)> {
    let ips = resolve_host_ips(&node.server, ctx.upstream_dns, &ctx.family).await?;
    let target_ip = ips
        .into_iter()
        .find(|ip| is_public_ip(*ip))
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "没有可用的公网 IP 地址"))?;
    let remote = SocketAddr::new(target_ip, port);
    let bind_addr = if remote.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let tls_cfg = crate::tls::build_quic_tls_config(
        alpn,
        ctx.pinned_sha256.as_deref(),
        ctx.skip_verify,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let quic_crypto = PureQuicClientConfig::new(tls_cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
    let mut tp = TransportConfig::default();
    tp.keep_alive_interval(Some(Duration::from_secs(15)));
    tp.max_idle_timeout(Some(Duration::from_secs(45).try_into().unwrap()));
    tp.initial_mtu(1200);
    tp.datagram_receive_buffer_size(Some(65536));
    tp.datagram_send_buffer_size(65536);
    client_cfg.transport_config(Arc::new(tp));

    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    let ep_cfg = quinn::EndpointConfig::new(Arc::new(crate::quic_crypto::PureHmacKey::random()));
    let runtime = Arc::new(quinn::TokioRuntime);
    let mut endpoint = if let Some(psk) = salamander_psk.filter(|p| !p.is_empty()) {
        let base_sock = runtime.wrap_udp_socket(std_sock)?;
        let obfs_sock = Arc::new(SalamanderUdpSocket {
            inner: base_sock,
            psk: psk.to_vec(),
        });
        Endpoint::new_with_abstract_socket(ep_cfg, None, obfs_sock, runtime)?
    } else {
        Endpoint::new(ep_cfg, None, std_sock, runtime)?
    };
    endpoint.set_default_client_config(client_cfg);
    let connecting = endpoint
        .connect(remote, node.sni_or_server())
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("QUIC connect: {e}")))?;
    let conn = tokio::time::timeout(Duration::from_secs(8), connecting)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "QUIC handshake timeout"))?
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, format!("QUIC: {e}")))?;
    Ok((endpoint, conn))
}

fn random_ascii_padding(min_len: usize, max_len: usize) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let span = (max_len.saturating_sub(min_len)) + 1;
    let len = min_len + (rand::thread_rng().next_u32() as usize % span);
    let mut raw = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut raw);
    raw.into_iter()
        .map(|b| ALPHABET[(b as usize) % ALPHABET.len()] as char)
        .collect()
}

/// Minimal HTTP/3 QPACK literal header encoder for Hysteria2 `POST https://hysteria/auth`.
/// RFC 9204 Appendix A static table:
/// - index 20: `:method: POST` -> `0xc0 | 20 = 0xd4`
/// - index 23: `:scheme: https` -> `0xc0 | 23 = 0xd7`
fn build_hy2_h3_auth_frame(password: &str, rx_bps: u64) -> Vec<u8> {
    let mut qpack = vec![0x00, 0x00]; // Required Insert Count = 0, Delta Base = 0
    qpack.push(0xd4); // :method = POST (static index 20)
    qpack.push(0xd7); // :scheme = https (static index 23)
    let push_lit = |buf: &mut Vec<u8>, name: &str, val: &str| {
        // Literal field line with literal name (0010 N=0 H=0 + 3-bit prefix len)
        let nb = name.as_bytes();
        if nb.len() < 7 {
            buf.push(0x20 | (nb.len() as u8));
        } else {
            buf.push(0x27);
            let mut rem = nb.len() - 7;
            while rem >= 128 {
                buf.push(((rem & 0x7f) as u8) | 0x80);
                rem >>= 7;
            }
            buf.push(rem as u8);
        }
        buf.extend_from_slice(nb);
        let vb = val.as_bytes();
        if vb.len() < 127 {
            buf.push(vb.len() as u8);
        } else {
            buf.push(0x7f);
            let mut rem = vb.len() - 127;
            while rem >= 128 {
                buf.push(((rem & 0x7f) as u8) | 0x80);
                rem >>= 7;
            }
            buf.push(rem as u8);
        }
        buf.extend_from_slice(vb);
    };
    push_lit(&mut qpack, ":authority", "hysteria");
    push_lit(&mut qpack, ":path", "/auth");
    push_lit(&mut qpack, "hysteria-auth", password);
    push_lit(&mut qpack, "hysteria-cc-rx", &rx_bps.to_string());
    push_lit(&mut qpack, "hysteria-padding", &random_ascii_padding(64, 256));

    let mut frame = Vec::with_capacity(qpack.len() + 8);
    encode_quic_varint(&mut frame, 0x01); // HTTP/3 HEADERS frame type
    encode_quic_varint(&mut frame, qpack.len() as u64);
    frame.extend_from_slice(&qpack);
    frame
}

/// RFC 7541 Appendix B Huffman codes for ASCII digits `'0'..='9'` (all 5 or 6 bits).
/// Used to verify `:status: 233` even when the HTTP/3 server Huffman-encodes header values
/// (e.g. Go `quic-go` encodes `"233"` as `[0x10, 0xc7]`).
fn huffman_decode_digits(bytes: &[u8]) -> Option<String> {
    // Digit codes from RFC 7541 Appendix B:
    // '0' = 00000 (5), '1' = 00001 (5), '2' = 00010 (5), '3' = 00011 (5),
    // '4' = 00100 (5), '5' = 00101 (5), '6' = 00110 (5), '7' = 00111 (5),
    // '8' = 01000 (5), '9' = 01001 (5)
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        acc = (acc << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            let code = ((acc >> (bits - 5)) & 0x1f) as u8;
            if code <= 9 {
                out.push((b'0' + code) as char);
                bits -= 5;
                acc &= (1u32 << bits) - 1;
            } else {
                // Remaining bits must be all-1 EOS padding (< 8 bits)
                let mask = (1u32 << bits) - 1;
                if bits <= 7 && (acc & mask) == mask {
                    return Some(out);
                }
                return None;
            }
        }
    }
    if bits > 0 {
        let mask = (1u32 << bits) - 1;
        if (acc & mask) != mask {
            return None;
        }
    }
    Some(out)
}

fn read_qpack_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= buf.len() {
        return None;
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (buf[*pos] & mask) as usize;
    *pos += 1;
    if val < mask as usize {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() || shift >= 28 {
            return None;
        }
        let b = buf[*pos];
        *pos += 1;
        val += ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

fn read_qpack_string<'a>(buf: &'a [u8], pos: &mut usize, prefix_bits: u8) -> Option<(bool, &'a [u8])> {
    if *pos >= buf.len() {
        return None;
    }
    let huffman = (buf[*pos] & (1u8 << prefix_bits)) != 0;
    let len = read_qpack_int(buf, pos, prefix_bits)?;
    if *pos + len > buf.len() {
        return None;
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Some((huffman, slice))
}

/// Extract `:status` code from an HTTP/3 QPACK header block (handles static table,
/// literal-with-name-ref, literal-with-literal-name, and RFC 7541 Huffman digit encoding).
fn parse_h3_status_code(qpack: &[u8]) -> Option<u16> {
    let mut pos = 0usize;
    // Required Insert Count (8-bit prefix) & Delta Base (7-bit prefix)
    let _ric = read_qpack_int(qpack, &mut pos, 8)?;
    let _db = read_qpack_int(qpack, &mut pos, 7)?;

    while pos < qpack.len() {
        let first = qpack[pos];
        if (first & 0x80) != 0 {
            // Indexed Field Line: 1 T index(6+)
            let is_static = (first & 0x40) != 0;
            let idx = read_qpack_int(qpack, &mut pos, 6)?;
            if is_static {
                let st = match idx {
                    24 => Some(103),
                    25 => Some(200),
                    26 => Some(304),
                    27 => Some(404),
                    28 => Some(503),
                    63 => Some(100),
                    64 => Some(204),
                    65 => Some(206),
                    66 => Some(302),
                    67 => Some(400),
                    68 => Some(403),
                    69 => Some(421),
                    70 => Some(425),
                    71 => Some(500),
                    _ => None,
                };
                if st.is_some() {
                    return st;
                }
            }
        } else if (first & 0xc0) == 0x40 {
            // Literal Field Line With Name Reference: 01 N T index(4+) + H len(7+) val
            let is_static = (first & 0x10) != 0;
            let idx = read_qpack_int(qpack, &mut pos, 4)?;
            let (huff, val) = read_qpack_string(qpack, &mut pos, 7)?;
            // Static table indices 24..=28 and 63..=71 all have name ":status"
            if is_static && ((24..=28).contains(&idx) || (63..=71).contains(&idx)) {
                let s = if huff {
                    huffman_decode_digits(val)?
                } else {
                    std::str::from_utf8(val).ok()?.to_string()
                };
                return s.parse::<u16>().ok();
            }
        } else if (first & 0xe0) == 0x20 {
            // Literal Field Line With Literal Name: 001 N H name_len(3+) name + H val_len(7+) val
            let (nhuff, nbytes) = read_qpack_string(qpack, &mut pos, 3)?;
            let (vhuff, vbytes) = read_qpack_string(qpack, &mut pos, 7)?;
            // ":status" in plain ASCII or RFC 7541 Huffman (`[0xb9, 0x49, 0x53, 0x39, 0xe4, 0xb8]`)
            let is_status = (!nhuff && nbytes == b":status")
                || (nhuff && nbytes == [0xb9, 0x49, 0x53, 0x39, 0xe4, 0xb8]);
            if is_status {
                let s = if vhuff {
                    huffman_decode_digits(vbytes)?
                } else {
                    std::str::from_utf8(vbytes).ok()?.to_string()
                };
                return s.parse::<u16>().ok();
            }
        } else if (first & 0xf0) == 0x10 {
            // Indexed Field Line With Post-Base Index
            let _ = read_qpack_int(qpack, &mut pos, 4)?;
        } else {
            // Literal Field Line With Post-Base Name Reference
            let _ = read_qpack_int(qpack, &mut pos, 3)?;
            let _ = read_qpack_string(qpack, &mut pos, 7)?;
        }
    }
    None
}

struct Hy2ConnState {
    _endpoint: Endpoint,
    /// Must keep HTTP/3 control stream open; dropping it sends FIN -> H3_CLOSED_CRITICAL_STREAM.
    _ctrl: SendStream,
    conn: Connection,
    created: Instant,
}

pub struct Hysteria2Outbound {
    node: Node,
    ctx: DialContext,
    state: Arc<Mutex<Option<Hy2ConnState>>>,
}

impl Hysteria2Outbound {
    pub fn new(node: Node, ctx: DialContext) -> Self {
        Self {
            node,
            ctx,
            state: Arc::new(Mutex::new(None)),
        }
    }

    async fn get_conn(&self) -> io::Result<Connection> {
        let hop_secs = self.node.hop_interval.unwrap_or(30).max(10) as u64;
        let has_hopping = self.node.ports.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
        let mut guard = self.state.lock().await;
        if let Some(ref st) = *guard {
            let expired = has_hopping && st.created.elapsed() > Duration::from_secs(hop_secs);
            if st.conn.close_reason().is_none() && !expired {
                return Ok(st.conn.clone());
            }
        }
        let port = pick_hop_port(self.node.ports.as_deref(), self.node.port);
        let salamander_psk = match self.node.obfs.as_deref() {
            Some(o) if o.eq_ignore_ascii_case("salamander") => self
                .node
                .obfs_password
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes()),
            _ => None,
        };
        let alpn_refs: Vec<&str> = if self.node.alpn.is_empty() {
            vec!["h3"]
        } else {
            self.node.alpn.iter().map(|s| s.as_str()).collect()
        };
        let (endpoint, conn) =
            connect_quic_endpoint(&self.node, &self.ctx, &alpn_refs, port, salamander_psk).await?;

        // Open HTTP/3 control stream (type 0x00 + empty SETTINGS frame 0x04 0x00) and KEEP IT ALIVE
        let mut ctrl = conn
            .open_uni()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("hy2 ctrl: {e}")))?;
        ctrl.write_all(&[0x00, 0x04, 0x00])
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("hy2 settings: {e}")))?;

        // Send HTTP/3 POST /auth on request stream
        let (mut s, mut r) = conn
            .open_bi()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("hy2 auth bi: {e}")))?;
        // 0 = unknown / auto bandwidth detection (matches Hysteria2 spec when `down` is unset)
        let rx_bps = self
            .node
            .down_mbps
            .map(|m| (m as u64).saturating_mul(125_000))
            .unwrap_or(0);
        let auth_frame =
            build_hy2_h3_auth_frame(self.node.password.as_deref().unwrap_or(""), rx_bps);
        s.write_all(&auth_frame)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("hy2 auth send: {e}")))?;
        let _ = s.finish();

        // Read HTTP/3 frames until HEADERS (0x01), skipping any GREASE/DATA frames if present
        let resp_hdr = loop {
            let ftype = read_quic_varint(&mut r).await?;
            let flen = read_quic_varint(&mut r).await? as usize;
            if flen > 16384 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Hysteria2 认证响应帧过大",
                ));
            }
            let mut payload = vec![0u8; flen];
            if flen > 0 {
                r.read_exact(&mut payload)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()))?;
            }
            if ftype == 0x01 {
                break payload;
            }
        };

        let status_code = parse_h3_status_code(&resp_hdr);
        if status_code != Some(233) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("Hysteria2 认证失败（状态码 {:?}，期望 233）", status_code),
            ));
        }

        *guard = Some(Hy2ConnState {
            _endpoint: endpoint,
            _ctrl: ctrl,
            conn: conn.clone(),
            created: Instant::now(),
        });
        Ok(conn)
    }
}

impl Outbound for Hysteria2Outbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "hysteria2"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let conn = self.get_conn().await?;
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, format!("hy2 bi: {e}")))?;
            let addr_str = target.to_string();
            let ab = addr_str.as_bytes();
            let pad = random_ascii_padding(64, 256);
            let pb = pad.as_bytes();
            let mut req = Vec::with_capacity(16 + ab.len() + pb.len());
            encode_quic_varint(&mut req, 0x401); // Hysteria2 TCPRequestID
            encode_quic_varint(&mut req, ab.len() as u64);
            req.extend_from_slice(ab);
            encode_quic_varint(&mut req, pb.len() as u64);
            req.extend_from_slice(pb);
            send.write_all(&req)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;

            // Read TCPResponse: status(1) + varint msg_len + msg + varint pad_len + pad
            let mut status = [0u8; 1];
            recv.read_exact(&mut status)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()))?;
            let msg_len = read_quic_varint(&mut recv).await? as usize;
            let mut msg = vec![0u8; msg_len.min(1024)];
            if msg_len > 0 {
                recv.read_exact(&mut msg)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()))?;
                if msg_len > 1024 {
                    let mut rem = vec![0u8; (msg_len - 1024).min(8192)];
                    let _ = recv.read_exact(&mut rem).await;
                }
            }
            let pad_len = read_quic_varint(&mut recv).await? as usize;
            if pad_len > 0 && pad_len <= 8192 {
                let mut pad = vec![0u8; pad_len];
                recv.read_exact(&mut pad)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()))?;
            }
            if status[0] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("hy2 err: {}", String::from_utf8_lossy(&msg)),
                ));
            }
            Ok(Box::new(QuicBiStream { send, recv }) as BoxStream)
        })
    }
}

pub struct TuicOutbound {
    node: Node,
    ctx: DialContext,
    uuid_bytes: [u8; 16],
    state: Arc<Mutex<Option<(Endpoint, Connection)>>>,
}

impl TuicOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Result<Self, String> {
        let uid_str = node.uuid.as_deref().unwrap_or("");
        let parsed =
            uuid::Uuid::parse_str(uid_str).map_err(|_| "TUIC v5 UUID 格式无效".to_string())?;
        Ok(Self {
            node,
            ctx,
            uuid_bytes: *parsed.as_bytes(),
            state: Arc::new(Mutex::new(None)),
        })
    }

    async fn get_conn(&self) -> io::Result<Connection> {
        let mut guard = self.state.lock().await;
        if let Some((_, ref conn)) = *guard {
            if conn.close_reason().is_none() {
                return Ok(conn.clone());
            }
        }
        let alpn_refs: Vec<&str> = if self.node.alpn.is_empty() {
            vec!["h3"]
        } else {
            self.node.alpn.iter().map(|s| s.as_str()).collect()
        };
        let (endpoint, conn) =
            connect_quic_endpoint(&self.node, &self.ctx, &alpn_refs, self.node.port, None).await?;

        // TUIC v5 Authenticate uni stream: ver(5) + cmd(0) + uuid(16) + token(32)
        let mut token = [0u8; 32];
        let pass = self.node.password.as_deref().unwrap_or("").as_bytes();
        conn.export_keying_material(&mut token, &self.uuid_bytes, pass)
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "TUIC exporter failed"))?;
        let mut auth = Vec::with_capacity(50);
        auth.push(0x05);
        auth.push(0x00);
        auth.extend_from_slice(&self.uuid_bytes);
        auth.extend_from_slice(&token);
        let mut uni = conn
            .open_uni()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("tuic auth uni: {e}")))?;
        uni.write_all(&auth)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let _ = uni.finish();

        *guard = Some((endpoint, conn.clone()));
        Ok(conn)
    }
}

impl Outbound for TuicOutbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "tuic"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let conn = self.get_conn().await?;
            let (mut send, recv) = conn
                .open_bi()
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, format!("tuic bi: {e}")))?;
            // TUIC v5 Connect: ver(5) + cmd(1) + tuic_addr
            let mut hdr = Vec::with_capacity(64);
            hdr.push(0x05);
            hdr.push(0x01);
            match target {
                TargetAddr::Domain(host, port) => {
                    let b = host.as_bytes();
                    let l = b.len().min(255);
                    hdr.push(0x00);
                    hdr.push(l as u8);
                    hdr.extend_from_slice(&b[..l]);
                    hdr.extend_from_slice(&port.to_be_bytes());
                }
                TargetAddr::Ip(SocketAddr::V4(v4)) => {
                    hdr.push(0x01);
                    hdr.extend_from_slice(&v4.ip().octets());
                    hdr.extend_from_slice(&v4.port().to_be_bytes());
                }
                TargetAddr::Ip(SocketAddr::V6(v6)) => {
                    hdr.push(0x02);
                    hdr.extend_from_slice(&v6.ip().octets());
                    hdr.extend_from_slice(&v6.port().to_be_bytes());
                }
            }
            send.write_all(&hdr)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
            Ok(Box::new(QuicBiStream { send, recv }) as BoxStream)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hy2_auth_frame_uses_qpack_post_index_20() {
        let frame = build_hy2_h3_auth_frame("secret123", 12_500_000);
        // Frame type = 0x01 (HEADERS), followed by varint len, then QPACK [0x00, 0x00, 0xd4, 0xd7, ...]
        assert_eq!(frame[0], 0x01);
        let qpack_start = if frame[1] < 64 { 2 } else { 3 };
        assert_eq!(&frame[qpack_start..qpack_start + 4], &[0x00, 0x00, 0xd4, 0xd7]);
    }

    #[test]
    fn qpack_status_decodes_plain_and_huffman_233() {
        // Literal with static name ref 25 (":status"), plain ASCII "233":
        // 0101_1111 (0x5f, 4-bit prefix=15) + (25-15=10=0x0a) + len=3 + "233"
        let plain = [0x00, 0x00, 0x5f, 0x0a, 0x03, b'2', b'3', b'3'];
        assert_eq!(parse_h3_status_code(&plain), Some(233));

        // Literal with static name ref 25 (":status"), Huffman-encoded "233" = [0x10, 0xc7]:
        // 0101_1111 + 0x0a + (0x80 | 2 = 0x82) + [0x10, 0xc7]
        let huff = [0x00, 0x00, 0x5f, 0x0a, 0x82, 0x10, 0xc7];
        assert_eq!(parse_h3_status_code(&huff), Some(233));

        // Static indexed 404 (index 27 -> 0xc0 | 27 = 0xdb)
        let not_found = [0x00, 0x00, 0xdb];
        assert_eq!(parse_h3_status_code(&not_found), Some(404));
    }

    #[test]
    fn salamander_roundtrip() {
        let psk = b"my-salamander-key";
        let plain = b"hello hysteria2 quic initial packet";
        let mut wire = salamander_encode(psk, plain);
        assert_eq!(wire.len(), 8 + plain.len());
        assert_ne!(&wire[8..], plain);
        let n = salamander_decode_in_place(psk, &mut wire).unwrap();
        assert_eq!(&wire[..n], plain);
    }
}
