use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::{is_public_ip, resolve_host_ips, TargetAddr};
use crate::quic_crypto::PureQuicClientConfig;
use crate::transport::BoxStream;
use blake2::{Blake2b, Digest};
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, TransportConfig};
use rand::RngCore;
use std::io;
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

/// Salamander obfuscation XOR helper (BLAKE2b-256(psk || salt8)).
#[allow(dead_code)]
pub fn salamander_obfs(psk: &[u8], payload: &[u8]) -> Vec<u8> {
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

async fn connect_quic_endpoint(
    node: &Node,
    ctx: &DialContext,
    alpn: &[&str],
    port: u16,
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
    client_cfg.transport_config(Arc::new(tp));

    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    let mut endpoint = Endpoint::new(
        quinn::EndpointConfig::new(Arc::new(crate::quic_crypto::PureHmacKey::random())),
        None,
        std_sock,
        Arc::new(quinn::TokioRuntime),
    )?;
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

/// Minimal HTTP/3 QPACK literal header encoder for Hysteria2 `POST https://hysteria/auth`.
fn build_hy2_h3_auth_frame(password: &str, rx_bps: u64) -> Vec<u8> {
    let mut qpack = vec![0x00, 0x00]; // Required Insert Count = 0, Delta Base = 0
    // Static table hits:
    // :method = POST -> 0xd1 (index 20)
    // :scheme = https -> 0xd7 (index 23)
    qpack.push(0xd1);
    qpack.push(0xd7);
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
    push_lit(&mut qpack, "hysteria-padding", "zteclash-pad-12345678");

    let mut frame = Vec::with_capacity(qpack.len() + 8);
    encode_quic_varint(&mut frame, 0x01); // HTTP/3 HEADERS frame type
    encode_quic_varint(&mut frame, qpack.len() as u64);
    frame.extend_from_slice(&qpack);
    frame
}

struct Hy2ConnState {
    _endpoint: Endpoint,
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
        let (endpoint, conn) = connect_quic_endpoint(&self.node, &self.ctx, &["h3"], port).await?;

        // Open HTTP/3 control stream (type 0x00 + empty SETTINGS frame 0x04 0x00)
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
        let rx_bps = (self.node.down_mbps.unwrap_or(100) as u64) * 125_000;
        let auth_frame =
            build_hy2_h3_auth_frame(self.node.password.as_deref().unwrap_or(""), rx_bps);
        s.write_all(&auth_frame)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("hy2 auth send: {e}")))?;
        let _ = s.finish();

        // Verify HTTP/3 HEADERS response contains status 233
        let ftype = read_quic_varint(&mut r).await?;
        let flen = read_quic_varint(&mut r).await? as usize;
        if ftype != 0x01 || flen > 8192 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Hysteria2 认证响应无效",
            ));
        }
        let mut resp_hdr = vec![0u8; flen];
        r.read_exact(&mut resp_hdr)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e.to_string()))?;
        // Check for literal "233" status bytes anywhere in QPACK header block
        if !resp_hdr.windows(3).any(|w| w == b"233") {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Hysteria2 密码认证失败（非 233 响应）",
            ));
        }

        *guard = Some(Hy2ConnState {
            _endpoint: endpoint,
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
            let mut req = Vec::with_capacity(16 + ab.len());
            encode_quic_varint(&mut req, 0x401); // Hysteria2 TCPRequestID
            encode_quic_varint(&mut req, ab.len() as u64);
            req.extend_from_slice(ab);
            encode_quic_varint(&mut req, 0); // padding len = 0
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
            }
            let pad_len = read_quic_varint(&mut recv).await? as usize;
            if pad_len > 0 && pad_len <= 4096 {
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
            connect_quic_endpoint(&self.node, &self.ctx, &alpn_refs, self.node.port).await?;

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
