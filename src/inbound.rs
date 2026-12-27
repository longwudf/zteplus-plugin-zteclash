use crate::config::MixedConfig;
use crate::geosite::is_telegram_ip;
use crate::netutil::{get_original_dst, is_public_ip, sniff_client_hello, PrefixedStream, TargetAddr};
use crate::state::AppState;
use crate::groups::ProxyManager;
use crate::rules::RuleEngine;
use crate::outbound::Outbound;
use base64::Engine;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Transparent IPv4 TCP REDIRECT server (`$RPKG_LAN_IP:17943`).
pub async fn run_redirect_server(listener: TcpListener, state: Arc<AppState>, mut probe: crate::health::Inbox) -> io::Result<()> {
    loop {
        let (stream, peer) = tokio::select! {
            Some(ack) = probe.recv() => { let _ = ack.send(()); continue; },
            result = listener.accept() => result?,
        };
        let st = state.clone();
        let Ok(permit) = st.slots.clone().try_acquire_owned() else {
            st.telemetry.refused.fetch_add(1, Ordering::Relaxed);
            st.telemetry.failed.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_redirect_conn(stream, peer, st).await;
        });
    }
}

async fn handle_redirect_conn(
    client: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let orig = get_original_dst(&client)?;
    redirect_to(client, peer, orig, state).await
}

async fn redirect_to(
    mut client: TcpStream,
    peer: SocketAddr,
    orig: SocketAddr,
    state: Arc<AppState>,
) -> io::Result<()> {
    if orig.port() == 0 {
        return Ok(());
    }
    let client_ip = peer.ip().to_string();
    let client_mac = state.arp.lookup_mac(&client_ip);

    // Resolve Fake-IP (198.18.0.0/16) back to original domain
    let mut fake_ip_pin: Option<std::net::Ipv4Addr> = None;
    let mut domain = String::new();
    let mut via_tag = "透明分流";

    if let IpAddr::V4(v4) = orig.ip() {
        let oct = v4.octets();
        if oct[0] == 198 && oct[1] == 18 {
            if let Some(d) = state.dns.fake_pool.lock().unwrap().lookup_and_pin(v4) {
                domain = d;
                fake_ip_pin = Some(v4);
            } else {
                // Unmapped Fake-IP: reject safely
                return Ok(());
            }
        } else if is_telegram_ip(orig.ip()) {
            via_tag = "Telegram IP";
        }
    }

    // Ensure Fake-IP unpin on drop
    struct FakeUnpinGuard {
        state: Arc<AppState>,
        ip: Option<std::net::Ipv4Addr>,
    }
    impl Drop for FakeUnpinGuard {
        fn drop(&mut self) {
            if let Some(ip) = self.ip {
                self.state.dns.fake_pool.lock().unwrap().unpin(ip);
            }
        }
    }
    let _unpin = FakeUnpinGuard {
        state: state.clone(),
        ip: fake_ip_pin,
    };

    // Retain the original mapping for clients still holding a cached Fake-IP.
    let mapped_domain = domain.clone();

    // Optional OpenClash Traffic Sniffing (TLS SNI / HTTP Host)
    let sniff_cfg = state.config.read().unwrap().sniff.clone();
    let (prefix, sniffed_domain) = if sniff_cfg.enabled && (domain.is_empty() || sniff_cfg.override_destination) {
        sniff_client_hello(&mut client, sniff_cfg.sniff_tls, sniff_cfg.sniff_http).await
    } else {
        (Vec::new(), None)
    };
    if let Some(sd) = sniffed_domain {
        let skipped = sniff_cfg
            .skip_domains
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&sd));
        if !skipped && (domain.is_empty() || sniff_cfg.override_destination) {
            domain = sd;
            if fake_ip_pin.is_none() {
                via_tag = "嗅探分流";
            }
        }
    }

    if !state.rules.read().unwrap().enabled {
        if fake_ip_pin.is_none() && !is_telegram_ip(orig.ip()) {
            return Ok(());
        }
        domain = mapped_domain;
    }
    let target = if domain.is_empty() {
        TargetAddr::Ip(orig)
    } else {
        TargetAddr::Domain(domain, orig.port())
    };
    let route = FlowRoute {
        target,
        original_ip: fake_ip_pin.is_none().then_some(orig.ip()),
        client: peer.ip(),
        mac: client_mac,
        transparent: true,
    };
    forward_tcp(PrefixedStream::new(client, prefix), state, route, Protocol::Redirect(via_tag)).await
}

/// Mixed LAN Proxy Server (SOCKS5 + HTTP / HTTPS CONNECT on single port, e.g. 7890).
pub async fn run_mixed_server(
    listen_addr: SocketAddr,
    state: Arc<AppState>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
) -> io::Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            res = listener.accept() => {
                let (stream, peer) = match res {
                    Ok(v) => v,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let mixed_cfg = state.config.read().unwrap().mixed.clone();
                if !mixed_cfg.enabled {
                    continue;
                }
                if !mixed_cfg.allow_lan && peer.ip().to_string() != mixed_cfg.allowed_client {
                    continue;
                }
                let st = state.clone();
                let Ok(permit) = st.slots.clone().try_acquire_owned() else {
                    st.telemetry.refused.fetch_add(1, Ordering::Relaxed);
                    st.telemetry.failed.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_mixed_conn(stream, peer, st, mixed_cfg).await;
                });
            }
        }
    }
    Ok(())
}

fn verify_mixed_auth(cfg: &MixedConfig, user: &str, pass: &str) -> bool {
    if !cfg.require_auth {
        return true;
    }
    user == cfg.username && crate::tls::sha256_hex(pass.as_bytes()) == cfg.password_sha256
}

async fn handle_mixed_conn(
    mut client: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
    mixed_cfg: MixedConfig,
) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let mut first = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(6), client.read_exact(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mixed peek timeout"))??;

    if first[0] == 0x05 {
        handle_socks5(client, peer, state, mixed_cfg).await
    } else {
        handle_http_proxy(client, first[0], peer, state, mixed_cfg).await
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
    cfg: MixedConfig,
) -> io::Result<()> {
    let mut n_m = [0u8; 1];
    client.read_exact(&mut n_m).await?;
    let mut methods = vec![0u8; n_m[0] as usize];
    client.read_exact(&mut methods).await?;

    if cfg.require_auth {
        if !methods.contains(&2) {
            let _ = client.write_all(&[5, 0xff]).await;
            return Ok(());
        }
        client.write_all(&[5, 2]).await?;
        let mut vh = [0u8; 2];
        client.read_exact(&mut vh).await?;
        let mut ub = vec![0u8; vh[1] as usize];
        client.read_exact(&mut ub).await?;
        let mut pl = [0u8; 1];
        client.read_exact(&mut pl).await?;
        let mut pb = vec![0u8; pl[0] as usize];
        client.read_exact(&mut pb).await?;
        if !verify_mixed_auth(
            &cfg,
            std::str::from_utf8(&ub).unwrap_or(""),
            std::str::from_utf8(&pb).unwrap_or(""),
        ) {
            let _ = client.write_all(&[1, 1]).await;
            return Ok(());
        }
        client.write_all(&[1, 0]).await?;
    } else {
        client.write_all(&[5, 0]).await?;
    }

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 5 || req[1] != 1 {
        let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Ok(());
    }
    let target = match req[3] {
        1 => {
            let mut b = [0u8; 6];
            client.read_exact(&mut b).await?;
            let ip = std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))
        }
        3 => {
            let mut l = [0u8; 1];
            client.read_exact(&mut l).await?;
            let mut hb = vec![0u8; l[0] as usize];
            client.read_exact(&mut hb).await?;
            let mut pb = [0u8; 2];
            client.read_exact(&mut pb).await?;
            let host = String::from_utf8_lossy(&hb).to_ascii_lowercase();
            TargetAddr::Domain(host, u16::from_be_bytes(pb))
        }
        4 => {
            let mut b = [0u8; 18];
            client.read_exact(&mut b).await?;
            let mut ipb = [0u8; 16];
            ipb.copy_from_slice(&b[..16]);
            let ip = std::net::Ipv6Addr::from(ipb);
            let port = u16::from_be_bytes([b[16], b[17]]);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => {
            let _ = client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Ok(());
        }
    };

    if let Some(ip) = target.ip() {
        if !is_public_ip(ip) {
            let _ = client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Ok(());
        }
    }

    let route = FlowRoute::mixed(&state, target, peer.ip());
    forward_tcp(client, state, route, Protocol::Socks).await
}

async fn handle_http_proxy(
    mut client: TcpStream,
    first_byte: u8,
    peer: SocketAddr,
    state: Arc<AppState>,
    cfg: MixedConfig,
) -> io::Result<()> {
    let mut raw = vec![first_byte];
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(6), client.read(&mut tmp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http hdr timeout"))??;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 16384 {
            return Ok(());
        }
    };
    let hdr_str = std::str::from_utf8(&raw[..hdr_end]).unwrap_or("");
    let mut lines = hdr_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");

    if cfg.require_auth {
        let mut authed = false;
        for line in lines.clone() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("proxy-authorization") {
                    if let Some(b64) = v.trim().strip_prefix("Basic ").or_else(|| v.trim().strip_prefix("basic ")) {
                        if let Ok(dec) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                            if let Ok(s) = std::str::from_utf8(&dec) {
                                if let Some((u, p)) = s.split_once(':') {
                                    authed = verify_mixed_auth(&cfg, u, p);
                                }
                            }
                        }
                    }
                }
            }
        }
        if !authed {
            let _ = client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ZTEClash\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some(target) = TargetAddr::parse_host_port(uri, 443) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return Ok(());
        };
        if let Some(ip) = target.ip() {
            if !is_public_ip(ip) {
                let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
                return Ok(());
            }
        }
        let route = FlowRoute::mixed(&state, target, peer.ip());
        let client = PrefixedStream::new(client, raw[hdr_end..].to_vec());
        forward_tcp(client, state, route, Protocol::Connect).await?;
    } else if let Ok(u) = url::Url::parse(uri) {
        let host = u.host_str().unwrap_or("").to_string();
        let port = u.port().unwrap_or(80);
        let target = TargetAddr::Domain(host, port);
        // Rewrite request line to origin form and strip Proxy-* headers
        let path_q = if let Some(q) = u.query() {
            format!("{}?{q}", u.path())
        } else {
            u.path().to_string()
        };
        let mut rewritten = format!("{method} {path_q} HTTP/1.1\r\n");
        for line in lines {
            if line.is_empty() {
                break;
            }
            if !line.to_ascii_lowercase().starts_with("proxy-") {
                rewritten.push_str(line);
                rewritten.push_str("\r\n");
            }
        }
        rewritten.push_str("\r\n");
        let mut request = rewritten.into_bytes();
        request.extend_from_slice(&raw[hdr_end..]);
        let route = FlowRoute::mixed(&state, target, peer.ip());
        forward_tcp(client, state, route, Protocol::Http(request)).await?;
    }
    Ok(())
}

// Keep the actual rule inputs. A display hostname cannot distinguish an
// IP-only connection, a sniffed IP destination and a mapped Fake-IP.
#[cfg_attr(test, derive(Clone))]
pub struct FlowRoute {
    pub target: TargetAddr,
    original_ip: Option<IpAddr>,
    pub client: IpAddr,
    mac: Option<String>,
    transparent: bool,
}

impl FlowRoute {
    fn mixed(state: &AppState, target: TargetAddr, client: IpAddr) -> Self {
        Self {
            original_ip: target.ip(),
            target,
            client,
            mac: state.arp.lookup_mac(&client.to_string()),
            transparent: false,
        }
    }

    pub fn resolve(
        &self,
        rules: &RuleEngine,
        proxies: &ProxyManager,
        mixed: &MixedConfig,
        previous: Option<&[String]>,
    ) -> (Arc<dyn Outbound>, Vec<String>, String) {
        let domain = match &self.target {
            TargetAddr::Domain(h, _) => h.as_str(),
            TargetAddr::Ip(_) => "",
        };
        let fixed_exit = !self.transparent && !mixed.use_rules;
        let (target, rule) = if self.transparent && !rules.enabled {
            ("DIRECT".to_string(), "已暂停直连".to_string())
        } else if fixed_exit {
            let name = if mixed.exit_target.is_empty() { &rules.default_group } else { &mixed.exit_target };
            (name.clone(), "固定出口".to_string())
        } else {
            let d = rules.evaluate(domain, self.original_ip, self.target.port(), Some(self.client), self.mac.as_deref());
            (d.target, d.rule)
        };
        let ip_hint = (fixed_exit && domain.is_empty()).then(|| self.target.host_string());
        let hint = ip_hint.as_deref().unwrap_or(domain);
        let (outbound, chain) = proxies.resolve_route(&target, hint, previous);
        let desc = if chain.len() > 1 || fixed_exit {
            format!("{} → {}", rule, chain.join(" → "))
        } else {
            rule
        };
        (outbound, chain, desc)
    }
}

enum Protocol {
    Redirect(&'static str),
    Socks,
    Connect,
    Http(Vec<u8>),
}

async fn forward_tcp<C>(
    mut client: C,
    state: Arc<AppState>,
    route: FlowRoute,
    protocol: Protocol,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    let via = match protocol {
        Protocol::Redirect(tag) => tag,
        Protocol::Socks => "SOCKS5 代理",
        Protocol::Connect => "HTTP CONNECT",
        Protocol::Http(_) => "HTTP 代理",
    };
    // Resolve and subscribe synchronously on the single-threaded runtime.
    // A change during a slow dial must cancel that dial as well as live relays.
    let (outbound, chain, rule) = route.resolve(
        &state.rules.read().unwrap(),
        &state.proxies.read().unwrap(),
        &state.config.read().unwrap().mixed,
        None,
    );
    let target = route.target.clone();
    state.proxies.read().unwrap().note_use(&chain);
    let (id, up, down, mut close) = state.telemetry.register_flow(
        route, chain.clone(), outbound.name().to_string(), rule, via.to_string(),
    );
    let transfer = async {
        let dial = tokio::time::timeout(Duration::from_secs(10), outbound.dial_tcp(&target)).await;
        if !matches!(outbound.kind(), "direct" | "reject" | "reject-drop") {
            state.proxies.read().unwrap().record_dial(&chain, matches!(dial, Ok(Ok(_))));
        }
        let mut remote = match dial {
            Ok(Ok(s)) => s,
            _ => {
                state.telemetry.failed.fetch_add(1, Ordering::Relaxed);
                let error: &[u8] = match protocol {
                    Protocol::Redirect(_) => return Ok(()),
                    Protocol::Socks => &[5, 5, 0, 1, 0, 0, 0, 0, 0, 0],
                    _ => b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
                };
                return client.write_all(error).await;
            }
        };
        match protocol {
            Protocol::Redirect(_) => {}
            Protocol::Socks => client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?,
            Protocol::Connect => client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?,
            Protocol::Http(request) => remote.write_all(&request).await?,
        }
        state.telemetry.mark_connected(id);
        let (mut cr, mut cw) = tokio::io::split(client);
        let (mut rr, mut rw) = tokio::io::split(remote);
        let total = (outbound.kind() != "direct").then(|| state.clone());
        let _ = tokio::join!(
            copy_counted(&mut cr, &mut rw, up, total.clone(), true),
            copy_counted(&mut rr, &mut cw, down, total, false),
        );
        Ok(())
    };
    let result = tokio::select! {
        biased;
        _ = &mut close => Ok(()),
        result = transfer => result,
    };
    state.telemetry.finish_flow(id);
    result
}

async fn copy_counted<R, W>(
    r: &mut R,
    w: &mut W,
    flow_counter: Arc<AtomicU64>,
    state_opt: Option<Arc<AppState>>,
    is_up: bool,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 8192];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            let _ = w.shutdown().await;
            return Ok(());
        }
        w.write_all(&buf[..n]).await?;
        flow_counter.fetch_add(n as u64, Ordering::Relaxed);
        if let Some(ref st) = state_opt {
            if is_up {
                st.telemetry.up_total.fetch_add(n as u64, Ordering::Relaxed);
            } else {
                st.telemetry
                    .down_total
                    .fetch_add(n as u64, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod flow_tests {
    use super::*;
    use crate::config::*;

    struct LocalProbe;
    impl Outbound for LocalProbe {
        fn name(&self) -> &str {
            "B"
        }
        fn kind(&self) -> &str {
            "socks5"
        }
        fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> crate::outbound::DialFuture<'a> {
            Box::pin(async {
                let (client, mut server) = tokio::io::duplex(512);
                tokio::spawn(async move {
                    let mut req = [0; 512];
                    let n = server.read(&mut req).await.unwrap();
                    assert!(req[..n].starts_with(b"GET /generate_204 "));
                    server
                        .write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
                        .await
                        .unwrap();
                });
                Ok(Box::new(client) as crate::transport::BoxStream)
            })
        }
    }

    #[tokio::test]
    async fn failed_flows_trigger_early_probe_and_select_working_exit() {
        let dir = std::env::temp_dir().join(format!("probe-{}", rand::random::<u64>()));
        let state = AppState::init(
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1:53".parse().unwrap(),
            dir.clone(),
            dir,
            String::new(),
        );
        let mut cfg = AppConfig::default();
        cfg.enabled = true;
        cfg.mode = RunMode::Global;
        cfg.groups[1].url = "http://example.org/generate_204".into();
        cfg.sources.push(SubscriptionSource {
            id: "probe".into(),
            nodes: ["A", "B"]
                .iter()
                .map(|name| Node {
                    name: name.to_string(),
                    kind: "socks5".into(),
                    server: "127.0.0.1".into(),
                    port: 1080,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        });
        state.apply_config(cfg.clone(), false).unwrap();
        let mut manager = ProxyManager::build(&cfg, state.upstream_dns);
        // A cannot connect to a private relay. B responds in memory.
        manager.outbounds.insert("B".into(), Arc::new(LocalProbe));
        *manager.groups["AUTO"].last_check.write().unwrap() = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let pm = Arc::new(manager);
        *state.proxies.write().unwrap() = pm.clone();
        for attempt in 1..=3 {
            let (client, _peer) = tokio::io::duplex(128);
            let route = FlowRoute::mixed(
                &state,
                TargetAddr::Domain("example.org".into(), 443),
                "192.168.1.2".parse().unwrap(),
            );
            forward_tcp(client, state.clone(), route, Protocol::Connect)
                .await
                .unwrap();
            assert_eq!(
                pm.due_groups("PROXY").contains(&"AUTO".to_string()),
                attempt == 3
            );
        }
        state.schedule_checks();
        tokio::time::timeout(Duration::from_secs(2), async {
            while pm.resolve("PROXY", "").0.name() != "B" {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(pm.get_latencies()["A"], -1);
        assert!(pm.get_latencies()["B"] > 0);
        assert!(pm.due_groups("PROXY").is_empty());
    }

    #[tokio::test]
    async fn same_name_different_port_invalidates_only_changed_exit() {
        let dir = std::env::temp_dir().join(format!("audit-{}", rand::random::<u64>()));
        let s = AppState::init(
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1:53".parse().unwrap(),
            dir.clone(),
            dir,
            String::new(),
        );
        let mut c = AppConfig::default();
        c.enabled = true;
        c.mode = RunMode::Global;
        c.sources.push(SubscriptionSource {
            id: "sub".into(),
            enabled: true,
            nodes: vec![Node {
                name: "HK".into(),
                kind: "socks5".into(),
                server: "127.0.0.1".into(),
                port: 1080,
                ..Default::default()
            }],
            ..Default::default()
        });
        s.apply_config(c.clone(), false).unwrap();
        let f = FlowRoute {
            target: TargetAddr::Domain("example.com".into(), 443),
            original_ip: None,
            client: "192.168.1.55".parse().unwrap(),
            mac: None,
            transparent: true,
        };
        let (out, chain, rule) = f.resolve(
            &s.rules.read().unwrap(),
            &s.proxies.read().unwrap(),
            &c.mixed,
            None,
        );
        assert_eq!(out.name(), "HK");
        let (id, _, _, mut closed) =
            s.telemetry
                .register_flow(f, chain, out.name().into(), rule, "test".into());
        s.telemetry.mark_connected(id);
        s.apply_config(c.clone(), false).unwrap();
        assert!(closed.try_recv().is_err());
        c.sources[0].nodes[0].port = 2080;
        s.apply_config(c, false).unwrap();
        assert!(
            closed.try_recv().is_ok(),
            "old flow retained after endpoint change"
        );
    }
}
