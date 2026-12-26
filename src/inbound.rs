use crate::config::MixedConfig;
use crate::geosite::is_telegram_ip;
use crate::netutil::{get_original_dst, is_public_ip, sniff_client_hello, PrefixedStream, TargetAddr};
use crate::state::AppState;
use crate::transport::BoxStream;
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
    mut client: TcpStream,
    peer: SocketAddr,
    state: Arc<AppState>,
) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let orig = get_original_dst(&client)?;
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

    let enabled = state.config.read().unwrap().enabled;
    let rules = state.rules.read().unwrap().clone();
    let proxies = state.proxies.read().unwrap().clone();

    let (outbound, rule_desc, display_host) = if !enabled {
        if fake_ip_pin.is_none() && !is_telegram_ip(orig.ip()) {
            return Ok(());
        }
        domain = mapped_domain;
        let (ob, _) = proxies.resolve("DIRECT", "");
        let host = if domain.is_empty() { orig.ip().to_string() } else { domain.clone() };
        (ob, "已暂停直连".to_string(), host)
    } else {
        let decision = rules.evaluate(
            &domain,
            if fake_ip_pin.is_some() { None } else { Some(orig.ip()) },
            orig.port(),
            Some(peer.ip()),
            client_mac.as_deref(),
        );
        let (ob, chain) = proxies.resolve(&decision.target, &domain);
        let host = if domain.is_empty() {
            orig.ip().to_string()
        } else {
            domain.clone()
        };
        let rdesc = if chain.len() > 1 {
            format!("{} → {}", decision.rule, chain.join(" → "))
        } else {
            decision.rule
        };
        (ob, rdesc, host)
    };

    let target = if !domain.is_empty() {
        TargetAddr::Domain(domain, orig.port())
    } else {
        TargetAddr::Ip(orig)
    };

    let remote = match tokio::time::timeout(Duration::from_secs(10), outbound.dial_tcp(&target)).await {
        Ok(Ok(s)) => s,
        _ => {
            state.telemetry.failed.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    };

    let client_stream = PrefixedStream::new(client, prefix);
    relay_bidirectional(
        client_stream,
        remote,
        state,
        client_ip,
        display_host,
        orig.port(),
        outbound.name().to_string(),
        rule_desc,
        via_tag.to_string(),
        outbound.kind() == "direct",
    )
    .await;
    Ok(())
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

    let (outbound, rule_desc) = resolve_mixed_outbound(&state, &cfg, &target, peer.ip());
    let remote = match tokio::time::timeout(Duration::from_secs(10), outbound.dial_tcp(&target)).await {
        Ok(Ok(s)) => s,
        _ => {
            state.telemetry.failed.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Ok(());
        }
    };
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    relay_bidirectional(
        client,
        remote,
        state,
        peer.ip().to_string(),
        target.host_string(),
        target.port(),
        outbound.name().to_string(),
        rule_desc,
        "SOCKS5 代理".into(),
        outbound.kind() == "direct",
    )
    .await;
    Ok(())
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
        let (outbound, rule_desc) = resolve_mixed_outbound(&state, &cfg, &target, peer.ip());
        let remote = match tokio::time::timeout(Duration::from_secs(10), outbound.dial_tcp(&target)).await {
            Ok(Ok(s)) => s,
            _ => {
                state.telemetry.failed.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return Ok(());
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let leftover = raw[hdr_end..].to_vec();
        relay_bidirectional(
            PrefixedStream::new(client, leftover),
            remote,
            state,
            peer.ip().to_string(),
            target.host_string(),
            target.port(),
            outbound.name().to_string(),
            rule_desc,
            "HTTP CONNECT".into(),
            outbound.kind() == "direct",
        )
        .await;
    } else if let Ok(u) = url::Url::parse(uri) {
        let host = u.host_str().unwrap_or("").to_string();
        let port = u.port().unwrap_or(80);
        let target = TargetAddr::Domain(host.clone(), port);
        let (outbound, rule_desc) = resolve_mixed_outbound(&state, &cfg, &target, peer.ip());
        let mut remote = match tokio::time::timeout(Duration::from_secs(10), outbound.dial_tcp(&target)).await {
            Ok(Ok(s)) => s,
            _ => {
                state.telemetry.failed.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return Ok(());
            }
        };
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
        let _ = remote.write_all(rewritten.as_bytes()).await;
        if hdr_end < raw.len() {
            let _ = remote.write_all(&raw[hdr_end..]).await;
        }
        relay_bidirectional(
            client,
            remote,
            state,
            peer.ip().to_string(),
            host,
            port,
            outbound.name().to_string(),
            rule_desc,
            "HTTP 代理".into(),
            outbound.kind() == "direct",
        )
        .await;
    }
    Ok(())
}

fn resolve_mixed_outbound(
    state: &Arc<AppState>,
    cfg: &MixedConfig,
    target: &TargetAddr,
    client_ip: IpAddr,
) -> (Arc<dyn crate::outbound::Outbound>, String) {
    let proxies = state.proxies.read().unwrap().clone();
    if cfg.use_rules {
        let rules = state.rules.read().unwrap().clone();
        let mac = state.arp.lookup_mac(&client_ip.to_string());
        let domain = match target {
            TargetAddr::Domain(h, _) => h.as_str(),
            TargetAddr::Ip(_) => "",
        };
        let dec = rules.evaluate(domain, target.ip(), target.port(), Some(client_ip), mac.as_deref());
        let (ob, chain) = proxies.resolve(&dec.target, domain);
        let desc = if chain.len() > 1 {
            format!("{} → {}", dec.rule, chain.join(" → "))
        } else {
            dec.rule
        };
        (ob, desc)
    } else {
        let target_name = if cfg.exit_target.is_empty() {
            state.config.read().unwrap().default_group.clone()
        } else {
            cfg.exit_target.clone()
        };
        let (ob, chain) = proxies.resolve(&target_name, &target.host_string());
        (ob, format!("固定出口 → {}", chain.join(" → ")))
    }
}

async fn relay_bidirectional<C>(
    client: C,
    remote: BoxStream,
    state: Arc<AppState>,
    client_ip: String,
    host: String,
    port: u16,
    node: String,
    rule: String,
    via: String,
    is_direct: bool,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (flow_id, up_c, down_c, mut close_rx) =
        state
            .telemetry
            .register_flow(client_ip, host, port, node, rule, via);

    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut rr, mut rw) = tokio::io::split(remote);

    let up_total = if is_direct {
        None
    } else {
        Some(state.clone())
    };
    let down_total = if is_direct {
        None
    } else {
        Some(state.clone())
    };

    let c2r = copy_counted(&mut cr, &mut rw, up_c, up_total, true);
    let r2c = copy_counted(&mut rr, &mut cw, down_c, down_total, false);

    tokio::select! {
        _ = async {
            let _ = tokio::join!(c2r, r2c);
        } => {}
        _ = &mut close_rx => {}
    }

    state.telemetry.finish_flow(flow_id);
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
