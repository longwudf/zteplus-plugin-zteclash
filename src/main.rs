mod state;
mod web;
use rillroute_core::{dns, geosite, netutil, outbound, rules, tls, transport};
use state::{config, sub};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

struct CliArgs {
    web_addr: SocketAddr,
    dns_addr: SocketAddr,
    redir_addr: SocketAddr,
    lan_ip: IpAddr,
    upstream_dns: SocketAddr,
    data_dir: PathBuf,
    assets_dir: PathBuf,
    lan_bridge: String,
}

use rillroute_core::telemetry::HostDevice;
use std::{
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
fn main() {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--version")
    {
        println!("ZTEClash {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    // Single-threaded Tokio runtime: ideal for ZTEPlus `cpu_affinity: "non_cpu0"` (single CPU1)
    // Connection limits are selected separately by the host resource profile.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("failed to create tokio runtime");

    if let Err(e) = rt.block_on(async_main()) {
        eprintln!("Core service failed: {e}");
        std::process::exit(1);
    }
}

async fn async_main() -> std::io::Result<()> {
    let data_dir = std::env::var("RPKG_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("./data"));
    let pkg_dir = std::env::var("RPKG_PKG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    let assets_dir = pkg_dir.join("assets");
    let _ = std::fs::create_dir_all(&data_dir);

    let lan_ip: IpAddr = std::env::var("RPKG_LAN_IP")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let upstream_dns: SocketAddr = std::env::var("RPKG_UPSTREAM_DNS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            let port = std::env::var("RPKG_DNS_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(53);
            SocketAddr::new(lan_ip, port)
        });

    let admin_port: u16 = std::env::var("RPKG_ADMIN_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(9187);

    let dns_port: u16 = std::env::var("RPKG_PLUGIN_DNS_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1157);

    let redir_port: u16 = std::env::var("RPKG_REDIRECT_TCP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(17943);

    let bridge = std::env::var("RPKG_LAN_BRIDGE").unwrap_or_default();

    let dns_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dns_port);
    let redir_addr = SocketAddr::new(lan_ip, redir_port);
    let web_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), admin_port);

    let cli = CliArgs {
        web_addr,
        dns_addr,
        redir_addr,
        lan_ip,
        upstream_dns,
        data_dir,
        assets_dir,
        lan_bridge: bridge,
    };
    let web = tokio::net::TcpListener::bind(cli.web_addr).await?;
    let state = state::AppState::init(cli)
        .await
        .map_err(std::io::Error::other)?;
    eprintln!(
        concat!(
            "ZTEClash ",
            env!("CARGO_PKG_VERSION"),
            " starting, host CA loaded: {}"
        ),
        state.roots_loaded
    );
    let result = tokio::select! {
        r=web::run_web_server(web,state.clone())=>r,
        _=state.background()=>Err(std::io::Error::other("监听器退出")),
        _=report(&state)=>Err(std::io::Error::other("上报任务退出")),
        _=wait_for_shutdown(&state)=>Ok(()),
    };
    state.engine.shutdown().await;
    result
}
async fn wait_for_shutdown(_state: &std::sync::Arc<state::AppState>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("sigterm");
        let mut sigint = signal(SignalKind::interrupt()).expect("sigint");
        let mut sighup = signal(SignalKind::hangup()).expect("sighup");
        loop {
            tokio::select! {
                _ = sigterm.recv() => break,
                _ = sigint.recv() => break,
                _ = sighup.recv() => {
                    if let Err(e)=_state.reload_from_disk().await{_state.engine.telemetry().log("错误","重载",&e);}
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn report(st2: &Arc<state::AppState>) {
    let mut iv = tokio::time::interval(Duration::from_secs(30));
    loop {
        iv.tick().await;
        // Report sanitized concise status to ZTEPlus plugin card & MCP
        let (enabled, mode, default_grp, active_exit) = {
            let cfg = st2.config.read().unwrap();
            let pm = st2.engine.proxies();
            let (ob, _) = pm.resolve_route(cfg.active_target(), "", Some(&[]));
            (
                cfg.enabled,
                cfg.mode.label().to_string(),
                cfg.default_group.clone(),
                ob.name().to_string(),
            )
        };
        let (rss, _) = state::read_process_memory();
        let rss_mb = (rss as f64) / (1024.0 * 1024.0);
        let active = st2.engine.telemetry().active.load(Ordering::Relaxed);
        let state_txt = if enabled {
            format!("{mode} · {active_exit} · {active} 连接 · {rss_mb:.1} MiB")
        } else {
            format!("已暂停 · {rss_mb:.1} MiB")
        };
        report_host_summary(
            state_txt,
            vec![
                ("模式", mode),
                ("主组", default_grp),
                ("出口", active_exit),
                ("连接", active.to_string()),
                ("内存", format!("{rss_mb:.1} MiB")),
            ],
        )
        .await;
    }
}
/// Push concise live status summary to ZTEPlus host API (`$RPKG_HOST_API/v1/summary`).
pub async fn report_host_summary(summary_text: String, metrics: Vec<(&str, String)>) {
    let Ok(base) = std::env::var("RPKG_HOST_API") else {
        return;
    };
    let Ok(token) = std::env::var("RPKG_HOST_TOKEN") else {
        return;
    };
    if base.is_empty() || token.is_empty() {
        return;
    }
    let mut map = serde_json::Map::new();
    for (k, v) in metrics.into_iter().take(6) {
        map.insert(k.to_string(), serde_json::Value::String(v));
    }
    let body = serde_json::json!({
        "summary": summary_text.chars().take(240).collect::<String>(),
        "metrics": map,
    })
    .to_string();
    let _ = host_api_request(
        "POST",
        &format!("{}/v1/summary", base.trim_end_matches('/')),
        &token,
        Some(&body),
    )
    .await;
}

/// Fetch LAN device list from ZTEPlus host API (`$RPKG_HOST_API/v1/devices`).
pub async fn fetch_host_devices() -> Vec<HostDevice> {
    let Ok(base) = std::env::var("RPKG_HOST_API") else {
        return Vec::new();
    };
    let Ok(token) = std::env::var("RPKG_HOST_TOKEN") else {
        return Vec::new();
    };
    if base.is_empty() || token.is_empty() {
        return Vec::new();
    }
    let Ok(resp) = host_api_request(
        "GET",
        &format!("{}/v1/devices", base.trim_end_matches('/')),
        &token,
        None,
    )
    .await
    else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&resp) else {
        return Vec::new();
    };
    let arr = v
        .get("devices")
        .and_then(|d| d.as_array())
        .or_else(|| v.as_array());
    let mut out = Vec::new();
    if let Some(items) = arr {
        for item in items {
            let ip = item
                .get("ip")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let mac = item
                .get("mac")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let name = item
                .get("name")
                .or_else(|| item.get("hostname"))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let online = item.get("online").and_then(|x| x.as_bool()).unwrap_or(true);
            if !ip.is_empty() || !mac.is_empty() {
                out.push(HostDevice {
                    ip,
                    mac,
                    name,
                    online,
                });
            }
        }
    }
    out
}

async fn host_api_request(
    method: &str,
    full_url: &str,
    token: &str,
    body: Option<&str>,
) -> Result<String, ()> {
    let u = url::Url::parse(full_url).map_err(|_| ())?;
    let host = u.host_str().ok_or(())?;
    if host != "127.0.0.1" && host != "localhost" {
        return Err(());
    }
    let port = u.port().unwrap_or(80);
    let path = u.path();
    let mut s = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect((host, port)))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n"
    );
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.map_err(|_| ())?;
    if !body_bytes.is_empty() {
        s.write_all(body_bytes).await.map_err(|_| ())?;
    }
    let mut raw = Vec::with_capacity(2048);
    let _ = tokio::time::timeout(
        Duration::from_secs(3),
        s.take(512 * 1024).read_to_end(&mut raw),
    )
    .await;
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or(())?;
    String::from_utf8(raw[pos + 4..].to_vec()).map_err(|_| ())
}
