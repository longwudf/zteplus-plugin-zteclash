mod config;
mod dns;
mod geosite;
mod groups;
mod health;
mod inbound;
mod netutil;
mod outbound;
mod quic_crypto;
mod reality;
mod rules;
mod shadowtls;
mod state;
mod sub;
mod telemetry;
mod tls;
mod transport;
mod web;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

fn main() {
    // Single-threaded Tokio runtime: ideal for ZTEPlus `cpu_affinity: "non_cpu0"` (single CPU1)
    // and keeps resident memory dramatically under the 8 MiB target!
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

    let roots_ok = tls::init_roots(&data_dir.to_string_lossy());
    eprintln!(
        "ZTEClash v1.0.5 starting (host CA roots loaded: {roots_ok})"
    );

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

    let state = state::AppState::init(lan_ip, upstream_dns, data_dir, assets_dir, bridge);

    let dns_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dns_port);
    let redir_addr = SocketAddr::new(lan_ip, redir_port);
    let web_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), admin_port);

    // Bind every mandatory socket before serving health or handing DNS to the router.
    let udp = tokio::net::UdpSocket::bind(dns_addr).await?;
    let tcp = tokio::net::TcpListener::bind(dns_addr).await?;
    let redir = tokio::net::TcpListener::bind(redir_addr).await?;
    let web = tokio::net::TcpListener::bind(web_addr).await?;
    let (health, udp_probe, tcp_probe, redir_probe) = health::Health::new();
    state.start_background_tasks();
    eprintln!("ZTEClash listening: web={web_addr} dns={dns_addr} redir={redir_addr}");
    // No detached core tasks. If any listener fails, stop serving /health and let
    // the host supervisor restore networking and restart this process.
    let result = tokio::select! {
        r = dns::run_dns_servers(udp, tcp, state.dns.clone(), udp_probe, tcp_probe) => r,
        r = inbound::run_redirect_server(redir, state.clone(), redir_probe) => r,
        r = web::run_web_server(web, state.clone(), std::sync::Arc::new(health)) => r,
        _ = wait_for_shutdown(&state) => Ok(()),
    };
    state.telemetry.disconnect_all();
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
                    _state.reload_from_disk();
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
