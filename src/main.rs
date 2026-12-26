mod config;
mod dns;
mod geosite;
mod groups;
mod inbound;
mod netutil;
mod outbound;
mod quic_crypto;
mod rules;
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

    rt.block_on(async_main());
}

async fn async_main() {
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
        "ZTEClash v1.0.0 starting (host CA roots loaded: {roots_ok})"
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
    state.start_background_tasks();

    let dns_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dns_port);
    let redir_addr = SocketAddr::new(lan_ip, redir_port);
    let web_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), admin_port);

    eprintln!(
        "ZTEClash listening: web={web_addr} dns={dns_addr} redir={redir_addr} upstream_dns={upstream_dns}"
    );

    let dns_state = state.dns.clone();
    tokio::spawn(async move {
        if let Err(e) = dns::run_dns_servers(dns_addr, dns_state).await {
            eprintln!("DNS server error: {e}");
        }
    });

    let redir_state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = inbound::run_redirect_server(redir_addr, redir_state).await {
            eprintln!("Redirect server error: {e}");
        }
    });

    let web_state = state.clone();
    tokio::spawn(async move {
        if let Err(e) = web::run_web_server(web_addr, web_state).await {
            eprintln!("Web server error: {e}");
        }
    });

    // Signal handling: SIGTERM/SIGINT graceful exit, SIGHUP hot config reload (Unix)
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
                    state.reload_from_disk();
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    eprintln!("ZTEClash shutting down cleanly");
    state.telemetry.disconnect_all();
}
