pub mod anytls;
pub mod quic;
pub mod shadowsocks;
pub mod snell;
pub mod socks_http;
pub mod trojan;
pub mod vless;
pub mod vmess;

use crate::config::Node;
use crate::netutil::{dial_tcp_resolved, TargetAddr};
use crate::transport::BoxStream;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

pub type DialFuture<'a> = Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send + 'a>>;

pub trait Outbound: Send + Sync {
    fn name(&self) -> &str;
    fn kind(&self) -> &str;
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a>;
}

#[derive(Clone)]
pub struct DialContext {
    pub upstream_dns: SocketAddr,
    pub family: String,
    pub pinned_sha256: Option<String>,
    pub skip_verify: bool,
    pub relay: Option<Arc<dyn Outbound>>,
}

impl DialContext {
    pub async fn dial_server(&self, host: &str, port: u16) -> io::Result<BoxStream> {
        if let Some(ref relay) = self.relay {
            let target = TargetAddr::Domain(host.to_string(), port);
            return relay.dial_tcp(&target).await;
        }
        let (stream, _) =
            dial_tcp_resolved(host, port, self.upstream_dns, &self.family, true).await?;
        Ok(Box::new(stream))
    }
}

pub fn build_outbound(node: Node, ctx: DialContext) -> Result<Arc<dyn Outbound>, String> {
    match node.kind.as_str() {
        "direct" => Ok(Arc::new(socks_http::DirectOutbound::new(ctx.upstream_dns))),
        "reject" => Ok(Arc::new(socks_http::RejectOutbound::new(false))),
        "reject-drop" => Ok(Arc::new(socks_http::RejectOutbound::new(true))),
        "socks5" => Ok(Arc::new(socks_http::Socks5Outbound::new(node, ctx))),
        "http" => Ok(Arc::new(socks_http::HttpOutbound::new(node, ctx))),
        "ss" => Ok(Arc::new(shadowsocks::ShadowsocksOutbound::new(node, ctx)?)),
        "trojan" => Ok(Arc::new(trojan::TrojanOutbound::new(node, ctx))),
        "vmess" => Ok(Arc::new(vmess::VmessOutbound::new(node, ctx)?)),
        "vless" => Ok(Arc::new(vless::VlessOutbound::new(node, ctx)?)),
        "anytls" => Ok(Arc::new(anytls::AnyTlsOutbound::new(node, ctx))),
        "hysteria2" => Ok(Arc::new(quic::Hysteria2Outbound::new(node, ctx))),
        "tuic" => Ok(Arc::new(quic::TuicOutbound::new(node, ctx)?)),
        "snell" => Ok(Arc::new(snell::SnellOutbound::new(node, ctx)?)),
        other => Err(format!("不支持的协议类型: {other}")),
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ProbeResult {
    pub millis: u64,
    pub connect_millis: u64,
}

/// Real end-to-end HTTPS 204 / HTTP connectivity probe through an Outbound adapter.
pub async fn probe_outbound(outbound: &dyn Outbound, test_url: &str) -> Result<ProbeResult, String> {
    let parsed = url::Url::parse(test_url)
        .unwrap_or_else(|_| url::Url::parse("https://www.gstatic.com/generate_204").unwrap());
    let host = parsed.host_str().unwrap_or("www.gstatic.com").to_string();
    let is_https = parsed.scheme() == "https";
    let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
    let path = if let Some(q) = parsed.query() {
        format!("{}?{}", parsed.path(), q)
    } else {
        parsed.path().to_string()
    };

    let target = TargetAddr::Domain(host.clone(), port);
    let started = Instant::now();
    let stream = tokio::time::timeout(Duration::from_secs(10), outbound.dial_tcp(&target))
        .await
        .map_err(|_| "连接节点超时".to_string())?
        .map_err(|e| format!("连接节点失败 · {}", friendly_err(&e)))?;
    let connect_millis = started.elapsed().as_millis() as u64;

    let mut io_stream = if is_https {
        tokio::time::timeout(
            Duration::from_secs(9),
            crate::transport::wrap_tls(stream, &host, &["http/1.1".to_string()], None, false),
        )
        .await
        .map_err(|_| format!("经节点访问 {host} TLS 握手超时"))?
        .map_err(|e| format!("经节点访问 {host} · {}", friendly_err(&e)))?
    } else {
        stream
    };

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZTEClash/1.0\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(Duration::from_secs(5), io_stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| "发送测速请求超时".to_string())?
        .map_err(|_| "发送测速请求失败".to_string())?;
    let _ = io_stream.flush().await;

    // Status lines can arrive in several TCP segments. A fast HTTP error
    // must not win an automatic latency test.
    let mut response = BufReader::with_capacity(256, io_stream.take(512));
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(6), response.read_line(&mut line))
        .await
        .map_err(|_| "等待测试响应超时".to_string())?
        .map_err(|_| "读取测试响应失败".to_string())?;
    let mut parts = line.split_ascii_whitespace();
    let valid_http = matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1" | "HTTP/2"));
    let code = parts.next().and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
    if !valid_http || !line.ends_with('\n') || !(200..400).contains(&code)
        || (test_url.contains("generate_204") && !matches!(code, 200 | 204)) {
        return Err("测试站点未返回预期状态码".into());
    }
    Ok(ProbeResult {
        millis: started.elapsed().as_millis().max(1) as u64,
        connect_millis,
    })
}

pub fn friendly_err(e: &io::Error) -> String {
    let s = e.to_string();
    if s.contains("certificate fingerprints do not match") {
        "证书 SHA-256 指纹不匹配，请核实服务端是否换证".into()
    } else if s.contains("UnknownIssuer") || s.contains("unknown authority") {
        "TLS 证书不受信任（自签名证书请绑定 SHA-256 指纹）".into()
    } else if s.contains("NotValidForName") {
        "TLS 证书与域名不匹配".into()
    } else if s.contains("Expired") {
        "TLS 证书已过期，请核对路由器时间".into()
    } else if e.kind() == io::ErrorKind::TimedOut {
        "连接超时".into()
    } else if e.kind() == io::ErrorKind::ConnectionRefused {
        "目标拒绝连接".into()
    } else {
        s.chars().take(120).collect()
    }
}
