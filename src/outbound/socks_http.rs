use super::{DialContext, DialFuture, Outbound};
use crate::config::Node;
use crate::netutil::{dial_tcp_resolved, TargetAddr};
use crate::transport::{wrap_tls, BoxStream};
use base64::Engine;
use std::io;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub struct DirectOutbound {
    upstream_dns: SocketAddr,
}

impl DirectOutbound {
    pub fn new(upstream_dns: SocketAddr) -> Self {
        Self { upstream_dns }
    }
}

impl Outbound for DirectOutbound {
    fn name(&self) -> &str {
        "DIRECT"
    }
    fn kind(&self) -> &str {
        "direct"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            match target {
                TargetAddr::Ip(sa) => {
                    let s = tokio::time::timeout(
                        std::time::Duration::from_secs(8),
                        tokio::net::TcpStream::connect(*sa),
                    )
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct timeout"))??;
                    let _ = s.set_nodelay(true);
                    Ok(Box::new(s) as BoxStream)
                }
                TargetAddr::Domain(host, port) => {
                    let (s, _) =
                        dial_tcp_resolved(host, *port, self.upstream_dns, "ipv4_first", false)
                            .await?;
                    Ok(Box::new(s) as BoxStream)
                }
            }
        })
    }
}

pub struct RejectOutbound {
    drop_silent: bool,
}

impl RejectOutbound {
    pub fn new(drop_silent: bool) -> Self {
        Self { drop_silent }
    }
}

impl Outbound for RejectOutbound {
    fn name(&self) -> &str {
        if self.drop_silent {
            "REJECT-DROP"
        } else {
            "REJECT"
        }
    }
    fn kind(&self) -> &str {
        "reject"
    }
    fn dial_tcp<'a>(&'a self, _target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "blocked by REJECT rule",
            ))
        })
    }
}

pub struct Socks5Outbound {
    node: Node,
    ctx: DialContext,
}

impl Socks5Outbound {
    pub fn new(node: Node, ctx: DialContext) -> Self {
        Self { node, ctx }
    }
}

impl Outbound for Socks5Outbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "socks5"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let mut stream = self.ctx.dial_server(&self.node.server, self.node.port).await?;
            if self.node.tls {
                stream = wrap_tls(
                    stream,
                    self.node.sni_or_server(),
                    &self.node.alpn,
                    self.ctx.pinned_sha256.as_deref(),
                    self.ctx.skip_verify,
                )
                .await?;
            }
            let has_auth = self
                .node
                .username
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            if has_auth {
                stream.write_all(&[5, 2, 0, 2]).await?;
            } else {
                stream.write_all(&[5, 1, 0]).await?;
            }
            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).await?;
            if reply[0] != 5 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad socks5 ver"));
            }
            if reply[1] == 2 {
                let u = self.node.username.as_deref().unwrap_or("").as_bytes();
                let p = self.node.password.as_deref().unwrap_or("").as_bytes();
                let mut auth = Vec::with_capacity(3 + u.len() + p.len());
                auth.push(1);
                auth.push(u.len().min(255) as u8);
                auth.extend_from_slice(&u[..u.len().min(255)]);
                auth.push(p.len().min(255) as u8);
                auth.extend_from_slice(&p[..p.len().min(255)]);
                stream.write_all(&auth).await?;
                stream.read_exact(&mut reply).await?;
                if reply[1] != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "socks5 auth failed",
                    ));
                }
            } else if reply[1] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "socks5 no acceptable auth",
                ));
            }
            let mut req = vec![5, 1, 0];
            req.extend_from_slice(&target.to_socks5_bytes());
            stream.write_all(&req).await?;
            stream.flush().await?;

            let mut hdr = [0u8; 4];
            stream.read_exact(&mut hdr).await?;
            if hdr[0] != 5 || hdr[1] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("socks5 connect err {}", hdr[1]),
                ));
            }
            match hdr[3] {
                1 => {
                    let mut b = [0u8; 6];
                    stream.read_exact(&mut b).await?;
                }
                4 => {
                    let mut b = [0u8; 18];
                    stream.read_exact(&mut b).await?;
                }
                3 => {
                    let mut l = [0u8; 1];
                    stream.read_exact(&mut l).await?;
                    let mut b = vec![0u8; l[0] as usize + 2];
                    stream.read_exact(&mut b).await?;
                }
                _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad socks5 atyp")),
            }
            Ok(stream)
        })
    }
}

pub struct HttpOutbound {
    node: Node,
    ctx: DialContext,
}

impl HttpOutbound {
    pub fn new(node: Node, ctx: DialContext) -> Self {
        Self { node, ctx }
    }
}

impl Outbound for HttpOutbound {
    fn name(&self) -> &str {
        &self.node.name
    }
    fn kind(&self) -> &str {
        "http"
    }
    fn dial_tcp<'a>(&'a self, target: &'a TargetAddr) -> DialFuture<'a> {
        Box::pin(async move {
            let mut stream = self.ctx.dial_server(&self.node.server, self.node.port).await?;
            if self.node.tls {
                stream = wrap_tls(
                    stream,
                    self.node.sni_or_server(),
                    &self.node.alpn,
                    self.ctx.pinned_sha256.as_deref(),
                    self.ctx.skip_verify,
                )
                .await?;
            }
            let addr = target.to_string();
            let mut req = format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n");
            if let Some(u) = self.node.username.as_deref().filter(|s| !s.is_empty()) {
                let p = self.node.password.as_deref().unwrap_or("");
                let cred =
                    base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}").as_bytes());
                req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
            }
            for (k, v) in &self.node.headers {
                req.push_str(&format!("{k}: {v}\r\n"));
            }
            req.push_str("\r\n");
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;

            let mut resp = Vec::with_capacity(256);
            let mut b = [0u8; 1];
            loop {
                stream.read_exact(&mut b).await?;
                resp.push(b[0]);
                if resp.ends_with(b"\r\n\r\n") {
                    break;
                }
                if resp.len() > 8192 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "http proxy header too large",
                    ));
                }
            }
            let line = std::str::from_utf8(&resp)
                .ok()
                .and_then(|s| s.lines().next())
                .unwrap_or("");
            if !line.contains(" 200 ") && !line.ends_with(" 200") {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("http connect rejected: {line}"),
                ));
            }
            Ok(stream)
        })
    }
}
