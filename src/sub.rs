use crate::config::{
    CustomRule, DownloadOptions, GroupKind, LoadBalanceStrategy, Node, ProxyGroupConfig,
    RuleProviderConfig, SubscriptionUsage,
};
use crate::netutil::{dial_tcp_resolved, is_public_ip, is_valid_hostname, TargetAddr};
use crate::outbound::Outbound;
use crate::transport::{wrap_tls, BoxStream};
use base64::Engine;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ParsedBundle {
    pub nodes: Vec<Node>,
    pub groups: Vec<ProxyGroupConfig>,
    pub rules: Vec<CustomRule>,
    pub providers: Vec<RuleProviderConfig>,
    pub fake_ip_filter: Vec<String>,
    pub hosts: HashMap<String, String>,
    pub skipped: usize,
    pub format: String,
    pub usage: SubscriptionUsage,
}

pub fn apply_github_proxy(url: &str, proxy_prefix: &str) -> String {
    let p = proxy_prefix.trim();
    if p.is_empty() || !p.starts_with("https://") {
        return url.to_string();
    }
    let is_gh = url.starts_with("https://raw.githubusercontent.com/")
        || url.starts_with("https://github.com/")
        || url.starts_with("https://gist.githubusercontent.com/");
    if !is_gh {
        return url.to_string();
    }
    let base = p.trim_end_matches('/');
    format!("{base}/{url}")
}

/// Fetch HTTPS URL (direct or via outbound proxy) with safe redirect policy & Subscription-Userinfo parsing.
pub async fn fetch_https(
    url_str: &str,
    opts: &DownloadOptions,
    upstream_dns: SocketAddr,
    via_proxy: Option<&dyn Outbound>,
) -> Result<(Vec<u8>, SubscriptionUsage), String> {
    let mut current_url = url_str.trim().to_string();
    let initial = url::Url::parse(&current_url).map_err(|_| "订阅 URL 格式无效".to_string())?;
    if initial.scheme() != "https" || initial.host_str().is_none() || current_url.len() > 4096 {
        return Err("仅支持 HTTPS 订阅地址".into());
    }
    let origin_host = initial.host_str().unwrap().to_ascii_lowercase();
    let max_hops = if opts.follow_https && via_proxy.is_none() { 8 } else { 3 };
    let ua = match opts.user_agent.trim() {
        "sing-box" => "sing-box/1.10.0",
        "clash-meta" => "clash.meta/1.19.20",
        "clash" | "Clash" => "Clash",
        "" | "openclash" => "clash-verge/v2.4.5",
        other => other,
    };

    for hop in 0..=max_hops {
        let u = url::Url::parse(&current_url).map_err(|_| "跳转 URL 无效".to_string())?;
        if u.scheme() != "https" {
            return Err("拒绝跳转到非 HTTPS 地址".into());
        }
        let host = u.host_str().ok_or("缺少主机名")?.to_ascii_lowercase();
        let port = u.port().unwrap_or(443);
        if hop > 0 && !opts.follow_https {
            let extra = opts.redirect_host.trim().to_ascii_lowercase();
            if host != origin_host && (extra.is_empty() || host != extra) {
                return Err(format!("跳转目标域名 {host} 不在允许列表（可开启允许公网 HTTPS 自动跳转）"));
            }
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !is_public_ip(ip) {
                return Err("拒绝访问非公网地址".into());
            }
        }

        let stream: BoxStream = if let Some(proxy) = via_proxy {
            let target = TargetAddr::Domain(host.clone(), port);
            tokio::time::timeout(Duration::from_secs(12), proxy.dial_tcp(&target))
                .await
                .map_err(|_| "经代理连接订阅服务器超时".to_string())?
                .map_err(|e| format!("经代理连接订阅失败: {e}"))?
        } else {
            let (tcp, _) = tokio::time::timeout(
                Duration::from_secs(10),
                dial_tcp_resolved(&host, port, upstream_dns, &opts.family, true),
            )
            .await
            .map_err(|_| "直连订阅服务器超时".to_string())?
            .map_err(|e| format!("直连订阅失败: {e}"))?;
            Box::new(tcp)
        };

        let mut tls = tokio::time::timeout(
            Duration::from_secs(10),
            wrap_tls(stream, &host, &["http/1.1".to_string()], None, false),
        )
        .await
        .map_err(|_| "订阅服务器 TLS 握手超时".to_string())?
        .map_err(|e| format!("订阅 TLS 验证失败: {e}"))?;

        let path_q = if let Some(q) = u.query() {
            format!("{}?{q}", u.path())
        } else {
            u.path().to_string()
        };
        let mut extra_hdrs = String::new();
        for h in &opts.custom_headers {
            if let Some((k, v)) = h.split_once(':') {
                let kk = k.trim();
                let vv = v.trim();
                let kl = kk.to_ascii_lowercase();
                if !kk.is_empty()
                    && !vv.contains('\r')
                    && !vv.contains('\n')
                    && !kk.contains('\r')
                    && !kk.contains('\n')
                    && !matches!(kl.as_str(), "host" | "connection" | "content-length" | "transfer-encoding")
                {
                    extra_hdrs.push_str(kk);
                    extra_hdrs.push_str(": ");
                    extra_hdrs.push_str(vv);
                    extra_hdrs.push_str("\r\n");
                }
            }
        }
        let req = format!(
            "GET {path_q} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\nAccept-Encoding: identity\r\n{extra_hdrs}Connection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("发送订阅请求失败: {e}"))?;
        let _ = tls.flush().await;

        let mut raw = Vec::with_capacity(16384);
        let mut chunk = [0u8; 4096];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(12), tls.read(&mut chunk))
                .await
                .map_err(|_| "读取订阅内容超时".to_string())?
                .map_err(|e| format!("读取订阅失败: {e}"))?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_SOURCE_BYTES + 32768 {
                return Err("订阅响应超过 2 MiB 上限".into());
            }
            raw.extend_from_slice(&chunk[..n]);
        }

        let pos = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("订阅 HTTP 响应头无效")?;
        let hdr_str = std::str::from_utf8(&raw[..pos]).map_err(|_| "HTTP 响应头编码错误")?;
        let mut lines = hdr_str.lines();
        let status_line = lines.next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let mut location = None;
        let mut usage = SubscriptionUsage::default();
        let mut is_chunked = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if kl == "location" {
                    location = Some(val.to_string());
                } else if kl == "subscription-userinfo" {
                    usage = parse_userinfo(val);
                } else if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
            }
        }

        if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = location {
                let next_u = u.join(&loc).map_err(|_| "无效跳转目标")?;
                current_url = next_u.to_string();
                continue;
            }
        }
        if status_code != 200 {
            let where_s = if hop == 0 {
                "入口".to_string()
            } else {
                format!("第 {hop} 次跳转后")
            };
            return Err(format!("订阅返回 HTTP {status_code}（{where_s}）"));
        }

        let body_raw = &raw[pos + 4..];
        let body = if is_chunked {
            decode_chunked(body_raw)
        } else {
            body_raw.to_vec()
        };
        if body.len() > MAX_SOURCE_BYTES {
            return Err("订阅正文超过 2 MiB 上限".into());
        }
        return Ok((body, usage));
    }
    Err("订阅 HTTPS 跳转次数过多".into())
}

fn decode_chunked(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = std::str::from_utf8(&raw[pos..pos + crlf])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let Ok(clen) = usize::from_str_radix(len_str, 16) else {
            break;
        };
        pos += crlf + 2;
        if clen == 0 || pos + clen > raw.len() {
            break;
        }
        out.extend_from_slice(&raw[pos..pos + clen]);
        pos += clen;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    out
}

pub fn parse_userinfo(hdr: &str) -> SubscriptionUsage {
    let mut u = SubscriptionUsage::default();
    for part in hdr.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            let val: u64 = v.trim().parse().unwrap_or(0);
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => u.upload = val,
                "download" => u.download = val,
                "total" => u.total = val,
                "expire" => u.expire = val,
                _ => {}
            }
        }
    }
    u
}

pub fn filter_nodes_by_regex(
    nodes: Vec<Node>,
    include_pat: &str,
    exclude_pat: &str,
) -> (Vec<Node>, usize) {
    let re_inc = if include_pat.trim().is_empty() {
        None
    } else {
        regex_lite::Regex::new(include_pat.trim()).ok()
    };
    let re_exc = if exclude_pat.trim().is_empty() {
        None
    } else {
        regex_lite::Regex::new(exclude_pat.trim()).ok()
    };
    if re_inc.is_none() && re_exc.is_none() {
        return (nodes, 0);
    }
    let before = nodes.len();
    let kept: Vec<Node> = nodes
        .into_iter()
        .filter(|n| {
            if let Some(ref r) = re_inc {
                if !r.is_match(&n.name) {
                    return false;
                }
            }
            if let Some(ref r) = re_exc {
                if r.is_match(&n.name) {
                    return false;
                }
            }
            true
        })
        .collect();
    let dropped = before.saturating_sub(kept.len());
    (kept, dropped)
}

/// Auto-detect and parse Clash YAML, sing-box JSON, Base64, or share links.
pub fn parse_subscription_content(raw: &[u8]) -> Result<ParsedBundle, String> {
    if raw.len() > MAX_SOURCE_BYTES {
        return Err("订阅内容超过 2 MiB 上限".into());
    }
    let text = std::str::from_utf8(raw).map_err(|_| "订阅内容不是有效的 UTF-8 文本")?;
    let trimmed = text.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("订阅内容为空".into());
    }

    // 1. Try sing-box JSON
    if trimmed.starts_with('{') {
        if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if json_val.get("outbounds").and_then(|v| v.as_array()).is_some() {
                return parse_singbox_json(&json_val);
            }
        }
    }

    // 2. Try Clash / Mihomo YAML
    if trimmed.contains("proxies:") || trimmed.contains("proxy-groups:") {
        if let Ok(bundle) = parse_clash_yaml(trimmed) {
            if !bundle.nodes.is_empty() {
                return Ok(bundle);
            }
        }
    }

    // 3. Try share links directly or Base64-decoded share links / JSON
    if contains_share_scheme(trimmed) {
        return parse_share_links(trimmed);
    }

    if let Some(decoded) = try_base64_decode(trimmed) {
        if let Ok(dtext) = std::str::from_utf8(&decoded) {
            let dt = dtext.trim();
            if dt.starts_with('{') {
                if let Ok(jv) = serde_json::from_str::<serde_json::Value>(dt) {
                    if jv.get("outbounds").is_some() {
                        return parse_singbox_json(&jv);
                    }
                }
            }
            if dt.contains("proxies:") {
                if let Ok(b) = parse_clash_yaml(dt) {
                    if !b.nodes.is_empty() {
                        return Ok(b);
                    }
                }
            }
            if contains_share_scheme(dt) {
                return parse_share_links(dt);
            }
        }
    }

    // Final attempt as Clash YAML (even without top-level proxies: substring)
    if let Ok(b) = parse_clash_yaml(trimmed) {
        if !b.nodes.is_empty() {
            return Ok(b);
        }
    }
    Err("无法识别订阅格式（支持 Clash YAML、sing-box JSON、Base64 及节点分享链接）".into())
}

fn contains_share_scheme(s: &str) -> bool {
    [
        "ss://",
        "trojan://",
        "vmess://",
        "vless://",
        "hysteria2://",
        "hy2://",
        "tuic://",
        "anytls://",
        "socks5://",
        "http://",
        "https://",
    ]
    .iter()
    .any(|p| s.contains(p))
}

fn try_base64_decode(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() < 16 {
        return None;
    }
    base64::engine::general_purpose::STANDARD
        .decode(&clean)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&clean))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&clean))
        .ok()
}

fn val_str(v: &serde_yaml_ng::Value, key: &str) -> Option<String> {
    let x = v.get(key)?;
    if let Some(s) = x.as_str() {
        Some(s.to_string())
    } else if let Some(n) = x.as_i64() {
        Some(n.to_string())
    } else {
        x.as_u64().map(|n| n.to_string())
    }
}

fn val_u16(v: &serde_yaml_ng::Value, key: &str) -> Option<u16> {
    let x = v.get(key)?;
    x.as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
}

fn val_bool(v: &serde_yaml_ng::Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

fn parse_clash_yaml(text: &str) -> Result<ParsedBundle, String> {
    let doc: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(text).map_err(|e| format!("YAML 解析失败: {e}"))?;
    let mut bundle = ParsedBundle {
        format: "Clash YAML".into(),
        ..Default::default()
    };
    let mut seen = HashSet::new();

    if let Some(proxies) = doc.get("proxies").and_then(|v| v.as_sequence()) {
        for p in proxies.iter().take(512) {
            match parse_clash_proxy(p) {
                Some(node) if seen.insert(node.name.clone()) => bundle.nodes.push(node),
                _ => bundle.skipped += 1,
            }
        }
    }

    // Parse full OpenClash proxy-groups (select, url-test, fallback, load-balance + filters!)
    if let Some(groups) = doc.get("proxy-groups").and_then(|v| v.as_sequence()) {
        for g in groups.iter().take(128) {
            let Some(name) = val_str(g, "name") else {
                continue;
            };
            let gtype = val_str(g, "type").unwrap_or_default().to_ascii_lowercase();
            let kind = match gtype.as_str() {
                "select" => GroupKind::Select,
                "url-test" => GroupKind::UrlTest,
                "fallback" => GroupKind::Fallback,
                "load-balance" => GroupKind::LoadBalance,
                _ => continue,
            };
            let proxies: Vec<String> = g
                .get("proxies")
                .and_then(|v| v.as_sequence())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let include_all = val_bool(g, "include-all") || val_bool(g, "include-all-proxies");
            let filter = val_str(g, "filter");
            let exclude_filter = val_str(g, "exclude-filter");
            let url = val_str(g, "url")
                .filter(|s| s.starts_with("http"))
                .unwrap_or_else(|| "https://www.gstatic.com/generate_204".into());
            let interval = g
                .get("interval")
                .and_then(|v| v.as_u64())
                .map(|n| (n as u32).clamp(30, 86400))
                .unwrap_or(300);
            let tolerance = g
                .get("tolerance")
                .and_then(|v| v.as_u64())
                .map(|n| (n as u32).min(5000))
                .unwrap_or(50);
            let lazy = val_bool(g, "lazy");
            let strategy = match val_str(g, "strategy").as_deref() {
                Some("round-robin") => LoadBalanceStrategy::RoundRobin,
                _ => LoadBalanceStrategy::ConsistentHashing,
            };
            bundle.groups.push(ProxyGroupConfig {
                name,
                kind,
                proxies,
                include_all,
                source_id: None,
                filter,
                exclude_filter,
                url,
                interval,
                tolerance,
                lazy,
                strategy,
                selected: None,
            });
        }
    }

    // Parse Clash rules (up to 10,000 rules)
    if let Some(rules) = doc.get("rules").and_then(|v| v.as_sequence()) {
        for item in rules.iter().take(10_000) {
            if let Some(line) = item.as_str() {
                if let Some(cr) = parse_clash_rule_line(line) {
                    bundle.rules.push(cr);
                }
            }
        }
    }

    // Parse rule-providers
    if let Some(rp) = doc.get("rule-providers").and_then(|v| v.as_mapping()) {
        for (k, v) in rp.iter().take(32) {
            if let (Some(name), Some(url)) = (k.as_str(), val_str(v, "url")) {
                if url.starts_with("https://") {
                    bundle.providers.push(RuleProviderConfig {
                        name: name.to_string(),
                        url,
                        behavior: val_str(v, "behavior").unwrap_or_else(|| "domain".into()),
                        interval_hours: v
                            .get("interval")
                            .and_then(|x| x.as_u64())
                            .map(|s| ((s / 3600).max(1) as u32).min(168))
                            .unwrap_or(24),
                        updated_at: 0,
                        count: 0,
                    });
                }
            }
        }
    }

    // Parse dns.fake-ip-filter & hosts
    if let Some(dns) = doc.get("dns") {
        if let Some(arr) = dns.get("fake-ip-filter").and_then(|v| v.as_sequence()) {
            for x in arr.iter().take(200) {
                if let Some(s) = x.as_str() {
                    bundle.fake_ip_filter.push(s.to_string());
                }
            }
        }
    }
    if let Some(hosts) = doc.get("hosts").and_then(|v| v.as_mapping()) {
        for (k, v) in hosts.iter().take(200) {
            if let (Some(h), Some(ip)) = (k.as_str(), v.as_str()) {
                bundle.hosts.insert(h.to_ascii_lowercase(), ip.to_string());
            }
        }
    }

    Ok(bundle)
}

pub fn parse_clash_rule_line(line: &str) -> Option<CustomRule> {
    let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
    if parts.len() < 2 {
        return None;
    }
    let kind = parts[0].to_ascii_uppercase();
    if kind == "MATCH" || kind == "FINAL" {
        return Some(CustomRule {
            kind: "MATCH".into(),
            value: String::new(),
            target: parts[1].to_string(),
            no_resolve: false,
        });
    }
    if parts.len() < 3 {
        return None;
    }
    let no_resolve = parts
        .get(3)
        .map(|s| s.eq_ignore_ascii_case("no-resolve"))
        .unwrap_or(false);
    Some(CustomRule {
        kind,
        value: parts[1].to_string(),
        target: parts[2].to_string(),
        no_resolve,
    })
}

fn validate_server(server: &str) -> Option<String> {
    let s = server.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = s.parse::<IpAddr>() {
        if is_public_ip(ip) {
            return Some(ip.to_string());
        }
        return None;
    }
    if is_valid_hostname(s) {
        return Some(s.to_string());
    }
    None
}

fn parse_clash_proxy(v: &serde_yaml_ng::Value) -> Option<Node> {
    let name = val_str(v, "name")?.trim().to_string();
    let kind_raw = val_str(v, "type")?.to_ascii_lowercase();
    let kind = match kind_raw.as_str() {
        "ss" | "shadowsocks" => "ss",
        "trojan" => "trojan",
        "vmess" => "vmess",
        "vless" => "vless",
        "anytls" => "anytls",
        "hysteria2" | "hy2" => "hysteria2",
        "tuic" => "tuic",
        "socks5" => "socks5",
        "http" => "http",
        _ => return None,
    }
    .to_string();
    let server = validate_server(&val_str(v, "server")?)?;
    let port = val_u16(v, "port")?;
    if name.is_empty() || name.len() > 180 || port == 0 {
        return None;
    }

    let mut n = Node {
        name,
        kind: kind.clone(),
        server,
        port,
        uuid: val_str(v, "uuid"),
        password: val_str(v, "password").or_else(|| val_str(v, "token")),
        username: val_str(v, "username"),
        cipher: val_str(v, "cipher"),
        alter_id: val_u16(v, "alterId"),
        tls: val_bool(v, "tls")
            || matches!(kind.as_str(), "trojan" | "anytls" | "hysteria2" | "tuic"),
        sni: val_str(v, "servername").or_else(|| val_str(v, "sni")),
        fingerprint: val_str(v, "fingerprint")
            .and_then(|fp| crate::tls::normalize_fingerprint(&fp).ok()),
        client_fingerprint: val_str(v, "client-fingerprint"),
        skip_cert_verify_requested: val_bool(v, "skip-cert-verify"),
        flow: val_str(v, "flow"),
        network: val_str(v, "network"),
        obfs: val_str(v, "obfs"),
        obfs_password: val_str(v, "obfs-password"),
        ports: val_str(v, "ports"),
        hop_interval: v.get("hop-interval").and_then(|x| x.as_u64()).map(|x| x as u32),
        up_mbps: parse_mbps(v.get("up")),
        down_mbps: parse_mbps(v.get("down")),
        plugin: val_str(v, "plugin"),
        congestion_controller: val_str(v, "congestion-controller"),
        idle_session_check_interval: v
            .get("idle-session-check-interval")
            .and_then(|x| x.as_u64())
            .map(|x| x as u32),
        idle_session_timeout: v
            .get("idle-session-timeout")
            .and_then(|x| x.as_u64())
            .map(|x| x as u32),
        disable_reuse: val_bool(v, "disable-reuse"),
        dialer_proxy: val_str(v, "dialer-proxy"),
        udp: val_bool(v, "udp"),
        ..Default::default()
    };

    if let Some(alpn) = v.get("alpn").and_then(|x| x.as_sequence()) {
        n.alpn = alpn
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect();
    }
    if let Some(pem) = val_str(v, "server-certificate-pem") {
        if kind == "anytls" && n.fingerprint.is_none() {
            if let Ok(info) = crate::tls::inspect_leaf_pem(&pem) {
                n.fingerprint = Some(info.fingerprint);
            }
        }
    }
    if let Some(ws) = v.get("ws-opts") {
        n.ws_path = val_str(ws, "path");
        if let Some(hdrs) = ws.get("headers").and_then(|x| x.as_mapping()) {
            for (k, val) in hdrs {
                if let (Some(ks), Some(vs)) = (k.as_str(), val.as_str()) {
                    if ks.eq_ignore_ascii_case("host") {
                        n.ws_host = Some(vs.to_string());
                    }
                    n.headers.insert(ks.to_string(), vs.to_string());
                }
            }
        }
    }
    if let Some(grpc) = v.get("grpc-opts") {
        n.grpc_service_name = val_str(grpc, "grpc-service-name");
    }
    if let Some(xhttp) = v.get("xhttp-opts") {
        n.xhttp_mode = val_str(xhttp, "mode");
        n.xhttp_path = val_str(xhttp, "path");
        n.xhttp_host = val_str(xhttp, "host");
    }
    if let Some(ro) = v.get("reality-opts") {
        n.reality_public_key = val_str(ro, "public-key");
        n.reality_short_id = val_str(ro, "short-id");
    }
    if let Some(po) = v.get("plugin-opts") {
        n.plugin_mode = val_str(po, "mode");
        n.plugin_host = val_str(po, "host");
        n.plugin_path = val_str(po, "path");
        n.plugin_tls = val_bool(po, "tls");
    }
    Some(n)
}

fn parse_mbps(v: Option<&serde_yaml_ng::Value>) -> Option<u32> {
    let x = v?;
    if let Some(n) = x.as_u64() {
        return Some(n as u32);
    }
    let s = x.as_str()?;
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn parse_singbox_json(doc: &serde_json::Value) -> Result<ParsedBundle, String> {
    let mut bundle = ParsedBundle {
        format: "sing-box JSON".into(),
        ..Default::default()
    };
    let mut seen = HashSet::new();
    let arr = doc
        .get("outbounds")
        .and_then(|v| v.as_array())
        .ok_or("缺少 outbounds 数组")?;
    for ob in arr.iter().take(512) {
        let typ = ob
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let kind = match typ.as_str() {
            "shadowsocks" => "ss",
            "trojan" => "trojan",
            "vmess" => "vmess",
            "vless" => "vless",
            "anytls" => "anytls",
            "hysteria2" => "hysteria2",
            "tuic" => "tuic",
            "socks" => "socks5",
            "http" => "http",
            "selector" | "urltest" | "direct" | "block" | "dns" => {
                bundle.skipped += 1;
                continue;
            }
            _ => {
                bundle.skipped += 1;
                continue;
            }
        };
        let Some(server) = ob
            .get("server")
            .and_then(|v| v.as_str())
            .and_then(validate_server)
        else {
            bundle.skipped += 1;
            continue;
        };
        let Some(port) = ob.get("server_port").and_then(|v| v.as_u64()).and_then(|p| u16::try_from(p).ok()) else {
            bundle.skipped += 1;
            continue;
        };
        let name = ob
            .get("tag")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{kind}-{server}:{port}"));
        if !seen.insert(name.clone()) {
            bundle.skipped += 1;
            continue;
        }
        let tls_obj = ob.get("tls");
        let tls_enabled = tls_obj
            .and_then(|t| t.get("enabled"))
            .and_then(|b| b.as_bool())
            .unwrap_or(matches!(kind, "trojan" | "anytls" | "hysteria2" | "tuic"));
        let sni = tls_obj
            .and_then(|t| t.get("server_name"))
            .and_then(|s| s.as_str())
            .map(|s| s.to_string());
        let skip_req = tls_obj
            .and_then(|t| t.get("insecure"))
            .and_then(|b| b.as_bool())
            .unwrap_or(false);
        let mut fp = None;
        if kind == "anytls" {
            if let Some(cert_s) = tls_obj.and_then(|t| t.get("certificate")).and_then(|c| c.as_str()) {
                if let Ok(info) = crate::tls::inspect_leaf_pem(cert_s) {
                    fp = Some(info.fingerprint);
                }
            }
        }
        let tr = ob.get("transport");
        let network = tr
            .and_then(|t| t.get("type"))
            .and_then(|s| s.as_str())
            .map(|s| s.to_string());
        let ws_path = tr
            .and_then(|t| t.get("path"))
            .and_then(|s| s.as_str())
            .map(|s| s.to_string());
        let grpc_svc = tr
            .and_then(|t| t.get("service_name"))
            .and_then(|s| s.as_str())
            .map(|s| s.to_string());

        bundle.nodes.push(Node {
            name,
            kind: kind.to_string(),
            server,
            port,
            uuid: ob.get("uuid").and_then(|v| v.as_str()).map(|s| s.to_string()),
            password: ob.get("password").and_then(|v| v.as_str()).map(|s| s.to_string()),
            username: ob.get("username").and_then(|v| v.as_str()).map(|s| s.to_string()),
            cipher: ob
                .get("method")
                .or_else(|| ob.get("security"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            tls: tls_enabled,
            sni,
            fingerprint: fp,
            skip_cert_verify_requested: skip_req,
            network,
            ws_path,
            grpc_service_name: grpc_svc,
            up_mbps: ob.get("up_mbps").and_then(|v| v.as_u64()).map(|n| n as u32),
            down_mbps: ob.get("down_mbps").and_then(|v| v.as_u64()).map(|n| n as u32),
            ..Default::default()
        });
    }
    if bundle.nodes.is_empty() {
        return Err("sing-box JSON 中未找到可导入的代理节点".into());
    }
    Ok(bundle)
}

fn parse_share_links(text: &str) -> Result<ParsedBundle, String> {
    let mut bundle = ParsedBundle {
        format: "分享链接".into(),
        ..Default::default()
    };
    let mut seen = HashSet::new();
    for line in text.lines().take(512) {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        match parse_one_link(l) {
            Some(mut n) => {
                if !seen.insert(n.name.clone()) {
                    n.name = format!("{}-{}", n.name, bundle.nodes.len() + 1);
                    seen.insert(n.name.clone());
                }
                bundle.nodes.push(n);
            }
            None => bundle.skipped += 1,
        }
    }
    if bundle.nodes.is_empty() {
        return Err("未识别到有效的代理分享链接".into());
    }
    Ok(bundle)
}

fn pct_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .to_string()
}

fn parse_one_link(link: &str) -> Option<Node> {
    if let Some(rest) = link.strip_prefix("vmess://") {
        let decoded = try_base64_decode(rest.trim())?;
        let v: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
        let server = validate_server(v.get("add")?.as_str()?)?;
        let port = v
            .get("port")
            .and_then(|x| x.as_u64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))?
            as u16;
        let name = v
            .get("ps")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("vmess-{server}:{port}"));
        return Some(Node {
            name,
            kind: "vmess".into(),
            server,
            port,
            uuid: v.get("id").and_then(|x| x.as_str()).map(|s| s.to_string()),
            cipher: v.get("scy").and_then(|x| x.as_str()).map(|s| s.to_string()),
            tls: v.get("tls").and_then(|x| x.as_str()) == Some("tls"),
            sni: v.get("sni").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()),
            network: v.get("net").and_then(|x| x.as_str()).map(|s| s.to_string()),
            ws_host: v.get("host").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()),
            ws_path: v.get("path").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()),
            ..Default::default()
        });
    }

    if let Some(rest) = link.strip_prefix("ss://") {
        let (body, frag) = rest.split_once('#').map(|(a, b)| (a, Some(pct_decode(b)))).unwrap_or((rest, None));
        let (main_part, _query) = body.split_once('?').unwrap_or((body, ""));
        let (method, password, server, port) = if let Some((userinfo, hostport)) = main_part.split_once('@') {
            let dec = try_base64_decode(userinfo)
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_else(|| pct_decode(userinfo));
            let (m, p) = dec.split_once(':')?;
            let (h, po) = hostport.rsplit_once(':')?;
            (m.to_string(), p.to_string(), validate_server(h)?, po.parse::<u16>().ok()?)
        } else {
            let dec = String::from_utf8(try_base64_decode(main_part)?).ok()?;
            let (mp, hp) = dec.rsplit_once('@')?;
            let (m, p) = mp.split_once(':')?;
            let (h, po) = hp.rsplit_once(':')?;
            (m.to_string(), p.to_string(), validate_server(h)?, po.parse::<u16>().ok()?)
        };
        let name = frag.filter(|s| !s.is_empty()).unwrap_or_else(|| format!("ss-{server}:{port}"));
        return Some(Node {
            name,
            kind: "ss".into(),
            server,
            port,
            cipher: Some(method),
            password: Some(password),
            ..Default::default()
        });
    }

    let u = url::Url::parse(link).ok()?;
    let scheme = u.scheme().to_ascii_lowercase();
    let kind = match scheme.as_str() {
        "trojan" => "trojan",
        "vless" => "vless",
        "hysteria2" | "hy2" => "hysteria2",
        "tuic" => "tuic",
        "anytls" => "anytls",
        "socks5" | "socks" => "socks5",
        "http" | "https" => "http",
        _ => return None,
    };
    let server = validate_server(u.host_str()?)?;
    let port = u.port().unwrap_or(443);
    let name = u
        .fragment()
        .map(pct_decode)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{kind}-{server}:{port}"));
    let q: HashMap<String, String> = u
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
        .collect();
    let user = pct_decode(u.username());
    let pass = u.password().map(pct_decode);

    let mut n = Node {
        name,
        kind: kind.to_string(),
        server,
        port,
        tls: scheme == "https"
            || matches!(kind, "trojan" | "anytls" | "hysteria2" | "tuic")
            || q.get("security").map(|s| s == "tls" || s == "reality").unwrap_or(false),
        sni: q.get("sni").or_else(|| q.get("peer")).cloned(),
        network: q.get("type").cloned(),
        ws_path: q.get("path").cloned(),
        ws_host: q.get("host").cloned(),
        grpc_service_name: q.get("servicename").cloned(),
        xhttp_mode: q.get("mode").cloned(),
        xhttp_path: if q.get("type").map(|s| s == "xhttp").unwrap_or(false) {
            q.get("path").cloned()
        } else {
            None
        },
        xhttp_host: if q.get("type").map(|s| s == "xhttp").unwrap_or(false) {
            q.get("host").cloned()
        } else {
            None
        },
        obfs: q.get("obfs").cloned(),
        obfs_password: q.get("obfs-password").cloned(),
        ports: q.get("mport").cloned(),
        skip_cert_verify_requested: q.get("insecure").or_else(|| q.get("allowinsecure")).map(|v| v == "1" || v == "true").unwrap_or(false),
        fingerprint: q
            .get("pinsha256")
            .or_else(|| q.get("pcs"))
            .and_then(|fp| crate::tls::normalize_fingerprint(fp).ok()),
        ..Default::default()
    };
    match kind {
        "vless" => n.uuid = Some(user),
        "tuic" => {
            n.uuid = Some(user);
            n.password = pass;
        }
        "trojan" | "hysteria2" | "anytls" => n.password = Some(user),
        "socks5" | "http" => {
            if !user.is_empty() {
                n.username = Some(user);
            }
            n.password = pass;
        }
        _ => {}
    }
    Some(n)
}
