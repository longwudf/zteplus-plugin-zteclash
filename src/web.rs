use crate::config::{
    compute_skip_binding, CertBinding, DeviceRule, DnsConfig, DownloadOptions, MixedConfig,
    ProxyGroupConfig, RuleConfig, RunMode, SniffConfig, SubscriptionSource, MAX_SOURCES,
};
use crate::geosite;
use crate::netutil::normalize_mac;
use crate::outbound::{build_outbound, probe_outbound, DialContext};
use crate::state::{AppState, DraftImport};
use crate::sub::{fetch_https, parse_subscription_content};
use crate::tls::{inspect_leaf_pem, normalize_fingerprint, sha256_hex};
use rand::RngCore;
use serde::Deserialize;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub async fn run_web_server(listener: TcpListener, state: Arc<AppState>) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let st = state.clone();

        tokio::spawn(async move {
            let _ = handle_http_conn(stream, st).await;
        });
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn handle_http_conn(mut stream: TcpStream, state: Arc<AppState>) -> io::Result<()> {
    let req = match tokio::time::timeout(Duration::from_secs(15), read_http_request(&mut stream))
        .await?
    {
        Ok(Some(r)) => r,
        _ => return Ok(()),
    };

    // Static assets (Web UI)
    if req.method == "GET" {
        match req.path.as_str() {
            "/" | "/index.html" => {
                return serve_asset(
                    &mut stream,
                    &state,
                    "index.html",
                    "text/html; charset=utf-8",
                )
                .await;
            }
            "/style.css" => {
                return serve_asset(&mut stream, &state, "style.css", "text/css; charset=utf-8")
                    .await;
            }
            "/app.js" => {
                return serve_asset(
                    &mut stream,
                    &state,
                    "app.js",
                    "application/javascript; charset=utf-8",
                )
                .await;
            }
            "/icon.svg" => {
                return serve_asset(&mut stream, &state, "icon.svg", "image/svg+xml").await;
            }
            "/proxy.pac" => {
                let (lan_ip, port) = {
                    let cfg = state.config.read().unwrap();
                    (state.lan_ip.to_string(), cfg.mixed.port)
                };
                let pac = format!(
                    "function FindProxyForURL(url, host) {{\n  if (isPlainHostName(host) || shExpMatch(host, \"*.local\") || shExpMatch(host, \"*.lan\") || shExpMatch(host, \"*.cn\") || isInNet(host, \"10.0.0.0\", \"255.0.0.0\") || isInNet(host, \"172.16.0.0\", \"255.240.0.0\") || isInNet(host, \"192.168.0.0\", \"255.255.0.0\") || isInNet(host, \"127.0.0.0\", \"255.0.0.0\")) {{\n    return \"DIRECT\";\n  }}\n  return \"PROXY {lan_ip}:{port}; SOCKS5 {lan_ip}:{port}; DIRECT\";\n}}\n"
                );
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                    pac.len()
                );
                stream.write_all(hdr.as_bytes()).await?;
                stream.write_all(pac.as_bytes()).await?;
                return stream.flush().await;
            }
            "/api/config/export.yaml" => {
                let yaml = export_clash_yaml(&state);
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/yaml; charset=utf-8\r\nContent-Disposition: attachment; filename=\"zteclash-config.yaml\"\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                    yaml.len()
                );
                stream.write_all(hdr.as_bytes()).await?;
                stream.write_all(yaml.as_bytes()).await?;
                return stream.flush().await;
            }
            "/health" => {
                let (status, body) = state.health().await;
                return write_json(&mut stream, status, &body).await;
            }
            _ => {}
        }
    }

    // Dashboard preflight
    if req.method == "OPTIONS" {
        let hdr = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Authorization\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream.write_all(hdr.as_bytes()).await?;
        return stream.flush().await;
    }

    // Dispatch API (both native /api/* and Clash External Controller compatible endpoints)
    let (status, val) = dispatch_api(&req, &state).await;
    write_json(&mut stream, status, &val).await
}

async fn read_http_request(stream: &mut TcpStream) -> io::Result<Option<HttpRequest>> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let hdr_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut tmp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http read timeout"))??;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 32768 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "header too large",
            ));
        }
    };
    let hdr_str = std::str::from_utf8(&buf[..hdr_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "utf8 hdr"))?;
    let mut lines = hdr_str.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let target = parts.next().unwrap_or("/");
    let (path, qstr) = target.split_once('?').unwrap_or((target, ""));
    let mut query = HashMap::new();
    for pair in qstr.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let dk = percent_encoding::percent_decode_str(k)
                .decode_utf8_lossy()
                .to_string();
            let dv = percent_encoding::percent_decode_str(v)
                .decode_utf8_lossy()
                .to_string();
            query.insert(dk, dv);
        }
    }
    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if kl == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(kl, val);
        }
    }
    if content_len > 3 * 1024 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "body too large"));
    }
    let mut body = buf[hdr_end + 4..].to_vec();
    while body.len() < content_len {
        let n = tokio::time::timeout(Duration::from_secs(15), stream.read(&mut tmp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "body read timeout"))??;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Ok(Some(HttpRequest {
        method,
        path: path.to_string(),
        query,
        headers,
        body,
    }))
}

async fn serve_asset(
    stream: &mut TcpStream,
    state: &Arc<AppState>,
    file: &str,
    content_type: &str,
) -> io::Result<()> {
    let path = state.assets_dir.join(file);
    match std::fs::read(&path) {
        Ok(data) => {
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                data.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(&data).await?;
            stream.flush().await
        }
        Err(_) => {
            let msg = b"Not Found";
            let hdr = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                msg.len()
            );
            stream.write_all(hdr.as_bytes()).await?;
            stream.write_all(msg).await?;
            stream.flush().await
        }
    }
}

async fn write_json(
    stream: &mut TcpStream,
    status: u16,
    val: &serde_json::Value,
) -> io::Result<()> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let hdr = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await
}

fn err_resp(msg: impl Into<String>) -> (u16, serde_json::Value) {
    (400, serde_json::json!({ "error": msg.into() }))
}

fn ok_resp(val: serde_json::Value) -> (u16, serde_json::Value) {
    (200, val)
}

async fn dispatch_api(req: &HttpRequest, state: &Arc<AppState>) -> (u16, serde_json::Value) {
    let _guard = if req.method == "GET" {
        None
    } else {
        Some(state.changes.lock().await)
    };
    state.engine.with_roots(dispatch_inner(req, state)).await
}
async fn dispatch_inner(req: &HttpRequest, state: &Arc<AppState>) -> (u16, serde_json::Value) {
    // Reject cross-origin mutating requests when Origin header is present & mismatched
    if req.method != "GET" && req.method != "HEAD" {
        let host = req.headers.get("host").cloned().unwrap_or_default();
        let lan_str = state.lan_ip.to_string();
        if let Some(origin) = req.headers.get("origin") {
            let ok_origin = origin == &format!("http://{host}")
                || origin == &format!("https://{host}")
                || origin.starts_with("http://127.0.0.1:")
                || origin.starts_with("http://localhost:")
                || origin.starts_with(&format!("http://{lan_str}:"))
                || origin.starts_with(&format!("https://{lan_str}:"));
            if !ok_origin {
                return (403, serde_json::json!({"error": "跨源请求被拒绝"}));
            }
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        // ---- Status & Metrics ----
        ("GET", "/api/overview") => overview_response(state),
        ("GET", "/api/status") => build_status_json(state).await,
        ("GET", "/api/metrics") => {
            let details = req.query.get("details").map(|s| s == "1").unwrap_or(false);
            ok_resp(build_metrics_json(state, details))
        }
        ("GET", "/api/events") => {
            let since: u64 = req
                .query
                .get("since")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            ok_resp(serde_json::json!({
                "events": state.engine.telemetry().get_events(since),
                "detail_remaining": state.engine.telemetry().detail_remaining_secs(),
            }))
        }
        ("GET", "/api/support") => ok_resp(build_support_report(state)),

        // ---- Mode & Toggle ----
        ("POST", "/api/toggle") => {
            #[derive(Deserialize)]
            struct In {
                enabled: bool,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            let mut cfg = state.config.read().unwrap().clone();
            if input.enabled && cfg.enabled_nodes().is_empty() && cfg.mode != RunMode::Direct {
                return err_resp("请先导入并启用订阅节点后再启用分流");
            }
            cfg.enabled = input.enabled;
            match state.apply_config(cfg, true).await {
                Ok(()) => {
                    state.engine.telemetry().log(
                        "切换",
                        "总开关",
                        if input.enabled {
                            "已启用代理分流"
                        } else {
                            "已暂停代理分流"
                        },
                    );
                    overview_response(state)
                }
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/mode") => {
            #[derive(Deserialize)]
            struct In {
                mode: RunMode,
                default_group: Option<String>,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("模式参数无效");
            };
            let mut cfg = state.config.read().unwrap().clone();
            cfg.mode = input.mode;
            if let Some(dg) = input.default_group {
                if !dg.is_empty() {
                    cfg.default_group = dg;
                }
            }
            match state.apply_config(cfg, true).await {
                Ok(()) => {
                    state.engine.telemetry().log(
                        "切换",
                        "运行模式",
                        &format!("切换至 {}", input.mode.label()),
                    );
                    overview_response(state)
                }
                Err(e) => err_resp(e),
            }
        }

        // ---- Proxy Groups ----
        ("POST", "/api/groups/select") => {
            #[derive(Deserialize)]
            struct In {
                group: String,
                member: String,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            let fast_res = state
                .engine
                .proxies()
                .groups
                .get(&input.group)
                .filter(|g| g.members.contains(&input.member))
                .map(|_| ())
                .ok_or_else(|| "无效的策略组成员".to_owned());
            if let Err(fast_err) = fast_res {
                // Allow selecting any active outbound node or non-cyclic strategy group directly
                // inside a Select group (e.g. from the homepage node dropdown when a Select group
                // has include_all=false and a node comes from another subscription).
                let can_attach = {
                    let pm = state.engine.proxies();
                    let is_select = pm
                        .groups
                        .get(&input.group)
                        .map(|g| {
                            g.config.kind == crate::config::GroupKind::Select
                                && g.config.source_id.is_none()
                        })
                        .unwrap_or(false);
                    let valid_member = if input.member == input.group {
                        false
                    } else if pm.outbounds.contains_key(&input.member) {
                        true
                    } else if pm.groups.contains_key(&input.member) {
                        // Ensure no direct/transitive cycle back to input.group
                        let mut stack = vec![input.member.as_str()];
                        let mut seen = std::collections::HashSet::new();
                        let mut cyclic = false;
                        while let Some(cur) = stack.pop() {
                            if cur == input.group {
                                cyclic = true;
                                break;
                            }
                            if !seen.insert(cur) {
                                continue;
                            }
                            if let Some(g) = pm.groups.get(cur) {
                                for m in &g.members {
                                    if pm.groups.contains_key(m) {
                                        stack.push(m.as_str());
                                    }
                                }
                            }
                        }
                        !cyclic
                    } else {
                        false
                    };
                    is_select && valid_member
                };
                if !can_attach {
                    return err_resp(fast_err);
                }
                let mut cfg = state.config.read().unwrap().clone();
                if let Some(g) = cfg.groups.iter_mut().find(|x| x.name == input.group) {
                    if !g.proxies.iter().any(|p| p == &input.member) {
                        g.proxies.push(input.member.clone());
                    }
                    g.selected = Some(input.member.clone());
                } else {
                    return err_resp(fast_err);
                }
                if let Err(e) = state.apply_config(cfg, true).await {
                    return err_resp(e);
                }
                state.engine.telemetry().log(
                    "切换",
                    "策略组",
                    &format!("{} → {}", input.group, input.member),
                );
                return ok_resp(serde_json::json!({"ok": true}));
            }
            let mut cfg = state.config.read().unwrap().clone();
            if let Some(g) = cfg.groups.iter_mut().find(|x| x.name == input.group) {
                g.selected = Some(input.member.clone());
            }
            if let Err(e) = state.apply_config(cfg, true).await {
                return err_resp(e);
            }
            state.engine.telemetry().log(
                "切换",
                "策略组",
                &format!("{} → {}", input.group, input.member),
            );
            ok_resp(serde_json::json!({"ok": true}))
        }
        ("POST", "/api/groups/test") => {
            #[derive(Deserialize)]
            struct In {
                group: String,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            match state.check_group(&input.group).await {
                Ok(results) => {
                    let snaps = state.engine.proxies().snapshots();
                    let selected = snaps
                        .into_iter()
                        .find(|g| g.name == input.group)
                        .map(|g| g.now)
                        .unwrap_or_default();
                    ok_resp(serde_json::json!({ "results": results, "selected": selected }))
                }
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/groups/save") => {
            #[derive(Deserialize)]
            struct In {
                groups: Vec<ProxyGroupConfig>,
                default_group: Option<String>,
                rename: Option<Rename>,
            }
            #[derive(Deserialize)]
            struct Rename {
                from: String,
                to: String,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("策略组格式无效");
            };
            if input.groups.is_empty() || input.groups.len() > 64 {
                return err_resp("需要 1 至 64 个策略组");
            }
            let mut cfg = state.config.read().unwrap().clone();
            let mut names = std::collections::HashSet::new();
            for group in &input.groups {
                if group.name.trim().is_empty() || !names.insert(group.name.as_str()) {
                    return err_resp("策略组名称不能为空或重复");
                }
                if group
                    .filter
                    .iter()
                    .chain(group.exclude_filter.iter())
                    .any(|p| regex_lite::Regex::new(p).is_err())
                {
                    return err_resp("节点筛选正则无效");
                }
                if let Some(id) = &group.source_id {
                    if !cfg.sources.iter().any(|s| s.id == *id)
                        && !cfg
                            .groups
                            .iter()
                            .any(|g| g.name == group.name && g.source_id.as_ref() == Some(id))
                    {
                        return err_resp("订阅来源不存在");
                    }
                }
            }
            // Older panels only send the replacement list. Infer an unambiguous
            // name-only edit, never guess when several groups have changed.
            let rename = input.rename.or_else(|| {
                let mut removed = cfg
                    .groups
                    .iter()
                    .filter(|g| !names.contains(g.name.as_str()));
                let mut added = input
                    .groups
                    .iter()
                    .filter(|g| !cfg.groups.iter().any(|p| p.name == g.name));
                let (old, new) = (removed.next()?, added.next()?);
                let mut expected = old.clone();
                expected.name.clone_from(&new.name);
                (removed.next().is_none() && added.next().is_none() && expected == *new).then(
                    || Rename {
                        from: old.name.clone(),
                        to: new.name.clone(),
                    },
                )
            });
            // A deleted target cannot be left dangling in another policy.
            for old in &cfg.groups {
                let name = &old.name;
                if names.contains(name.as_str()) || rename.as_ref().is_some_and(|r| &r.from == name)
                {
                    continue;
                }
                if cfg.devices.iter().any(|d| &d.target == name)
                    || cfg.rules.custom_rules.iter().any(|r| &r.target == name)
                    || cfg.rules.app_groups.values().any(|target| target == name)
                    || &cfg.mixed.exit_target == name
                    || input
                        .groups
                        .iter()
                        .any(|g| g.proxies.contains(name) || g.selected.as_ref() == Some(name))
                {
                    return err_resp(format!(
                        "策略组 {name} 仍被引用，请先更改使用它的规则或策略组"
                    ));
                }
            }
            if let Some(rename) = &rename {
                if state.engine.proxies().outbounds.contains_key(&rename.to) {
                    return err_resp("新名称与节点或内置出口重名");
                }
                if !cfg.groups.iter().any(|g| g.name == rename.from)
                    || names.contains(rename.from.as_str())
                    || !names.contains(rename.to.as_str())
                    || cfg.groups.iter().any(|g| g.name == rename.to)
                {
                    return err_resp("策略组改名信息已过期，请刷新后重试");
                }
                if cfg.default_group == rename.from {
                    cfg.default_group = rename.to.clone();
                }
            }
            if let Some(default) = input.default_group {
                if !names.contains(default.as_str()) {
                    return err_resp("默认策略组不存在");
                }
                cfg.default_group = default;
            } else if !names.contains(cfg.default_group.as_str())
                && cfg.groups.iter().any(|g| g.name == cfg.default_group)
            {
                return err_resp("请先将其他策略组设为默认，再删除此组");
            }
            cfg.groups = input.groups;
            if let Some(rename) = rename {
                cfg.rename_target(&rename.from, &rename.to);
            }
            match state.apply_config(cfg, true).await {
                Ok(()) => ok_resp(serde_json::json!({"ok": true})),
                Err(e) => err_resp(e),
            }
        }

        // ---- Nodes, Probe, Favorites, AnyTLS Cert Pinning & Skip-Verify ----
        ("POST", "/api/nodes/probe") => {
            #[derive(Deserialize)]
            struct In {
                name: String,
                #[serde(default)]
                trial_pin: Option<String>,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            let test_url = state.config.read().unwrap().test_url.clone();
            if let Some(pin) = input.trial_pin.filter(|s| !s.trim().is_empty()) {
                let norm = match normalize_fingerprint(&pin) {
                    Ok(v) => v,
                    Err(e) => return err_resp(e),
                };
                let found = {
                    let cfg = state.config.read().unwrap();
                    let pm = state.engine.proxies();
                    cfg.sources
                        .iter()
                        .filter(|s| s.enabled)
                        .find_map(|s| {
                            s.nodes
                                .iter()
                                .find(|n| pm.node_key(&s.id, &n.name) == input.name)
                                .map(|n| (s, n))
                        })
                        .map(|(s, n)| {
                            (
                                s.options.family.clone(),
                                n.clone(),
                                Arc::new(s.nameserver_policy.clone()),
                                n.dialer_proxy.as_ref().map(|via| {
                                    pm.resolve_route(pm.node_key(&s.id, via), "", Some(&[])).0
                                }),
                            )
                        })
                };
                let Some((fam, node, nameserver_policy, relay)) = found else {
                    return err_resp("找不到指定节点");
                };
                let ctx = DialContext {
                    nameserver_policy,
                    upstream_dns: state.upstream_dns,
                    family: node.family.clone().unwrap_or(fam),
                    pinned_sha256: Some(norm),
                    skip_verify: false,
                    relay,
                };
                let ob = match crate::state::core_node(&node).and_then(|n| build_outbound(n, ctx)) {
                    Ok(o) => o,
                    Err(e) => return err_resp(e),
                };
                return match probe_outbound(ob.as_ref(), &test_url).await {
                    Ok(r) => ok_resp(serde_json::json!(r)),
                    Err(e) => err_resp(e),
                };
            }
            let pm = state.engine.proxies();
            if !pm.groups.contains_key(&input.name) && !pm.outbounds.contains_key(&input.name) {
                return err_resp("节点已移除，请刷新列表");
            }
            let (ob, _) = pm.resolve(&input.name, "");
            match probe_outbound(ob.as_ref(), &test_url).await {
                Ok(r) => {
                    pm.record_latency(&input.name, r.millis as i64);
                    ok_resp(serde_json::json!(r))
                }
                Err(e) => {
                    pm.record_latency(&input.name, -1);
                    err_resp(e)
                }
            }
        }
        ("POST", "/api/nodes/favorite") => {
            #[derive(Deserialize)]
            struct In {
                name: String,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            let mut cfg = state.config.read().unwrap().clone();
            if let Some(pos) = cfg.favorites.iter().position(|x| x == &input.name) {
                cfg.favorites.remove(pos);
            } else {
                cfg.favorites.push(input.name);
            }
            match state.apply_config(cfg, true).await {
                Ok(()) => ok_resp(serde_json::json!({"ok": true})),
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/certpreview") => {
            #[derive(Deserialize)]
            struct In {
                leaf_pem: String,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            match inspect_leaf_pem(&input.leaf_pem) {
                Ok(info) => ok_resp(serde_json::json!(info)),
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/nodes/pin") => {
            #[derive(Deserialize)]
            struct In {
                source_id: String,
                name: String,
                fingerprint: Option<String>,
                #[serde(default)]
                clear: bool,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            let mut cfg = state.config.read().unwrap().clone();
            let Some(src) = cfg.sources.iter_mut().find(|s| s.id == input.source_id) else {
                return err_resp("找不到订阅来源");
            };
            let Some(node) = src.nodes.iter().find(|n| n.name == input.name).cloned() else {
                return err_resp("找不到节点");
            };
            if !node.supports_tls_pin() {
                return err_resp("该节点不支持证书指纹绑定");
            }
            if input.clear {
                src.pins.remove(&input.name);
            } else {
                let fp = match normalize_fingerprint(input.fingerprint.as_deref().unwrap_or("")) {
                    Ok(v) => v,
                    Err(e) => return err_resp(e),
                };
                src.pins.insert(
                    input.name.clone(),
                    CertBinding {
                        endpoint: node.pin_endpoint(),
                        fingerprint: fp,
                    },
                );
                // Pin always overrides and revokes skip-cert-verify
                src.skip_verify.remove(&input.name);
            }
            match state.apply_config(cfg, true).await {
                Ok(()) => ok_resp(serde_json::json!({"ok": true})),
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/pins") => {
            #[derive(Deserialize)]
            struct In {
                source_id: String,
                pins: HashMap<String, String>,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            if input.pins.is_empty() || input.pins.len() > 512 {
                return err_resp("需要 1 至 512 条指纹");
            }
            let mut cfg = state.config.read().unwrap().clone();
            let Some(src) = cfg.sources.iter_mut().find(|s| s.id == input.source_id) else {
                return err_resp("找不到订阅来源");
            };
            for (name, raw_fp) in input.pins {
                let Some(node) = src.nodes.iter().find(|n| n.name == name).cloned() else {
                    return err_resp(format!("未找到节点: {name}"));
                };
                if node.kind != "anytls" || !node.supports_tls_pin() {
                    return err_resp(format!("节点 {name} 不是支持绑定的 AnyTLS 节点"));
                }
                let fp = match normalize_fingerprint(&raw_fp) {
                    Ok(v) => v,
                    Err(e) => return err_resp(e),
                };
                src.pins.insert(
                    name.clone(),
                    CertBinding {
                        endpoint: node.pin_endpoint(),
                        fingerprint: fp,
                    },
                );
                src.skip_verify.remove(&name);
            }
            match state.apply_config(cfg, true).await {
                Ok(()) => ok_resp(serde_json::json!({"ok": true})),
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/nodes/tlsverify") => {
            #[derive(Deserialize)]
            struct In {
                source_id: String,
                name: String,
                skip_verify: bool,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            let mut cfg = state.config.read().unwrap().clone();
            let Some(src) = cfg.sources.iter_mut().find(|s| s.id == input.source_id) else {
                return err_resp("找不到订阅来源");
            };
            let Some(node) = src.nodes.iter().find(|n| n.name == input.name).cloned() else {
                return err_resp("找不到节点");
            };
            if node.kind != "anytls" {
                return err_resp("单节点跳过证书验证仅适用于 AnyTLS 节点");
            }
            if input.skip_verify {
                if src.pins.contains_key(&input.name) || node.fingerprint.is_some() {
                    return err_resp("已有证书指纹绑定的节点不允许跳过验证");
                }
                let hash = compute_skip_binding(&src.id, &src.url, &node);
                src.skip_verify.insert(input.name, hash);
            } else {
                src.skip_verify.remove(&input.name);
            }
            match state.apply_config(cfg, true).await {
                Ok(()) => ok_resp(serde_json::json!({"ok": true})),
                Err(e) => err_resp(e),
            }
        }

        // ---- Subscriptions (Preview / Commit / Refresh / Delete) ----
        ("POST", "/api/sources/preview") => {
            #[derive(Deserialize)]
            struct In {
                #[serde(default)]
                title: String,
                #[serde(default)]
                url: String,
                #[serde(default)]
                content: String,
                #[serde(default)]
                options: DownloadOptions,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("请求过大或格式无效");
            };
            let (raw, usage) = if !input.content.trim().is_empty() {
                (input.content.as_bytes().to_vec(), Default::default())
            } else if !input.url.trim().is_empty() {
                let (eff_url, eff_opts, active_proxy) = {
                    let cfg = state.config.read().unwrap();
                    let pm = state.engine.proxies();
                    let eff_url = crate::sub::apply_github_proxy(&input.url, &cfg.github_proxy);
                    let mut opts = input.options.clone();
                    if opts.user_agent.trim().is_empty() && !cfg.global_ua.is_empty() {
                        opts.user_agent = cfg.global_ua.clone();
                    }
                    let active_proxy = {
                        let (ob, _) = pm.resolve(&cfg.default_group, "");
                        if cfg.enabled && ob.kind() != "direct" {
                            Some(ob)
                        } else {
                            None
                        }
                    };
                    (eff_url, opts, active_proxy)
                };
                let primary = if eff_opts.via_proxy {
                    active_proxy.as_deref()
                } else {
                    None
                };
                match fetch_https(&eff_url, &eff_opts, state.upstream_dns, primary).await {
                    Ok(v) => v,
                    Err(e) => {
                        let fallback = if eff_opts.via_proxy {
                            None
                        } else {
                            active_proxy.as_deref()
                        };
                        if fallback.is_some() || eff_opts.via_proxy {
                            state.engine.telemetry().log(
                                "信息",
                                "订阅拉取",
                                &format!("首选线路失败（{e}），自动切换备用线路重试"),
                            );
                            match fetch_https(&eff_url, &eff_opts, state.upstream_dns, fallback)
                                .await
                            {
                                Ok(v) => v,
                                Err(_) => return err_resp(e),
                            }
                        } else {
                            return err_resp(e);
                        }
                    }
                }
            } else {
                return err_resp("请输入 HTTPS 订阅地址或粘贴/上传配置内容");
            };

            let mut bundle = match parse_subscription_content(&raw) {
                Ok(b) => b,
                Err(e) => return err_resp(e),
            };
            if !bundle.proxy_providers.is_empty() {
                let (opts, gh_proxy, via) = {
                    let cfg = state.config.read().unwrap();
                    let mut opts = input.options.clone();
                    if opts.user_agent.trim().is_empty() && !cfg.global_ua.is_empty() {
                        opts.user_agent = cfg.global_ua.clone();
                    }
                    let via = if opts.via_proxy {
                        let pm = state.engine.proxies();
                        let (ob, _) = pm.resolve(&cfg.default_group, "");
                        if ob.kind() != "direct" {
                            Some(ob)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    (opts, cfg.github_proxy.clone(), via)
                };
                let failed = crate::sub::expand_proxy_providers(
                    &mut bundle,
                    &opts,
                    &gh_proxy,
                    state.upstream_dns,
                    via.as_deref(),
                )
                .await;
                if failed > 0 {
                    return err_resp(format!("{failed} 个节点提供方拉取失败"));
                }
                if bundle.nodes.is_empty() {
                    return err_resp("proxy-providers 拉取后未找到可用节点");
                }
            }
            for n in &bundle.nodes {
                if let Err(e) = crate::state::core_node(n) {
                    return err_resp(e);
                }
            }
            bundle.usage = usage;
            let ticket = random_hex(12);
            let title = if input.title.trim().is_empty() {
                url::Url::parse(&input.url)
                    .ok()
                    .and_then(|u| u.host_str().map(|s| s.to_string()))
                    .unwrap_or_else(|| format!("订阅-{}", &ticket[..6]))
            } else {
                input.title.trim().chars().take(40).collect()
            };
            let preview_json = serde_json::json!({
                "ticket": ticket,
                "title": title,
                "format":bundle.format,"nameserver_policy":bundle.nameserver_policy,
                "node_count": bundle.nodes.len(),
                "group_count": bundle.groups.len(),
                "rule_count": bundle.rules.len(),
                "provider_count": bundle.providers.len(),
                "skipped": bundle.skipped,
                "usage": bundle.usage,
                "nodes": bundle.nodes.iter().map(|n| serde_json::json!({
                    "name": n.name, "type": n.kind, "server": n.server, "port": n.port,
                    "tls": n.tls, "pinned": n.fingerprint.is_some(), "skip_req": n.reality_public_key.is_none() && n.skip_cert_verify_requested,
                })).collect::<Vec<_>>(),
                "groups": bundle.groups.iter().map(|g| serde_json::json!({
                    "name": g.name, "type": g.kind, "count": g.proxies.len(), "include_all": g.include_all
                })).collect::<Vec<_>>(),
            });
            *state.draft.lock().unwrap() = Some(DraftImport {
                ticket,
                url: input.url.trim().to_string(),
                title,
                options: input.options,
                bundle,
                expires: Instant::now() + Duration::from_secs(600),
            });
            ok_resp(preview_json)
        }
        ("POST", "/api/sources/commit") => {
            #[derive(Deserialize)]
            struct In {
                ticket: String,
                #[serde(default = "default_true")]
                import_groups: bool,
                #[serde(default)]
                import_rules: bool,
                #[serde(default = "default_true")]
                allow_skip_verify: bool,
                #[serde(default)]
                interval_hours: u32,
                #[serde(default)]
                include_filter: String,
                #[serde(default)]
                exclude_filter: String,
                #[serde(default)]
                create_auto_group: bool,
                #[serde(default = "default_true")]
                activate: bool,
            }
            fn default_true() -> bool {
                true
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            let draft = {
                let mut g = state.draft.lock().unwrap();
                match g.take() {
                    Some(d) if d.ticket == input.ticket && Instant::now() < d.expires => d,
                    _ => return err_resp("预览已过期，请重新解析"),
                }
            };
            let mut cfg = state.config.read().unwrap().clone();
            if cfg.sources.len() >= MAX_SOURCES {
                return err_resp("最多支持 8 个订阅来源");
            }
            let src_id = random_hex(6);
            let (mut nodes, _) = crate::sub::filter_nodes_by_regex(
                draft.bundle.nodes,
                &input.include_filter,
                &input.exclude_filter,
            );
            if nodes.is_empty() {
                return err_resp("过滤后没有剩余节点，请调整关键词正则");
            }
            for n in &mut nodes {
                n.source_id = Some(src_id.clone());
            }
            let now_ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let src_id_for_auto = src_id.clone();
            let src_id_for_activate = src_id.clone();
            let is_first_source = cfg.sources.is_empty();
            cfg.sources.push(SubscriptionSource {
                id: src_id,
                title: draft.title.clone(),
                enabled: true,
                url: draft.url,
                interval_hours: input.interval_hours,
                updated_at: now_ts,
                options: draft.options,
                usage: draft.bundle.usage,
                nameserver_policy: draft.bundle.nameserver_policy,
                nodes,
                imported_groups: Vec::new(),
                pins: HashMap::new(),
                skip_verify: HashMap::new(),
                allow_skip_verify: input.allow_skip_verify,
                include_filter: input.include_filter,
                exclude_filter: input.exclude_filter,
            });
            if input.import_groups && !draft.bundle.groups.is_empty() {
                cfg.merge_imported_groups(draft.bundle.groups, is_first_source);
            }
            if input.create_auto_group {
                let base_name = format!("⚡ {} 优选", draft.title);
                let auto_name = if cfg.groups.iter().any(|g| g.name == base_name) {
                    format!(
                        "{base_name}-{}",
                        &src_id_for_auto[..3.min(src_id_for_auto.len())]
                    )
                } else {
                    base_name
                };
                let auto_group = ProxyGroupConfig {
                    name: auto_name.clone(),
                    kind: crate::config::GroupKind::UrlTest,
                    proxies: Vec::new(),
                    use_providers: Vec::new(),
                    include_all: false,
                    source_id: Some(src_id_for_auto),
                    filter: None,
                    exclude_filter: None,
                    url: cfg.test_url.clone(),
                    interval: 300,
                    tolerance: 50,
                    lazy: false,
                    strategy: Default::default(),
                    selected: None,
                    managed_active_sub: false,
                };
                if let Some(first_sel) = cfg
                    .groups
                    .iter_mut()
                    .find(|g| g.kind == crate::config::GroupKind::Select)
                {
                    if !first_sel.proxies.iter().any(|p| p == &auto_name) {
                        first_sel.proxies.insert(0, auto_name.clone());
                    }
                    if !input.activate {
                        first_sel.selected = Some(auto_name.clone());
                    }
                }
                let insert_pos = usize::from(!cfg.groups.is_empty());
                cfg.groups.insert(insert_pos, auto_group);
            }
            if input.import_rules && !draft.bundle.rules.is_empty() {
                cfg.rules.custom_rules = draft.bundle.rules;
            }
            for p in draft.bundle.providers {
                if !cfg.rules.providers.iter().any(|x| x.name == p.name) {
                    cfg.rules.providers.push(p);
                }
            }
            for f in draft.bundle.fake_ip_filter {
                if !cfg.dns.fake_ip_filter.contains(&f) {
                    cfg.dns.fake_ip_filter.push(f);
                }
            }
            for (h, ip) in draft.bundle.hosts {
                cfg.dns.hosts.entry(h).or_insert(ip);
            }
            let auto_to_test = if input.activate || is_first_source {
                cfg.activate_source(Some(&src_id_for_activate)).ok()
            } else {
                None
            };
            match state.apply_config(cfg, true).await {
                Ok(()) => {
                    if let Some(auto_name) = auto_to_test {
                        let st = state.clone();
                        tokio::spawn(async move {
                            let _ = st.check_group(&auto_name).await;
                        });
                    }
                    state.engine.telemetry().log(
                        "切换",
                        "订阅导入",
                        &format!("已导入订阅 {}", draft.title),
                    );
                    ok_resp(serde_json::json!({"ok": true, "id": src_id_for_activate}))
                }
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/sources/activate") => {
            #[derive(Deserialize)]
            struct In {
                #[serde(default)]
                id: String,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            let mut cfg = state.config.read().unwrap().clone();
            let target = if input.id.trim().is_empty() {
                None
            } else {
                Some(input.id.trim())
            };
            let label = match target {
                Some(tid) => cfg
                    .sources
                    .iter()
                    .find(|s| s.id == tid)
                    .map(|s| s.title.clone())
                    .unwrap_or_else(|| tid.to_string()),
                None => "全部订阅（合并）".to_string(),
            };
            let auto_name = match cfg.activate_source(target) {
                Ok(n) => n,
                Err(e) => return err_resp(e),
            };
            match state.apply_config(cfg, true).await {
                Ok(()) => {
                    let st = state.clone();
                    tokio::spawn(async move {
                        let _ = st.check_group(&auto_name).await;
                    });
                    state.engine.telemetry().log(
                        "切换",
                        "切换订阅",
                        &format!("当前订阅 → {label}"),
                    );
                    ok_resp(serde_json::json!({"ok": true, "active_group": label}))
                }
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/sources/refresh_all") => {
            let mut updated = 0;
            let mut errors = Vec::new();
            for (id, title) in state.refresh_jobs(None) {
                match state.refresh_source(&id, true).await {
                    Ok(()) => updated += 1,
                    Err(e) => errors.push(format!("{title}: {e}")),
                }
            }
            ok_resp(serde_json::json!({
                "ok": true, "updated": updated, "failed": errors.len(), "errors": errors,
            }))
        }
        ("POST", "/api/sources/options") => {
            #[derive(Deserialize)]
            struct In {
                id: String,
                allow_skip_verify: Option<bool>,
                enabled: Option<bool>,
                title: Option<String>,
                url: Option<String>,
                interval_hours: Option<u32>,
                include_filter: Option<String>,
                exclude_filter: Option<String>,
                user_agent: Option<String>,
                custom_headers: Option<Vec<String>>,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            if let Some(ref u) = input.url {
                let ut = u.trim();
                if !ut.is_empty() && (!ut.starts_with("https://") || url::Url::parse(ut).is_err()) {
                    return err_resp("订阅地址必须是有效的 HTTPS URL");
                }
            }
            if let Some(ref p) = input.include_filter {
                if !p.trim().is_empty() && regex_lite::Regex::new(p.trim()).is_err() {
                    return err_resp("筛选节点正则无效");
                }
            }
            if let Some(ref p) = input.exclude_filter {
                if !p.trim().is_empty() && regex_lite::Regex::new(p.trim()).is_err() {
                    return err_resp("排除节点正则无效");
                }
            }
            let mut cfg = state.config.read().unwrap().clone();
            let mut disabled_active = false;
            let Some(src) = cfg.sources.iter_mut().find(|s| s.id == input.id) else {
                return err_resp("找不到订阅来源");
            };
            if let Some(en) = input.enabled {
                src.enabled = en;
                if !en && cfg.active_source_id.as_deref() == Some(input.id.as_str()) {
                    disabled_active = true;
                }
            }
            if let Some(v) = input.allow_skip_verify {
                src.allow_skip_verify = v;
            }
            if let Some(iv) = input.interval_hours {
                src.interval_hours = iv.min(168);
            }
            if let Some(t) = input.title {
                let clean: String = t.trim().chars().take(40).collect();
                if !clean.is_empty() {
                    src.title = clean;
                }
            }
            if let Some(u) = input.url {
                let ut = u.trim();
                if !ut.is_empty() {
                    src.url = ut.to_string();
                }
            }
            if let Some(inc) = input.include_filter {
                src.include_filter = inc.trim().to_string();
            }
            if let Some(exc) = input.exclude_filter {
                src.exclude_filter = exc.trim().to_string();
            }
            if let Some(ua) = input.user_agent {
                src.options.user_agent = ua.trim().to_string();
            }
            if let Some(hdrs) = input.custom_headers {
                src.options.custom_headers = hdrs
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .take(16)
                    .collect();
            }
            if disabled_active {
                let fallback = cfg.sources.iter().find(|s| s.enabled).map(|s| s.id.clone());
                let _ = cfg.activate_source(fallback.as_deref());
            }
            match state.apply_config(cfg, true).await {
                Ok(()) => ok_resp(serde_json::json!({"ok": true})),
                Err(e) => err_resp(e),
            }
        }
        // ---- Quick Settings / Config Manage / Website Access Check ----
        ("POST", "/api/quick") => {
            #[derive(Deserialize)]
            struct In {
                mode: Option<RunMode>,
                fake_ip: Option<bool>,
                preset: Option<crate::config::RulePreset>,
                sniff_enabled: Option<bool>,
                filter_ipv6: Option<bool>,
                direct_games: Option<bool>,
                proxy_telegram_ip: Option<bool>,
                allow_insecure_nodes: Option<bool>,
                default_group: Option<String>,
                test_url: Option<String>,
                github_proxy: Option<String>,
                urltest_tolerance: Option<u32>,
                urltest_interval: Option<u32>,
                global_ua: Option<String>,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            let mut cfg = state.config.read().unwrap().clone();
            if let Some(v) = input.mode {
                cfg.mode = v;
            }
            if let Some(v) = input.fake_ip {
                cfg.dns.fake_ip = v;
            }
            if let Some(v) = input.preset {
                cfg.rules.preset = v;
            }
            if let Some(v) = input.sniff_enabled {
                cfg.sniff.enabled = v;
            }
            if let Some(v) = input.filter_ipv6 {
                cfg.dns.filter_ipv6 = v;
            }
            if let Some(v) = input.direct_games {
                cfg.rules.direct_games = v;
            }
            if let Some(v) = input.proxy_telegram_ip {
                cfg.rules.proxy_telegram_ip = v;
            }
            if let Some(v) = input.allow_insecure_nodes {
                cfg.allow_insecure_nodes = v;
            }
            if let Some(g) = input.default_group {
                if !g.is_empty() {
                    cfg.default_group = g;
                }
            }
            if let Some(u) = input.test_url {
                if u.starts_with("http") {
                    cfg.test_url = u;
                }
            }
            if let Some(p) = input.github_proxy {
                cfg.github_proxy = p.trim().to_string();
            }
            if let Some(t) = input.urltest_tolerance {
                cfg.urltest_tolerance = t.min(5000);
            }
            if let Some(i) = input.urltest_interval {
                cfg.urltest_interval = i.min(86400);
            }
            if let Some(ua) = input.global_ua {
                cfg.global_ua = ua.trim().to_string();
            }
            match state.apply_config(cfg, true).await {
                Ok(()) => overview_response(state),
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/traffic/save") => {
            let Ok(tc) = serde_json::from_slice::<crate::config::TrafficControlConfig>(&req.body)
            else {
                return err_resp("流量控制配置无效");
            };
            let mut cfg = state.config.read().unwrap().clone();
            cfg.traffic = tc;
            match state.apply_config(cfg, true).await {
                Ok(()) => ok_resp(serde_json::json!({"ok": true})),
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/diag/dns") => {
            #[derive(Deserialize)]
            struct In {
                domain: String,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            let domain = input
                .domain
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if domain.is_empty() {
                return err_resp("请输入测试域名");
            }
            let started = Instant::now();
            let rules = state.rules();
            let dec = rules.evaluate(&domain, None, 443, None, None);
            let dns_cfg = state.config.read().unwrap().dns.clone();
            let filter_matched = dns_cfg
                .fake_ip_filter
                .iter()
                .any(|p| crate::rules::match_wildcard(p, &domain));
            let allow_fake = if dns_cfg
                .fake_ip_filter_mode
                .eq_ignore_ascii_case("whitelist")
            {
                filter_matched
            } else {
                !filter_matched
            };
            let host_hit = dns_cfg.hosts.get(&domain).cloned();
            let will_fake = host_hit.is_none()
                && dns_cfg.fake_ip
                && allow_fake
                && rules.should_fake_ip(&domain);
            let upstream_res = if host_hit.is_some() {
                Ok(Vec::new())
            } else {
                state.diagnose(&domain).await
            };
            let ms = started.elapsed().as_millis() as u64;
            let ips: Vec<String> = upstream_res
                .as_ref()
                .map(|v| v.iter().map(|ip| ip.to_string()).collect())
                .unwrap_or_default();
            ok_resp(serde_json::json!({
                "domain": domain,
                "rule": dec.rule,
                "target": dec.target,
                "is_proxy": dec.is_proxy,
                "will_fake_ip": will_fake,
                "host_override": host_hit,
                "upstream_ips": ips,
                "upstream_error": upstream_res.err().map(|e| e.to_string()).unwrap_or_default(),
                "ms": ms,
            }))
        }
        ("GET", "/api/config/raw") => {
            let cfg = state.config.read().unwrap().clone();
            ok_resp(serde_json::json!({ "config": cfg }))
        }
        ("POST", "/api/config/raw") => {
            let Ok(next) = serde_json::from_slice::<crate::config::AppConfig>(&req.body) else {
                return err_resp("JSON 配置格式无效，请检查语法");
            };
            match state.apply_config(next, true).await {
                Ok(()) => {
                    state
                        .engine
                        .telemetry()
                        .log("切换", "配置管理", "已保存并热重载完整配置");
                    ok_resp(serde_json::json!({"ok": true}))
                }
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/config/reset") => {
            let def = crate::config::AppConfig::default();
            match state.apply_config(def, true).await {
                Ok(()) => {
                    state
                        .engine
                        .telemetry()
                        .log("切换", "配置管理", "已恢复默认出厂配置");
                    ok_resp(serde_json::json!({"ok": true}))
                }
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/reload") => {
            let cfg = state.config.read().unwrap().clone();
            state.engine.telemetry().disconnect_all();
            match state.apply_config(cfg, false).await {
                Ok(()) => {
                    state.engine.telemetry().log(
                        "切换",
                        "核心重载",
                        "已手动重载内核、策略组与规则",
                    );
                    ok_resp(serde_json::json!({"ok": true}))
                }
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/ipcheck") => {
            let pm = state.engine.proxies();
            let default_grp = state.config.read().unwrap().default_group.clone();
            let (proxy_ob, _) = pm.resolve(&default_grp, "api-ipv4.ip.sb");
            let (direct_ob, _) = pm.resolve("DIRECT", "api-ipv4.ip.sb");
            let direct_geo = fetch_geoip_via(direct_ob.as_ref(), true).await;
            let proxy_geo = if proxy_ob.kind() == "direct" {
                direct_geo.clone()
            } else {
                fetch_geoip_via(proxy_ob.as_ref(), false).await
            };
            ok_resp(serde_json::json!({
                "direct": direct_geo,
                "proxy": proxy_geo,
                "exit": proxy_ob.name(),
            }))
        }
        ("POST", "/api/streamcheck") => {
            let pm = state.engine.proxies();
            let default_grp = state.config.read().unwrap().default_group.clone();
            let (ob, _) = pm.resolve(&default_grp, "www.netflix.com");
            let items = check_streaming_via(ob.as_ref()).await;
            ok_resp(serde_json::json!({
                "exit": ob.name(),
                "items": items,
            }))
        }
        ("POST", "/api/sitecheck") => {
            let pm = state.engine.proxies();
            let default_grp = state.config.read().unwrap().default_group.clone();
            let (proxy_ob, _) = pm.resolve(&default_grp, "www.google.com");
            let (direct_ob, _) = pm.resolve("DIRECT", "www.baidu.com");

            let sites: &[(&str, &str, bool)] = &[
                ("百度", "https://www.baidu.com/", false),
                ("淘宝", "https://www.taobao.com/", false),
                ("GitHub", "https://github.com/", true),
                ("Google", "https://www.gstatic.com/generate_204", true),
                ("YouTube", "https://www.youtube.com/generate_204", true),
                ("OpenAI", "https://chatgpt.com/", true),
            ];
            let mut results = Vec::with_capacity(sites.len());
            for &(label, url, via_proxy) in sites {
                let ob = if via_proxy {
                    proxy_ob.clone()
                } else {
                    direct_ob.clone()
                };
                let res = probe_outbound(ob.as_ref(), url).await;
                results.push(serde_json::json!({
                    "name": label,
                    "via": if via_proxy { ob.name() } else { "DIRECT" },
                    "ok": res.is_ok(),
                    "ms": res.as_ref().map(|r| r.millis).unwrap_or(0),
                    "error": res.err().unwrap_or_default(),
                }));
            }
            ok_resp(serde_json::json!({ "sites": results }))
        }
        ("POST", "/api/sources/refresh") => {
            #[derive(Deserialize)]
            struct In {
                id: String,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            match state.refresh_source(&input.id, false).await {
                Ok(()) => ok_resp(serde_json::json!({"ok": true})),
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/sources/delete") => {
            #[derive(Deserialize)]
            struct In {
                id: String,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            let mut cfg = state.config.read().unwrap().clone();
            let was_active = cfg.active_source_id.as_deref() == Some(input.id.as_str());
            cfg.sources.retain(|s| s.id != input.id);
            if was_active {
                let next_id = cfg.sources.iter().find(|s| s.enabled).map(|s| s.id.clone());
                let _ = cfg.activate_source(next_id.as_deref());
            }
            match state.apply_config(cfg, true).await {
                Ok(()) => ok_resp(serde_json::json!({"ok": true})),
                Err(e) => err_resp(e),
            }
        }

        // ---- Rules, Providers & Rule Tester ----
        ("POST", "/api/rules/save") => {
            let Ok(next_rules) = serde_json::from_slice::<RuleConfig>(&req.body) else {
                return err_resp("规则配置格式无效");
            };
            let mut cfg = state.config.read().unwrap().clone();
            cfg.rules = next_rules;
            match state.apply_config(cfg, true).await {
                Ok(()) => ok_resp(serde_json::json!({"ok": true})),
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/rules/provider/refresh") => {
            #[derive(Deserialize)]
            struct In {
                name: String,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            match state.refresh_rule_provider(&input.name).await {
                Ok(count) => ok_resp(serde_json::json!({"ok": true, "count": count})),
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/rules/check") => {
            #[derive(Deserialize)]
            struct In {
                target: String,
                #[serde(default)]
                port: u16,
                #[serde(default)]
                client: String,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            let t = input.target.trim();
            let port = if input.port == 0 { 443 } else { input.port };
            let (domain, ip) = match t.parse::<std::net::IpAddr>() {
                Ok(a) => ("", Some(a)),
                Err(_) => (t, None),
            };
            let (src_ip, src_mac) = if let Some(m) = normalize_mac(&input.client) {
                (None, Some(m))
            } else if let Ok(ip_c) = input.client.trim().parse::<std::net::IpAddr>() {
                let mac = state.arp.lookup_mac(&ip_c.to_string());
                (Some(ip_c), mac)
            } else {
                (None, None)
            };
            let rules = state.rules();
            let dec = rules.evaluate(domain, ip, port, src_ip, src_mac.as_deref());
            let pm = state.engine.proxies();
            let (ob, chain) = pm.resolve(&dec.target, domain);
            ok_resp(serde_json::json!({
                "is_proxy": dec.is_proxy,
                "rule": dec.rule,
                "target": dec.target,
                "chain": chain,
                "outbound": ob.name(),
            }))
        }

        // ---- DNS & Sniffing ----
        ("POST", "/api/dns/save") => {
            #[derive(Deserialize)]
            struct In {
                dns: DnsConfig,
                sniff: SniffConfig,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("DNS/嗅探配置格式无效");
            };
            let mut cfg = state.config.read().unwrap().clone();
            cfg.dns = input.dns;
            cfg.sniff = input.sniff;
            match state.apply_config(cfg, true).await {
                Ok(()) => ok_resp(serde_json::json!({"ok": true})),
                Err(e) => err_resp(e),
            }
        }
        ("POST", "/api/dns/flush") | ("POST", "/cache/fakeip/flush") => {
            let (dns_cleared, fake_cleared) = state.engine.flush_fakeip();
            ok_resp(serde_json::json!({
                "ok": true,
                "dns_cleared": dns_cleared,
                "fake_cleared": fake_cleared,
            }))
        }

        // ---- Devices ----
        ("POST", "/api/devices/save") => {
            #[derive(Deserialize)]
            struct In {
                devices: Vec<DeviceRule>,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("设备规则格式无效");
            };
            if input.devices.len() > 64 {
                return err_resp("最多支持 64 条设备规则");
            }
            let mut cfg = state.config.read().unwrap().clone();
            cfg.devices = input.devices;
            match state.apply_config(cfg, true).await {
                Ok(()) => ok_resp(serde_json::json!({"ok": true})),
                Err(e) => err_resp(e),
            }
        }

        // ---- Mixed LAN Proxy ----
        ("POST", "/api/mixed/save") => {
            #[derive(Deserialize)]
            struct In {
                enabled: bool,
                port: u16,
                allow_lan: bool,
                allowed_client: String,
                require_auth: bool,
                username: String,
                #[serde(default)]
                rotate_password: bool,
                use_rules: bool,
                exit_target: String,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("混合代理配置无效");
            };
            let mut cfg = state.config.read().unwrap().clone();
            let mut new_pass = None;
            let mut digest = cfg.mixed.password_sha256.clone();
            if input.require_auth && (digest.is_empty() || input.rotate_password) {
                let p = random_hex(12);
                digest = sha256_hex(p.as_bytes());
                new_pass = Some(p);
            }
            cfg.mixed = MixedConfig {
                users: Default::default(),
                enabled: input.enabled,
                port: if input.port == 0 { 7890 } else { input.port },
                allow_lan: input.allow_lan,
                allowed_client: input.allowed_client.trim().to_string(),
                require_auth: input.require_auth,
                username: if input.username.trim().is_empty() {
                    "zteclash".into()
                } else {
                    input.username.trim().to_string()
                },
                password_sha256: digest,
                use_rules: input.use_rules,
                exit_target: input.exit_target,
            };
            match state.apply_config(cfg, true).await {
                Ok(()) => ok_resp(serde_json::json!({ "ok": true, "password": new_pass })),
                Err(e) => err_resp(e),
            }
        }

        // ---- Connections, Logs, Diagnostics ----
        ("POST", "/api/connections/close") => {
            #[derive(Deserialize)]
            struct In {
                #[serde(default)]
                id: u64,
                #[serde(default)]
                all: bool,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            if input.all {
                let n = state.engine.telemetry().disconnect_all();
                ok_resp(serde_json::json!({"ok": true, "closed": n}))
            } else {
                let ok = state.engine.telemetry().disconnect_flow(input.id);
                ok_resp(serde_json::json!({"ok": ok}))
            }
        }
        ("POST", "/api/events/detail") => {
            #[derive(Deserialize)]
            struct In {
                enable: bool,
            }
            let Ok(input) = serde_json::from_slice::<In>(&req.body) else {
                return err_resp("参数无效");
            };
            state.engine.telemetry().set_detail_mode(input.enable);
            ok_resp(serde_json::json!({"ok": true}))
        }
        ("POST", "/api/events/clear") => {
            state.engine.telemetry().clear_events();
            ok_resp(serde_json::json!({"ok": true}))
        }
        ("POST", "/api/diagnose") => {
            let dns_start = Instant::now();
            let dns_ok = crate::netutil::dns_query_simple(state.upstream_dns, "www.gstatic.com", 1)
                .await
                .is_ok();
            let dns_ms = dns_start.elapsed().as_millis() as u64;
            let (default_grp, test_url) = {
                let cfg = state.config.read().unwrap();
                (cfg.default_group.clone(), cfg.test_url.clone())
            };
            let pm = state.engine.proxies();
            let (ob, chain) = pm.resolve(&default_grp, "www.gstatic.com");
            let proxy_res = probe_outbound(ob.as_ref(), &test_url).await;
            ok_resp(serde_json::json!({
                "roots_loaded": state.roots_loaded,
                "dns_ok": dns_ok,
                "dns_ms": dns_ms,
                "exit": ob.name(),
                "chain": chain,
                "proxy_ok": proxy_res.is_ok(),
                "proxy_ms": proxy_res.as_ref().map(|r| r.millis).unwrap_or(0),
                "proxy_error": proxy_res.err().unwrap_or_default(),
            }))
        }

        // ---- Clash / Mihomo External Controller Compatible API ----
        ("GET", "/version") => ok_resp(serde_json::json!({
            "version": "ZTEClash 1.1.1",
            "meta": true,
            "premium": true,
        })),
        ("GET", "/configs") => {
            let cfg = state.config.read().unwrap();
            ok_resp(serde_json::json!({
                "mixed-port": cfg.mixed.port,
                "allow-lan": cfg.mixed.allow_lan,
                "mode": cfg.mode.as_str(),
                "ipv6": !cfg.dns.filter_ipv6,
            }))
        }
        ("PATCH", "/configs") => {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&req.body) {
                if let Some(m) = v.get("mode").and_then(|x| x.as_str()) {
                    let mut cfg = state.config.read().unwrap().clone();
                    cfg.mode = match m.to_ascii_lowercase().as_str() {
                        "global" => RunMode::Global,
                        "direct" => RunMode::Direct,
                        _ => RunMode::Rule,
                    };
                    if let Err(e) = state.apply_config(cfg, true).await {
                        return err_resp(e);
                    }
                }
            }
            (204, serde_json::json!({}))
        }
        ("GET", "/proxies") => {
            let pm = state.engine.proxies();
            let lats = pm.get_latencies();
            let mut map = serde_json::Map::new();
            for g in pm.snapshots() {
                map.insert(
                    g.name.clone(),
                    serde_json::json!({
                        "name": g.name, "type": g.kind, "now": g.now, "all": g.all, "history": []
                    }),
                );
            }
            for (name, ob) in &pm.outbounds {
                let d = lats.get(name).copied().unwrap_or(0);
                map.insert(
                    name.clone(),
                    serde_json::json!({
                        "name": name, "type": ob.kind(),
                        "history": if d > 0 { vec![serde_json::json!({"delay": d})] } else { vec![] }
                    }),
                );
            }
            ok_resp(serde_json::json!({ "proxies": map }))
        }
        ("PUT", p) if p.starts_with("/proxies/") => {
            let gname = percent_encoding::percent_decode_str(&p["/proxies/".len()..])
                .decode_utf8_lossy()
                .to_string();
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&req.body) {
                if let Some(member) = v.get("name").and_then(|x| x.as_str()) {
                    if let Err(e) = state.engine.select_proxy(&gname, member) {
                        return err_resp(e);
                    }

                    return (204, serde_json::json!({}));
                }
            }
            err_resp("invalid payload")
        }
        ("GET", "/rules") => {
            let rules = state.rules();
            let items: Vec<_> = rules
                .custom_rules
                .iter()
                .map(|r| serde_json::json!({"payload": r.desc, "proxy": r.target}))
                .collect();
            ok_resp(serde_json::json!({ "rules": items }))
        }
        ("GET", "/connections") => ok_resp(serde_json::json!({
            "downloadTotal": state.engine.telemetry().down_total.load(Ordering::Relaxed),
            "uploadTotal": state.engine.telemetry().up_total.load(Ordering::Relaxed),
            "connections": state.engine.telemetry().snapshot_flows(),
        })),
        ("DELETE", "/connections") => {
            state.engine.telemetry().disconnect_all();
            (204, serde_json::json!({}))
        }

        _ => (404, serde_json::json!({"error": "Not Found"})),
    }
}

// Avoid waiting for host inventory or reloading all editor drafts on a quick change.
fn overview_response(state: &Arc<AppState>) -> (u16, serde_json::Value) {
    let cfg = state.config.read().unwrap();
    let pm = state.engine.proxies();
    let (exit, chain) = pm.resolve_route(cfg.active_target(), "", Some(&[]));
    let selections: Vec<_> = pm
        .groups
        .values()
        .map(|g| {
            serde_json::json!({
                "name": g.config.name,
                "now": g.current.read().unwrap().clone(),
                "healthy": g.healthy.load(Ordering::Relaxed),
                "last_check": *g.last_check.read().unwrap(),
            })
        })
        .collect();
    ok_resp(serde_json::json!({
        "ok": true,
        "selections": selections,
        "serial": state.serial.load(Ordering::Relaxed),
        "mode": cfg.mode,
        "enabled": cfg.enabled,
        "core_uptime": state.engine.telemetry().core_uptime(),
        "preset": cfg.rules.preset,
        "direct_games": cfg.rules.direct_games,
        "fake_ip": cfg.dns.fake_ip,
        "filter_ipv6": cfg.dns.filter_ipv6,
        "sniff_enabled": cfg.sniff.enabled,
        "active_exit": exit.name(),
        "active_chain": chain,
    }))
}

async fn build_status_json(state: &Arc<AppState>) -> (u16, serde_json::Value) {
    let (host_devices, (_, listeners)) = tokio::join!(crate::fetch_host_devices(), state.health());
    let arp_map = state.arp.snapshot();
    let cfg = state.config.read().unwrap().clone();
    let pm = state.engine.proxies();
    let lats = pm.get_latencies();
    let (active_ob, active_chain) = pm.resolve_route(cfg.active_target(), "", Some(&[]));

    // Fast member changes do not rebuild the manager. Return the persisted
    // selections so a later edit of another group cannot revert them.
    let mut groups = pm.snapshots();
    for (group, saved) in groups.iter_mut().zip(&cfg.groups) {
        group.config.selected.clone_from(&saved.selected);
    }

    let sources_view: Vec<_> = cfg
        .sources
        .iter()
        .map(|s| {
            let url_host = url::Url::parse(&s.url)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_string()))
                .unwrap_or_default();
            serde_json::json!({
                "id": s.id,
                "title": s.title,
                "enabled": s.enabled,
                "active": cfg.active_source_id.as_deref() == Some(s.id.as_str()),
                "has_url": !s.url.is_empty(),
                "url_host": url_host,
                "interval_hours": s.interval_hours,
                "updated_at": s.updated_at,
                "usage": s.usage,
                "node_count": s.nodes.len(),
                "pin_count": s.pins.len(),
                "skip_count": s.skip_verify.len(),
                "allow_skip_verify": s.allow_skip_verify,
                "include_filter": s.include_filter,
                "exclude_filter": s.exclude_filter,
                "user_agent": s.options.user_agent,
                "custom_headers": s.options.custom_headers,
            })
        })
        .collect();

    let nodes_view: Vec<_> = cfg
        .sources
        .iter()
        .filter(|s| s.enabled)
        .flat_map(|s| {
            let cfg_ref = &cfg;
            let lats_ref = &lats;
            let manager = &pm;
            s.nodes.iter().map(move |n| {
                let key = manager.node_key(&s.id, &n.name);
                serde_json::json!({
                    "name": key,
                    "original_name": n.name,
                    "type": n.kind,
                    "server": n.server,
                    "port": n.port,
                    "source_id": s.id,
                    "source_title": s.title,
                    "network": n.network.as_deref().unwrap_or("tcp"),
                    "tls": n.tls,
                    "pinned": cfg_ref.effective_pin(s, n).is_some(),
                    "supports_pin": n.supports_tls_pin(),
                    "skip_verify_active": cfg_ref.skip_verify_active(s, n),
                    "skip_verify_requested": n.reality_public_key.is_none() && n.skip_cert_verify_requested,
                    "ports": n.ports,
                    "dialer_proxy": n.dialer_proxy,
                    "favorite": cfg_ref.favorites.iter().any(|v| v == key),
                    "latency": lats_ref.get(key).copied(),
                })
            })
        })
        .collect();

    ok_resp(serde_json::json!({
        "version": "1.1.1","listeners":listeners,
        "active_source_id": cfg.active_source_id,
        "engine": "ZTEClash Pure Rust (Zero-GC)",
        "enabled": cfg.enabled,
        "mode": cfg.mode,
        "default_group": cfg.default_group,
        "core_uptime": state.engine.telemetry().core_uptime(),
        "active_exit": active_ob.name(),
        "active_chain": active_chain,
        "lan_ip": state.lan_ip.to_string(),
        "upstream_dns": state.upstream_dns.to_string(),
        "roots_loaded": state.roots_loaded,
        "profile": state.profile_name,
        "slot_capacity": state.slot_capacity,
        "serial": state.serial.load(Ordering::Relaxed),
        "groups": groups,
        "nodes": nodes_view,
        "sources": sources_view,
        "rules": cfg.rules,
        "dns": cfg.dns,
        "sniff": cfg.sniff,
        "traffic": cfg.traffic,
        "mixed": {
            "enabled": cfg.mixed.enabled,
            "port": cfg.mixed.port,
            "allow_lan": cfg.mixed.allow_lan,
            "allowed_client": cfg.mixed.allowed_client,
            "require_auth": cfg.mixed.require_auth,
            "username": cfg.mixed.username,
            "configured_password": !cfg.mixed.password_sha256.is_empty(),
            "use_rules": cfg.mixed.use_rules,
            "exit_target": cfg.mixed.exit_target,
        },
        "devices": cfg.devices,
        "host_devices": host_devices,
        "arp_neighbors": arp_map,
        "geosite_info": geosite::GeoCatalog::lock_info(),
        "geosite_loaded": geosite::catalog().loaded_sets(),
        "test_url": cfg.test_url,
        "urltest_tolerance": cfg.urltest_tolerance,
        "urltest_interval": cfg.urltest_interval,
        "github_proxy": cfg.github_proxy,
        "global_ua": cfg.global_ua,
        "allow_insecure_nodes": cfg.allow_insecure_nodes,
    }))
}

fn build_metrics_json(state: &Arc<AppState>, details: bool) -> serde_json::Value {
    let (rss, peak_rss) = crate::state::read_process_memory();
    let dns = state.engine.dns_stats();
    let fake_used = dns.fake_pool_len;
    let slots_used = state.engine.telemetry().active.load(Ordering::Relaxed);
    serde_json::json!({
        "uptime": state.engine.telemetry().started.elapsed().as_secs(),
        "core_uptime": state.engine.telemetry().core_uptime(),
        "rss": rss,
        "peak_rss": peak_rss,
        "load_avg": crate::state::read_load_avg(),
        "slots_used": slots_used,
        "slots_capacity": state.slot_capacity,
        "up_total": state.engine.telemetry().up_total.load(Ordering::Relaxed),
        "down_total": state.engine.telemetry().down_total.load(Ordering::Relaxed),
        "history": state.engine.telemetry().speed_history(),
        "active": state.engine.telemetry().active.load(Ordering::Relaxed),
        "opened": state.engine.telemetry().opened.load(Ordering::Relaxed),
        "failed": state.engine.telemetry().failed.load(Ordering::Relaxed),
        "refused": state.engine.telemetry().refused.load(Ordering::Relaxed),
        "idle_closed": state.engine.telemetry().idle_closed.load(Ordering::Relaxed),
        "dns_proxy": dns.hits_proxy,
        "dns_direct": dns.hits_direct,
        "dns_cache_hits": dns.cache_hits,
        "dns_cache_len": dns.cache_len,
        "dns_retries": dns.retries_tcp,
        "dns_failures": dns.failures,
        "fake_used": fake_used,
        "fake_limit": crate::dns::FAKE_POOL_LIMIT,
        // v0.7.0 exposes occupancy but not the cumulative rejection counter.
        "fake_full": serde_json::Value::Null,
        "fake_at_capacity": fake_used >= crate::dns::FAKE_POOL_LIMIT,
        "latencies": state.engine.proxies().get_latencies(),
        "connections": if details { state.engine.telemetry().snapshot_flows() } else { Vec::new() },
        "serial": state.serial.load(Ordering::Relaxed),
    })
}

fn build_support_report(state: &Arc<AppState>) -> serde_json::Value {
    let dns = state.engine.dns_stats();
    let (rss, peak_rss) = crate::state::read_process_memory();
    let cfg = state.config.read().unwrap();
    let mut proto_counts: HashMap<String, usize> = HashMap::new();
    for n in cfg.all_nodes() {
        *proto_counts.entry(n.kind.clone()).or_default() += 1;
    }
    let events = state.engine.telemetry().get_events(0);
    let md = format!(
        "# ZTEClash 脱敏诊断报告\n\n- 版本: 1.1.1 (Pure Rust Static)\n- 档位: {} (槽位上限 {})\n- 运行模式: {} (启用: {})\n- 常驻内存 RSS: {:.2} MiB (峰值 {:.2} MiB)\n- 订阅数: {} · 节点数: {} · 策略组: {} · 自定义规则: {}\n- 协议分布: {:?}\n- 连接统计: 活跃 {}, 累计 {}, 失败 {}, 满槽拒绝 {}, 空闲回收 {}\n- DNS 统计: 虚拟解析 {}, 真实解析 {}, 缓存命中 {}, 失败 {}\n- 宿主根证书已加载: {}\n- 最近事件数: {}\n",
        state.profile_name,
        state.slot_capacity,
        cfg.mode.as_str(),
        cfg.enabled,
        rss as f64 / 1048576.0,
        peak_rss as f64 / 1048576.0,
        cfg.sources.len(),
        cfg.all_nodes().len(),
        cfg.groups.len(),
        cfg.rules.custom_rules.len(),
        proto_counts,
        state.engine.telemetry().active.load(Ordering::Relaxed),
        state.engine.telemetry().opened.load(Ordering::Relaxed),
        state.engine.telemetry().failed.load(Ordering::Relaxed),
        state.engine.telemetry().refused.load(Ordering::Relaxed),
        state.engine.telemetry().idle_closed.load(Ordering::Relaxed),
        dns.hits_proxy,
        dns.hits_direct,
        dns.cache_hits,
        dns.failures,
        state.roots_loaded,
        events.len(),
    );
    serde_json::json!({
        "markdown": md,
        "json": {
            "version": "1.1.1",
        "active_source_id": cfg.active_source_id,
            "profile": state.profile_name,
            "mode": cfg.mode.as_str(),
            "enabled": cfg.enabled,
            "rss_bytes": rss,
            "peak_rss_bytes": peak_rss,
            "sources_count": cfg.sources.len(),
            "nodes_count": cfg.all_nodes().len(),
            "groups_count": cfg.groups.len(),
            "protocols": proto_counts,
            "roots_loaded": state.roots_loaded,
            "events": events,
        }
    })
}

fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut b);
    hex::encode(b)
}

async fn https_get_small(
    ob: &dyn crate::outbound::Outbound,
    host: &str,
    path: &str,
) -> Result<(u16, String), String> {
    let target = crate::netutil::TargetAddr::Domain(host.to_string(), 443);
    let stream = tokio::time::timeout(Duration::from_secs(7), ob.dial_tcp(&target))
        .await
        .map_err(|_| "连接超时".to_string())?
        .map_err(|e| format!("连接失败: {e}"))?;
    let mut tls = tokio::time::timeout(
        Duration::from_secs(6),
        crate::transport::wrap_tls(stream, host, &["http/1.1".to_string()], None, false),
    )
    .await
    .map_err(|_| "TLS 超时".to_string())?
    .map_err(|e| format!("TLS 失败: {e}"))?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Linux; Android 14)\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())
        .await
        .map_err(|_| "发送失败".to_string())?;
    let _ = tls.flush().await;
    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    while raw.len() < 32768 {
        match tokio::time::timeout(Duration::from_secs(5), tls.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => raw.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => break,
        }
    }
    let pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("无效响应")?;
    let hdr = std::str::from_utf8(&raw[..pos]).unwrap_or("");
    let code: u16 = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let is_chunked = hdr.lines().any(|l| {
        l.split_once(':')
            .map(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
            })
            .unwrap_or(false)
    });
    let body_raw = &raw[pos + 4..];
    let body_bytes = if is_chunked {
        decode_http_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    let body = String::from_utf8_lossy(&body_bytes).to_string();
    Ok((code, body))
}

fn decode_http_chunked(raw: &[u8]) -> Vec<u8> {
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
        if clen == 0 {
            break;
        }
        let end = (pos + clen).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    out
}

fn parse_geoip_json(body: &str, ms: u64) -> Option<serde_json::Value> {
    let trimmed = body.trim();
    let json_slice = match (trimmed.find('{'), trimmed.rfind('}')) {
        (Some(s), Some(e)) if e >= s => &trimmed[s..=e],
        _ => trimmed,
    };
    let v: serde_json::Value = serde_json::from_str(json_slice).ok()?;

    // 1. myip.ipip.net/json -> {"ret":"ok","data":{"ip":"...","location":["中国","省","市","","运营商"]}}
    if let Some(data) = v.get("data").and_then(|d| d.as_object()) {
        if let Some(ip) = data
            .get("ip")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            let locs: Vec<&str> = data
                .get("location")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|i| i.as_str())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let country = locs.iter().take(3).copied().collect::<Vec<_>>().join(" ");
            let isp = if locs.len() > 3 {
                locs[3..].join(" ")
            } else {
                String::new()
            };
            return Some(serde_json::json!({
                "ok": true,
                "ip": ip,
                "country": country,
                "country_code": "",
                "isp": isp,
                "ms": ms,
            }));
        }
    }

    // 2. api-ipv4.ip.sb/geoip, ipinfo.io/json, ipwho.is
    let ip = v
        .get("ip")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())?;
    let country = v.get("country").and_then(|x| x.as_str()).unwrap_or("");
    let city = v.get("city").and_then(|x| x.as_str()).unwrap_or("");
    let region = if !city.is_empty() && !city.eq_ignore_ascii_case(country) {
        format!("{country} {city}").trim().to_string()
    } else {
        country.to_string()
    };
    let isp = v
        .get("isp")
        .or_else(|| v.get("organization"))
        .or_else(|| v.get("org"))
        .or_else(|| v.get("connection").and_then(|c| c.get("isp")))
        .and_then(|x| x.as_str())
        .unwrap_or("");
    Some(serde_json::json!({
        "ok": true,
        "ip": ip,
        "country": region,
        "country_code": v.get("country_code").and_then(|x| x.as_str()).unwrap_or(""),
        "isp": isp,
        "ms": ms,
    }))
}

async fn fetch_geoip_via(ob: &dyn crate::outbound::Outbound, is_direct: bool) -> serde_json::Value {
    let endpoints: &[(&str, &str)] = if is_direct {
        &[
            ("myip.ipip.net", "/json"),
            ("api-ipv4.ip.sb", "/geoip"),
            ("ipinfo.io", "/json"),
        ]
    } else {
        &[
            ("api-ipv4.ip.sb", "/geoip"),
            ("ipinfo.io", "/json"),
            ("ipwho.is", "/"),
        ]
    };
    let mut last_err = "解析 IP 信息失败".to_string();
    for &(host, path) in endpoints {
        let started = Instant::now();
        match https_get_small(ob, host, path).await {
            Ok((200, body)) => {
                let ms = started.elapsed().as_millis() as u64;
                if let Some(res) = parse_geoip_json(&body, ms) {
                    return res;
                }
                last_err = format!("{host} 返回非 JSON");
            }
            Ok((c, _)) => last_err = format!("{host} HTTP {c}"),
            Err(e) => last_err = e,
        }
    }
    serde_json::json!({"ok": false, "error": last_err})
}

async fn check_streaming_via(ob: &dyn crate::outbound::Outbound) -> Vec<serde_json::Value> {
    let mut out = Vec::new();

    // 1. Netflix: title 70143836 (Breaking Bad = licensed non-original) vs 80018499 (original)
    let nf = match https_get_small(ob, "www.netflix.com", "/title/70143836").await {
        Ok((200, _)) => serde_json::json!({"name": "Netflix", "status": "完整解锁", "level": "ok"}),
        Ok((404, _)) => match https_get_small(ob, "www.netflix.com", "/title/80018499").await {
            Ok((200, _)) => {
                serde_json::json!({"name": "Netflix", "status": "仅自制剧", "level": "warn"})
            }
            _ => serde_json::json!({"name": "Netflix", "status": "受限", "level": "bad"}),
        },
        Ok((403, _)) => {
            serde_json::json!({"name": "Netflix", "status": "IP 被屏蔽", "level": "bad"})
        }
        Ok((c, _)) => {
            serde_json::json!({"name": "Netflix", "status": format!("HTTP {c}"), "level": "warn"})
        }
        Err(e) => serde_json::json!({"name": "Netflix", "status": e, "level": "bad"}),
    };
    out.push(nf);

    // 2. ChatGPT / OpenAI
    let ai = match https_get_small(ob, "chatgpt.com", "/cdn-cgi/trace").await {
        Ok((200, body)) => {
            let loc = body
                .lines()
                .find_map(|l| l.strip_prefix("loc="))
                .unwrap_or("?");
            let blocked = matches!(loc, "CN" | "HK" | "RU" | "BY" | "IR" | "KP");
            serde_json::json!({
                "name": "ChatGPT",
                "status": if blocked { format!("地区受限 ({loc})") } else { format!("可用 ({loc})") },
                "level": if blocked { "bad" } else { "ok" },
            })
        }
        Ok((c, _)) => {
            serde_json::json!({"name": "ChatGPT", "status": format!("HTTP {c}"), "level": "warn"})
        }
        Err(e) => serde_json::json!({"name": "ChatGPT", "status": e, "level": "bad"}),
    };
    out.push(ai);

    // 3. YouTube Premium / Region
    let yt = match https_get_small(ob, "www.youtube.com", "/premium").await {
        Ok((200, body)) => {
            let not_avail = body.contains("is not available in your country");
            serde_json::json!({
                "name": "YouTube",
                "status": if not_avail { "不支持 Premium" } else { "支持 Premium" },
                "level": if not_avail { "warn" } else { "ok" },
            })
        }
        Ok((c, _)) => {
            serde_json::json!({"name": "YouTube", "status": format!("HTTP {c}"), "level": "ok"})
        }
        Err(e) => serde_json::json!({"name": "YouTube", "status": e, "level": "bad"}),
    };
    out.push(yt);

    // 4. Disney+
    let dp = match https_get_small(ob, "www.disneyplus.com", "/").await {
        Ok((200 | 301 | 302, _)) => {
            serde_json::json!({"name": "Disney+", "status": "可访问", "level": "ok"})
        }
        Ok((403, _)) => {
            serde_json::json!({"name": "Disney+", "status": "地区受限", "level": "bad"})
        }
        Ok((c, _)) => {
            serde_json::json!({"name": "Disney+", "status": format!("HTTP {c}"), "level": "warn"})
        }
        Err(e) => serde_json::json!({"name": "Disney+", "status": e, "level": "bad"}),
    };
    out.push(dp);

    out
}

fn yaml_esc(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}

fn export_clash_yaml(state: &Arc<AppState>) -> String {
    let cfg = state.config.read().unwrap().clone();
    let pm = state.engine.proxies();
    let mut y = String::with_capacity(4096);
    y.push_str("# Exported by ZTEClash\n");
    y.push_str(&format!("mixed-port: {}\n", cfg.mixed.port));
    y.push_str(&format!("allow-lan: {}\n", cfg.mixed.allow_lan));
    y.push_str(&format!("mode: {}\n", cfg.mode.as_str()));
    y.push_str(&format!("ipv6: {}\n", !cfg.dns.filter_ipv6));
    y.push_str("dns:\n  enable: true\n");
    y.push_str(&format!(
        "  enhanced-mode: {}\n",
        if cfg.dns.fake_ip {
            "fake-ip"
        } else {
            "redir-host"
        }
    ));
    y.push_str("  fake-ip-range: 198.18.0.1/16\n");
    if !cfg.dns.fake_ip_filter.is_empty() {
        y.push_str("  fake-ip-filter:\n");
        for f in &cfg.dns.fake_ip_filter {
            y.push_str(&format!("    - {}\n", yaml_esc(f)));
        }
    }
    y.push_str("proxies:\n");
    for (source, n) in cfg
        .sources
        .iter()
        .filter(|s| s.enabled)
        .flat_map(|s| s.nodes.iter().map(move |n| (&s.id, n)))
    {
        y.push_str(&format!(
            "  - {{name: {}, type: {}, server: {}, port: {}",
            yaml_esc(pm.node_key(source, &n.name)),
            yaml_esc(&n.kind),
            yaml_esc(&n.server),
            n.port
        ));
        if let Some(ref p) = n.password {
            y.push_str(&format!(", password: {}", yaml_esc(p)));
        }
        if let Some(ref u) = n.uuid {
            y.push_str(&format!(", uuid: {}", yaml_esc(u)));
        }
        if let Some(ref c) = n.cipher {
            y.push_str(&format!(", cipher: {}", yaml_esc(c)));
        }
        if n.tls {
            y.push_str(", tls: true");
        }
        if let Some(ref sni) = n.sni {
            y.push_str(&format!(", sni: {}", yaml_esc(sni)));
        }
        if n.reality_public_key.is_none() && n.skip_cert_verify_requested {
            y.push_str(", skip-cert-verify: true");
        }
        if let Some(ref net) = n.network {
            y.push_str(&format!(", network: {}", yaml_esc(net)));
        }
        y.push_str("}\n");
    }
    y.push_str("proxy-groups:\n");
    for g in &cfg.groups {
        let gtype = match g.kind {
            crate::config::GroupKind::Select => "select",
            crate::config::GroupKind::UrlTest => "url-test",
            crate::config::GroupKind::Fallback => "fallback",
            crate::config::GroupKind::LoadBalance => "load-balance",
        };
        y.push_str(&format!(
            "  - name: {}\n    type: {}\n",
            yaml_esc(&g.name),
            gtype
        ));
        // YAML exports inline proxies rather than subscription providers.
        let runtime = &pm.groups[&g.name];
        let members = if g.source_id.is_some() {
            &runtime.members
        } else {
            &g.proxies
        };
        if members.is_empty() && g.source_id.is_some() {
            y.push_str("    proxies: [REJECT]\n");
        } else if !members.is_empty() {
            y.push_str("    proxies:\n");
            for p in members {
                y.push_str(&format!("      - {}\n", yaml_esc(p)));
            }
        }
        if g.include_all && g.source_id.is_none() {
            y.push_str("    include-all: true\n");
            if let Some(p) = &g.filter {
                y.push_str(&format!("    filter: {}\n", yaml_esc(p)));
            }
            if let Some(p) = &g.exclude_filter {
                y.push_str(&format!("    exclude-filter: {}\n", yaml_esc(p)));
            }
        }
        if matches!(
            g.kind,
            crate::config::GroupKind::UrlTest | crate::config::GroupKind::Fallback
        ) {
            let url = if g.url.is_empty() {
                &cfg.test_url
            } else {
                &g.url
            };
            y.push_str(&format!(
                "    url: {}\n    interval: {}\n    tolerance: {}\n    lazy: {}\n",
                yaml_esc(url),
                runtime.interval,
                runtime.tolerance,
                g.lazy
            ));
        }
    }
    y.push_str("rules:\n");
    for r in cfg.rules.custom_rules.iter().take(2000) {
        if r.kind.eq_ignore_ascii_case("MATCH") {
            y.push_str(&format!("  - MATCH,{}\n", r.target));
        } else {
            let nr = if r.no_resolve { ",no-resolve" } else { "" };
            y.push_str(&format!("  - {},{},{}{nr}\n", r.kind, r.value, r.target));
        }
    }
    if !cfg
        .rules
        .custom_rules
        .iter()
        .any(|r| r.kind.eq_ignore_ascii_case("MATCH"))
    {
        y.push_str("  - GEOIP,CN,DIRECT\n");
        y.push_str(&format!("  - MATCH,{}\n", cfg.default_group));
    }
    y
}

#[cfg(test)]
mod overview_api_tests {
    use super::*;
    use serde_json::{json, Value};

    fn post(path: &str, body: Value) -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            path: path.into(),
            headers: HashMap::new(),
            query: HashMap::new(),
            body: serde_json::to_vec(&body).unwrap(),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn one_click_updates_mode_rules_dns_and_disk_together() {
        let dir = std::env::temp_dir().join(format!("overview-{}", random_hex(12)));
        std::fs::create_dir(&dir).unwrap();
        let state = AppState::init(crate::state::test_cli(dir.clone()))
            .await
            .unwrap();
        let direct = post("/api/mode", json!({"mode":"direct"}));
        assert_eq!(
            dispatch_api(&direct, &state).await.1["active_exit"],
            "DIRECT"
        );
        let start = post("/api/toggle", json!({"enabled":true}));
        assert_eq!(dispatch_api(&start, &state).await.0, 200);
        let before = overview_response(&state).1;
        let change = post("/api/quick", json!({"mode":"rule","preset":"bypass_cn"}));
        let (status, after) = dispatch_api(&change, &state).await;
        assert_eq!(status, 200);
        assert_eq!(after["mode"], "rule");
        assert_eq!(after["preset"], "bypass_cn");
        assert_eq!(
            after["serial"].as_i64().unwrap(),
            before["serial"].as_i64().unwrap() + 1
        );
        let query = b"\x01\x23\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0dunlisted-demo\x07example\x03org\x00\x00\x01\x00\x01";
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.send_to(query, state.dns_addr()).await.unwrap();
        let mut packet = [0; 512];
        let n = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut packet))
            .await
            .unwrap()
            .unwrap();
        let answer = &packet[..n];
        assert!(state.engine.dns_stats().fake_pool_len > 0);
        assert!(state.health().await.1["dns_tcp"].as_bool().unwrap());
        assert_eq!(&answer[answer.len() - 4..answer.len() - 2], &[198, 18]);
        let invalid = post("/api/quick", json!({"mode":"direct","preset":"invalid"}));
        assert_eq!(dispatch_api(&invalid, &state).await.0, 400);
        let current = overview_response(&state).1;
        for key in ["serial", "mode", "preset", "enabled"] {
            assert_eq!(current[key], after[key]);
        }
        let saved = crate::config::AppConfig::load_from(&state.config_path).unwrap();
        assert_eq!(saved.mode, RunMode::Rule);
        assert_eq!(saved.rules.preset, crate::config::RulePreset::BypassCn);
        std::fs::remove_file(&state.config_path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn homepage_node_select_and_sub_switch_preserve_custom_groups() {
        let dir = std::env::temp_dir().join(format!("sub-switch-{}", random_hex(12)));
        std::fs::create_dir(&dir).unwrap();
        let state = AppState::init(crate::state::test_cli(dir.clone()))
            .await
            .unwrap();
        // Seed two subscriptions and a custom preferred url-test group + restricted Select group
        let mut cfg = state.config.read().unwrap().clone();
        let node_a = crate::config::Node {
            name: "HK-A1".into(),
            kind: "socks5".into(),
            server: "127.0.0.1".into(),
            port: 1080,
            source_id: Some("sub_a".into()),
            ..Default::default()
        };
        let node_b = crate::config::Node {
            name: "JP-B1".into(),
            kind: "socks5".into(),
            server: "127.0.0.1".into(),
            port: 1081,
            source_id: Some("sub_b".into()),
            ..Default::default()
        };
        cfg.sources.push(crate::config::SubscriptionSource {
            id: "sub_a".into(),
            title: "订阅A".into(),
            enabled: true,
            nodes: vec![node_a],
            ..Default::default()
        });
        cfg.sources.push(crate::config::SubscriptionSource {
            id: "sub_b".into(),
            title: "订阅B".into(),
            enabled: true,
            nodes: vec![node_b],
            ..Default::default()
        });
        cfg.groups = vec![
            crate::config::ProxyGroupConfig {
                name: "PROXY".into(),
                kind: crate::config::GroupKind::Select,
                proxies: vec!["我的香港优选".into(), "HK-A1".into(), "DIRECT".into()],
                include_all: false,
                ..Default::default()
            },
            crate::config::ProxyGroupConfig {
                name: "我的香港优选".into(),
                kind: crate::config::GroupKind::UrlTest,
                source_id: Some("sub_a".into()),
                filter: Some("HK".into()),
                include_all: false,
                ..Default::default()
            },
        ];
        cfg.default_group = "PROXY".into();
        state.apply_config(cfg, true).await.unwrap();

        // Switch subscription A -> B via API
        let (st, _) = dispatch_api(
            &post("/api/sources/activate", json!({"id": "sub_b"})),
            &state,
        )
        .await;
        assert_eq!(st, 200);
        {
            let c = state.config.read().unwrap();
            let custom = c.groups.iter().find(|g| g.name == "我的香港优选").unwrap();
            assert_eq!(custom.source_id.as_deref(), Some("sub_a"));
            assert_eq!(custom.filter.as_deref(), Some("HK"));
            assert!(c.groups.iter().any(|g| g.managed_active_sub));
        }

        // Homepage direct node selection: select JP-B1 directly in PROXY even though PROXY.include_all=false
        let (st2, body2) = dispatch_api(
            &post(
                "/api/groups/select",
                json!({"group": "PROXY", "member": "JP-B1"}),
            ),
            &state,
        )
        .await;
        assert_eq!(st2, 200, "unexpected error: {body2}");
        let pm = state.engine.proxies();
        let (ob, _) = pm.resolve("PROXY", "");
        assert_eq!(ob.name(), "JP-B1");
        drop(pm);

        // Select user's custom preferred group back
        let (st3, _) = dispatch_api(
            &post(
                "/api/groups/select",
                json!({"group": "PROXY", "member": "我的香港优选"}),
            ),
            &state,
        )
        .await;
        assert_eq!(st3, 200);

        let _ = std::fs::remove_file(&state.config_path);
        let _ = std::fs::remove_dir(dir);
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod routing_and_refresh_tests {
    use super::*;
    use crate::config::*;

    async fn app() -> Arc<AppState> {
        let dir = std::env::temp_dir().join(random_hex(10));
        std::fs::create_dir_all(&dir).unwrap();
        AppState::init(crate::state::test_cli(dir.clone()))
            .await
            .unwrap()
    }
    fn post(path: &str, body: serde_json::Value) -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            path: path.into(),
            headers: HashMap::new(),
            query: HashMap::new(),
            body: serde_json::to_vec(&body).unwrap(),
        }
    }
    #[tokio::test]
    async fn preview_commit_retains_policy_and_rejects_legacy_protocols() {
        let s = app().await;
        for kind in ["snell", "shadowtls", "ss"] {
            let content=format!("proxies:\n  - {{name: legacy, type: {kind}, server: node.example, port: 443, cipher: none, password: test}}");
            let (status, reply) = dispatch_api(
                &post(
                    "/api/sources/preview",
                    serde_json::json!({"content":content}),
                ),
                &s,
            )
            .await;
            assert_eq!(status, 400, "{reply}");
            assert!(
                reply["error"].as_str().unwrap().contains(if kind == "ss" {
                    "明文"
                } else {
                    "不支持"
                }),
                "{reply}"
            );
        }
        let content="dns:\n  nameserver-policy:\n    '+.example': [udp://127.0.0.1:53, tls://resolver.example]\nproxies:\n  - {name: ok, type: socks5, server: node.example, port: 443}";
        let (status, preview) = dispatch_api(
            &post(
                "/api/sources/preview",
                serde_json::json!({"content":content}),
            ),
            &s,
        )
        .await;
        assert_eq!(status, 200, "{preview}");
        assert_eq!(
            preview["nameserver_policy"]["+.example"][1],
            "tls://resolver.example"
        );
        let (status, reply) = dispatch_api(
            &post(
                "/api/sources/commit",
                serde_json::json!({"ticket":preview["ticket"]}),
            ),
            &s,
        )
        .await;
        assert_eq!(status, 200, "{reply}");
        s.reload_from_disk().await.unwrap();
        let cfg = s.engine.config();
        assert_eq!(cfg.sources[0].nameserver_policy["+.example"].len(), 2);
        assert!(cfg.dns.nameserver_policy.is_empty());
        s.engine.shutdown().await;
        std::fs::remove_file(&s.config_path).unwrap();
        std::fs::remove_dir(&s.data_dir).unwrap();
    }
    #[tokio::test]
    async fn reality_subscription_roundtrip() {
        let content = r#"proxies:
 - {name: real, type: vless, server: node.example, port: 443, uuid: 12345678-1234-1234-1234-123456789abc, tls: true, servername: origin.example, skip-cert-verify: true, reality-opts: {public-key: 'CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', short-id: 'ab12'}}
 - {name: hy, type: hysteria2, server: quic.example, port: 443, password: dummy, skip-cert-verify: true}"#;
        for allow in [false, true] {
            let s = app().await;
            let mut initial = s.config.read().unwrap().clone();
            initial.allow_insecure_nodes = false;
            s.apply_config(initial, false).await.unwrap();
            let (code, preview) = dispatch_api(
                &post(
                    "/api/sources/preview",
                    serde_json::json!({"content":content}),
                ),
                &s,
            )
            .await;
            assert_eq!(code, 200, "{preview}");
            assert_eq!(preview["nodes"][0]["skip_req"], false);
            assert_eq!(preview["nodes"][1]["skip_req"], true);
            let (code, reply) = dispatch_api(
                &post(
                    "/api/sources/commit",
                    serde_json::json!({"ticket":preview["ticket"],"allow_skip_verify":allow}),
                ),
                &s,
            )
            .await;
            assert_eq!(code, 200, "{reply}");
            let path = &s.config_path;
            let mut saved: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            saved["sources"][0]["nodes"][0]["skip_cert_verify_requested"] = true.into();
            std::fs::write(path, serde_json::to_vec(&saved).unwrap()).unwrap();
            s.reload_from_disk().await.unwrap();
            let mut cfg = s.config.read().unwrap().clone();
            assert!(!cfg.allow_insecure_nodes);
            let source = &cfg.sources[0];
            assert!(!source.nodes[0].skip_cert_verify_requested);
            assert!(!cfg.skip_verify_active(source, &source.nodes[0]));
            assert_eq!(cfg.skip_verify_active(source, &source.nodes[1]), allow);
            cfg.sources[0].nodes[0].fingerprint = Some("ab".repeat(32));
            assert!(s.apply_config(cfg, false).await.is_err());
            s.engine.shutdown().await;
            std::fs::remove_file(&s.config_path).unwrap();
            std::fs::remove_dir(&s.data_dir).unwrap();
        }
        let link=b"vless://12345678-1234-1234-1234-123456789abc@node.example:443?security=reality&pbk=CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&allowInsecure=1#demo";
        let n = &parse_subscription_content(link).unwrap().nodes[0];
        assert!(n.reality_public_key.is_some() && !n.skip_cert_verify_requested);
    }
    #[tokio::test]
    async fn disabled_access_control_ignores_saved_device_rules() {
        let mut c = AppConfig::default();
        c.enabled = true;
        c.mode = RunMode::Global;
        c.traffic.lan_ac_mode = "off".into();
        c.devices.push(DeviceRule {
            label: String::new(),
            key: "192.168.1.55".into(),
            target: "DIRECT".into(),
        });
        let s = app().await;
        s.apply_config(c.clone(), false).await.unwrap();
        let r = s.rules();
        let d = r.evaluate(
            "example.com",
            None,
            443,
            Some("192.168.1.55".parse().unwrap()),
            None,
        );
        assert_eq!(d.target, c.default_group, "{}", d.rule);
    }
    #[tokio::test]
    async fn port_80_only_still_maps_domains() {
        let mut c = AppConfig::default();
        c.enabled = true;
        c.mode = RunMode::Rule;
        c.rules.preset = RulePreset::BypassCn;
        c.traffic.common_ports = vec![80];
        let s = app().await;
        s.apply_config(c.clone(), false).await.unwrap();
        let r = s.rules();
        assert!(r.evaluate("example.com", None, 80, None, None).is_proxy);
        let bypass = r.evaluate("example.com", None, 443, None, None);
        assert_eq!(
            s.engine.proxies().resolve(&bypass.target, "").0.name(),
            "DIRECT"
        );
        assert!(
            r.needs_mapping("example.com"),
            "port 80 proxies but DNS mapping off"
        );
    }
    #[tokio::test]
    async fn overview_preserves_next_round_robin_member() {
        let s = app().await;
        let mut c = AppConfig::default();
        c.enabled = true;
        c.mode = RunMode::Global;
        c.groups = vec![ProxyGroupConfig {
            name: "RR".into(),
            kind: GroupKind::LoadBalance,
            proxies: vec!["A".into(), "B".into()],
            strategy: LoadBalanceStrategy::RoundRobin,
            ..Default::default()
        }];
        c.default_group = "RR".into();
        c.sources.push(SubscriptionSource {
            id: "sub".into(),
            enabled: true,
            nodes: ["A", "B"]
                .iter()
                .map(|n| Node {
                    name: n.to_string(),
                    kind: "socks5".into(),
                    server: "127.0.0.1".into(),
                    port: 1080,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        });
        s.apply_config(c, false).await.unwrap();
        let next = || {
            s.engine
                .proxies()
                .resolve_route("RR", "", Some(&[]))
                .0
                .name()
                .to_owned()
        };
        let before = next();
        let _ = overview_response(&s);
        assert_eq!(next(), before);
    }
    #[tokio::test]
    async fn rename_preserves_routing_references() {
        let s = app().await;
        let mut c = AppConfig::default();
        c.enabled = true;
        c.mode = RunMode::Rule;
        c.traffic.lan_ac_mode = "blacklist".into();
        c.devices.push(DeviceRule {
            label: String::new(),
            key: "192.168.1.55".into(),
            target: "Old".into(),
        });
        let mut g = ProxyGroupConfig {
            name: "Old".into(),
            kind: GroupKind::Select,
            proxies: vec!["REJECT".into()],
            ..Default::default()
        };
        c.groups = vec![g.clone()];
        c.default_group = "Old".into();
        c.mixed.exit_target = "Old".into();
        c.rules.app_groups.insert("dev".into(), "Old".into());
        c.rules.custom_rules.push(CustomRule {
            kind: "DOMAIN".into(),
            value: "example.org".into(),
            target: "Old".into(),
            no_resolve: false,
        });
        s.apply_config(c, false).await.unwrap();
        let route = || {
            let d = s.rules().evaluate(
                "example.com",
                None,
                443,
                Some("192.168.1.55".parse().unwrap()),
                None,
            );
            s.engine
                .proxies()
                .resolve(&d.target, "")
                .0
                .name()
                .to_owned()
        };
        assert_eq!(route(), "REJECT");
        let deleted = post(
            "/api/groups/save",
            serde_json::json!({
                "groups":[{"name":"Other","type":"select","proxies":["DIRECT"]}],
                "default_group":"Other"
            }),
        );
        assert_eq!(dispatch_api(&deleted, &s).await.0, 400);
        assert_eq!(route(), "REJECT");
        g.name = "New".into();
        let resp = dispatch_api(
            &post(
                "/api/groups/save",
                serde_json::json!({"groups":[g],"default_group":"New","rename":{"from":"Old","to":"New"}}),
            ),
            &s,
        )
        .await;
        assert_eq!(resp.0, 200);
        let saved = AppConfig::load_from(&s.config_path).unwrap();
        assert_eq!(saved.devices[0].target, "New");
        assert_eq!(saved.mixed.exit_target, "New");
        assert_eq!(saved.rules.app_groups["dev"], "New");
        assert_eq!(saved.rules.custom_rules[0].target, "New");
        assert!(!s.engine.proxies().groups.contains_key("Old"));
        assert_eq!(s.engine.proxies().resolve("New", "").0.name(), "REJECT");
        let actual = route();
        g.name = "Restored".into();
        let legacy = post(
            "/api/groups/save",
            serde_json::json!({"groups":[g],"default_group":"Restored"}),
        );
        assert_eq!(dispatch_api(&legacy, &s).await.0, 200);
        assert_eq!(s.config.read().unwrap().devices[0].target, "Restored");
        std::fs::remove_file(&s.config_path).unwrap();
        std::fs::remove_dir(&s.data_dir).unwrap();
        assert_eq!(actual, "REJECT");
    }
    #[tokio::test]
    async fn scheduled_and_bulk_refresh_expand_providers_and_count_only_commits() {
        let state = app().await;
        let mut cfg = AppConfig::default();
        let url = "https://example.org/root.yaml";
        let provider = "https://example.org/list.yaml";
        let source = |name: &str| SubscriptionSource {
            id: name.into(),
            title: name.into(),
            url: url.into(),
            interval_hours: 1,
            nodes: vec![Node {
                name: "old".into(),
                kind: "socks5".into(),
                server: "node.example".into(),
                port: 1080,
                ..Default::default()
            }],
            ..Default::default()
        };
        cfg.sources = vec![source("ok"), source("filtered"), source("disabled")];
        cfg.sources[1].include_filter = "^NoMatch$".into();
        cfg.sources[2].enabled = false;
        state.apply_config(cfg, false).await.unwrap();
        assert_eq!(state.refresh_jobs(Some(3600)).len(), 2);
        assert!(state.refresh_jobs(Some(3599)).is_empty());
        assert!(state.refresh_source("disabled", true).await.is_err());
        let root = format!("dns:\n  nameserver-policy:\n    '+.example.org': tcp://resolver.example:8080\nproxy-providers:\n  demo:\n    type: http\n    url: {provider}\n");
        let list =
            "proxies:\n  - { name: HK, type: socks5, server: demo.example.org, port: 1080 }\n";
        let responses = HashMap::from([
            (url.to_string(), root.into_bytes()),
            (provider.to_string(), list.as_bytes().to_vec()),
        ]);
        crate::sub::TEST_RESPONSES
            .scope(responses, async {
                state.refresh_source("ok", true).await.unwrap();
                let saved = AppConfig::load_from(&state.config_path).unwrap();
                assert_eq!(saved.sources[0].nodes[0].name, "HK");
                assert_eq!(
                    saved.sources[0].nameserver_policy["+.example.org"],
                    ["tcp://resolver.example:8080"]
                );
                assert!(saved.dns.nameserver_policy.is_empty());
                assert_eq!(saved.sources[0].nodes[0].source_id.as_deref(), Some("ok"));
                let (_, res) = dispatch_api(
                    &post("/api/sources/refresh_all", serde_json::json!({})),
                    &state,
                )
                .await;
                assert_eq!(res["updated"], 1, "{res}");
                assert_eq!(res["failed"], 1);
                let saved = AppConfig::load_from(&state.config_path).unwrap();
                for src in &saved.sources[1..] {
                    assert_eq!(src.nodes[0].name, "old");
                    assert_eq!(src.updated_at, 0);
                }
            })
            .await;
        std::fs::remove_file(&state.config_path).unwrap();
        std::fs::remove_dir(&state.data_dir).unwrap();
    }

    #[tokio::test]
    async fn mixed_listener_can_retry_after_bind_failure() {
        let s = app().await;
        let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = busy.local_addr().unwrap();
        let mut c = AppConfig::default();
        c.mixed.enabled = true;
        c.mixed.port = addr.port();
        assert!(s.apply_config(c.clone(), false).await.is_err());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        drop(busy);
        s.apply_config(c, false).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        TcpStream::connect(addr).await.expect("retry failed");
    }
    #[tokio::test]
    async fn failed_save_leaves_runtime_selection_intact() {
        let s = app().await;
        let mut c = AppConfig::default();
        c.groups = vec![ProxyGroupConfig {
            name: "Main".into(),
            kind: GroupKind::Select,
            proxies: vec!["DIRECT".into(), "REJECT".into()],
            ..Default::default()
        }];
        s.apply_config(c, false).await.unwrap();
        std::fs::create_dir_all(&s.config_path).unwrap();
        let res = dispatch_api(
            &post(
                "/api/groups/select",
                serde_json::json!({"group":"Main","member":"REJECT"}),
            ),
            &s,
        )
        .await;
        std::fs::remove_dir(&s.config_path).unwrap();
        std::fs::remove_dir(&s.data_dir).unwrap();
        assert_ne!(res.0, 200, "{}", res.1);
        assert_eq!(s.engine.proxies().resolve("Main", "").0.name(), "DIRECT");
    }
}
