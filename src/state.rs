pub struct DraftImport {
    pub ticket: String,
    pub url: String,
    pub title: String,
    pub options: crate::config::DownloadOptions,
    pub bundle: ParsedBundle,
    pub expires: Instant,
}

use crate::{netutil::normalize_mac, CliArgs};
use config::AppConfig;
use rillroute_core::{
    config::{CustomRule, Listener, RulePreset, RuleProviderConfig},
    host::{DeviceResolver, ProviderCache, ResourceProvider},
    rules::{parse_rule_provider, RuleEngine},
    Config, Engine, EngineHandle,
};
use std::{
    collections::HashMap,
    fs,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};
use sub::ParsedBundle;

struct Memory(u64);
impl ResourceProvider for Memory {
    fn memory_kib(&self) -> Option<u64> {
        (self.0 > 0).then_some(self.0)
    }
}

struct Staged(PathBuf);
impl Staged {
    fn write(path: &Path, bytes: &[u8]) -> Result<Self, String> {
        let tmp = path.with_extension(format!("{}.tmp", rand::random::<u64>()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| e.to_string())?;
        let staged = Self(tmp);
        let result = f.write_all(bytes).and_then(|_| f.sync_all());
        drop(f);
        result.map_err(|e| e.to_string())?;
        Ok(staged)
    }
    fn commit(self, path: &Path) -> io::Result<()> {
        fs::rename(&self.0, path)
    }
}
impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct Cache(PathBuf);
impl Cache {
    fn path(&self, p: &RuleProviderConfig) -> PathBuf {
        self.0.join(format!(
            "{}.txt",
            crate::tls::sha256_hex(format!("{}\0{}\0{}", p.name, p.url, p.behavior).as_bytes())
        ))
    }
    fn load(&self, p: &mut RuleProviderConfig) -> Option<Arc<str>> {
        let mut path = self.path(p);
        if !path.exists() {
            let safe: String = p
                .name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            path = self.0.join(format!("{safe}.txt"));
        }
        let meta = fs::symlink_metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > 2097152 {
            return None;
        }
        let mut text = String::new();
        fs::File::open(&path)
            .ok()?
            .take(2097153)
            .read_to_string(&mut text)
            .ok()?;
        if text.len() > 2097152 || parse_rule_provider(&p.behavior, &text).entry_count() == 0 {
            return None;
        }
        p.updated_at = meta
            .modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs() as i64;
        Some(text.into())
    }
}
impl ProviderCache for Cache {
    fn store(&self, p: &RuleProviderConfig, text: &str) -> io::Result<()> {
        if text.len() > 2097152 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        fs::create_dir_all(&self.0)?;
        let path = self.path(p);
        Staged::write(&path, text.as_bytes())
            .map_err(io::Error::other)?
            .commit(&path)
    }
}

fn ca_file(data_dir: &Path) -> Option<Vec<u8>> {
    let mut candidates = Vec::new();
    if let Some(p) = std::env::var_os("SSL_CERT_FILE") {
        candidates.push(PathBuf::from(p));
    }
    if let Some(base) = data_dir.ancestors().nth(3) {
        candidates.push(base.join("config/ca-certificates.crt"));
        if let Some(up) = base.parent() {
            candidates.push(up.join("config/ca-certificates.crt"));
        }
    }
    candidates.push("/Plugin/zteplus/config/ca-certificates.crt".into());
    candidates.push("/etc/ssl/certs/ca-certificates.crt".into());
    candidates.into_iter().find_map(|p| {
        if fs::metadata(&p).ok()?.len() > 2097152 {
            return None;
        }
        let pem = fs::read(p).ok()?;
        (!pem.is_empty() && crate::tls::roots(&pem).is_ok()).then_some(pem)
    })
}

pub fn core_node(node: &config::Node) -> Result<rillroute_core::config::Node, String> {
    let mut out = rillroute_core::config::Node {
        name: node.name.clone(),
        kind: node.kind.clone(),
        server: node.server.clone(),
        port: node.port,
        source_id: node.source_id.clone(),
        uuid: node.uuid.clone(),
        password: node.password.clone(),
        username: node.username.clone(),
        cipher: node.cipher.clone(),
        alter_id: node.alter_id,
        tls: node.tls,
        sni: node.sni.clone(),
        alpn: node.alpn.clone(),
        fingerprint: node.fingerprint.clone(),
        client_fingerprint: node.client_fingerprint.clone(),
        skip_cert_verify_requested: node.reality_public_key.is_none()
            && node.skip_cert_verify_requested,
        flow: node.flow.clone(),
        network: node.network.clone(),
        ws_path: node.ws_path.clone(),
        ws_host: node.ws_host.clone(),
        headers: node.headers.clone(),
        grpc_service_name: node.grpc_service_name.clone(),
        xhttp_mode: node.xhttp_mode.clone(),
        xhttp_path: node.xhttp_path.clone(),
        xhttp_host: node.xhttp_host.clone(),
        reality_public_key: node.reality_public_key.clone(),
        reality_short_id: node.reality_short_id.clone(),
        obfs: node.obfs.clone(),
        obfs_password: node.obfs_password.clone(),
        ports: node.ports.clone(),
        hop_interval: node.hop_interval,
        up_mbps: node.up_mbps,
        down_mbps: node.down_mbps,
        plugin: node.plugin.clone(),
        plugin_mode: node.plugin_mode.clone(),
        plugin_host: node.plugin_host.clone(),
        plugin_path: node.plugin_path.clone(),
        plugin_tls: node.plugin_tls,
        congestion_controller: node.congestion_controller.clone(),
        idle_session_check_interval: node.idle_session_check_interval,
        idle_session_timeout: node.idle_session_timeout,
        disable_reuse: node.disable_reuse,
        dialer_proxy: node.dialer_proxy.clone(),
        family: node.family.clone(),
        udp: node.udp,
        ..Default::default()
    };
    adapt_node(node, &mut out)?;
    Ok(out)
}
fn adapt_node(node: &config::Node, n: &mut rillroute_core::config::Node) -> Result<(), String> {
    if node.kind.eq_ignore_ascii_case("snell")
        || node.shadow_tls_password.is_some()
        || node.shadow_tls_host.is_some()
        || node.shadow_tls_version.is_some()
        || node
            .plugin
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("shadow-tls"))
    {
        return Err(format!(
            "节点 {} 使用 Snell 或 ShadowTLS，当前内核不支持，请停用该订阅或移除节点",
            node.name
        ));
    }
    if node.kind == "ss"
        && node.plugin.as_deref() == Some("obfs")
        && node.plugin_mode.as_deref() == Some("tls")
    {
        return Err(format!(
            "节点 {} 使用暂不支持的 obfs TLS，已阻止无混淆连接",
            node.name
        ));
    }
    if node.kind == "ss"
        && node.cipher.as_deref().is_none_or(|s| {
            matches!(
                s.to_ascii_lowercase().as_str(),
                "" | "none" | "plain" | "dummy"
            )
        })
    {
        return Err(format!(
            "节点 {} 使用明文 SS，请移除或停用该来源",
            node.name
        ));
    }
    n.max_early_data = node
        .ws_max_early_data
        .unwrap_or(0)
        .try_into()
        .map_err(|_| "WS 早期数据超过上限")?;
    n.early_data_header_name = node.ws_early_data_header.clone();
    if node.ws_v2ray_http_upgrade {
        n.network = Some("httpupgrade".into())
    }
    if node.http_method.is_some() || node.network.as_deref() == Some("http") {
        return Err(format!(
            "节点 {} 的 HTTP 传输不受支持，请检查传输配置",
            node.name
        ));
    }
    if node.effective_tls_sni() != node.sni_or_server() {
        if node.fingerprint.is_some() {
            return Err(format!("节点 {} 请明确指定证书绑定的 SNI", node.name));
        }
        n.sni = Some(node.effective_tls_sni().into());
    }
    Ok(())
}

fn core_group(group: &config::ProxyGroupConfig) -> rillroute_core::config::ProxyGroupConfig {
    rillroute_core::config::ProxyGroupConfig {
        name: group.name.clone(),
        kind: group.kind,
        proxies: group.proxies.clone(),
        include_all: group.include_all,
        source_id: group.source_id.clone(),
        filter: group.filter.clone(),
        exclude_filter: group.exclude_filter.clone(),
        url: group.url.clone(),
        interval: group.interval,
        tolerance: group.tolerance,
        lazy: group.lazy,
        strategy: group.strategy,
        selected: group.selected.clone(),
    }
}
fn core_source(
    source: &config::SubscriptionSource,
) -> Result<rillroute_core::config::SubscriptionSource, String> {
    let mut nodes = Vec::with_capacity(source.nodes.len());
    for node in &source.nodes {
        if node.reality_public_key.is_some()
            && (node.fingerprint.is_some() || source.pins.contains_key(&node.name))
        {
            return Err(format!("节点 {} 的 REALITY 不允许手动证书指纹", node.name));
        }
        let out = core_node(node)?;
        if out.sni != node.sni
            && (source.pins.contains_key(&node.name) || source.skip_verify.contains_key(&node.name))
        {
            return Err(format!("节点 {} 需明确指定与证书绑定相同的 SNI", node.name));
        }
        nodes.push(out);
    }
    Ok(rillroute_core::config::SubscriptionSource {
        nodes,
        // Draft groups, refresh settings and downloads belong to the host.
        imported_groups: Vec::new(),
        interval_hours: 0,
        nameserver_policy: source.nameserver_policy.clone(),
        id: source.id.clone(),
        title: source.title.clone(),
        url: source.url.clone(),
        updated_at: source.updated_at,
        options: source.options.clone(),
        usage: source.usage.clone(),
        pins: source.pins.clone(),
        skip_verify: source.skip_verify.clone(),
        allow_skip_verify: source.allow_skip_verify,
        include_filter: source.include_filter.clone(),
        exclude_filter: source.exclude_filter.clone(),
    })
}

struct Runtime {
    geo: Arc<IpCidrSet>,
    lan: IpAddr,
    dns: SocketAddr,
    redirect: SocketAddr,
    cache: Arc<Cache>,
}
impl Runtime {
    fn prepare(&self, cfg: &AppConfig, previous: Option<&Config>) -> Result<Config, String> {
        let mut core = Config {
            sources: cfg
                .sources
                .iter()
                .filter(|src| src.enabled)
                .map(core_source)
                .collect::<Result<_, _>>()?,
            groups: cfg.groups.iter().map(core_group).collect(),
            dns: rillroute_core::config::DnsConfig {
                fake_ip: cfg.dns.fake_ip,
                filter_ipv6: cfg.dns.filter_ipv6,
                filter_https_svcb: cfg.dns.filter_https_svcb,
                custom_upstreams: cfg.dns.custom_upstreams.clone(),
                fallback_upstreams: cfg.dns.fallback_upstreams.clone(),
                nameserver_policy: cfg.dns.nameserver_policy.clone(),
                fake_ip_filter_mode: cfg.dns.fake_ip_filter_mode.clone(),
                fake_ip_filter: cfg.dns.fake_ip_filter.clone(),
                hosts: cfg.dns.hosts.clone(),
            },
            enabled: cfg.enabled,
            mode: cfg.mode,
            default_group: cfg.default_group.clone(),
            rules: cfg.rules.clone(),
            sniff: cfg.sniff.clone(),
            mixed: cfg.mixed.clone(),
            traffic: cfg.traffic.clone(),
            devices: cfg.devices.clone(),
            test_url: cfg.test_url.clone(),
            urltest_tolerance: cfg.urltest_tolerance,
            urltest_interval: cfg.urltest_interval,
            github_proxy: cfg.github_proxy.clone(),
            global_ua: cfg.global_ua.clone(),
            allow_insecure_nodes: cfg.allow_insecure_nodes,
            ..Default::default()
        };
        core.listeners.push((Listener::Dns, self.dns));
        if cfg!(target_os = "linux") {
            core.listeners.push((Listener::Redirect, self.redirect));
        }
        if core.mixed.enabled {
            core.listeners
                .push((Listener::Mixed, SocketAddr::new(self.lan, core.mixed.port)));
            core.udp = true;
        }
        for p in &mut core.rules.providers {
            let old = previous.and_then(|old| {
                old.rules
                    .providers
                    .iter()
                    .find(|o| o.name == p.name && o.url == p.url && o.behavior == p.behavior)
                    .and_then(|o| {
                        old.local_providers
                            .get(&o.name)
                            .map(|text| (o.updated_at, text.clone()))
                    })
            });
            if let Some((ts, text)) = old {
                p.updated_at = ts;
                core.local_providers.insert(p.name.clone(), text);
            } else if let Some(text) = self.cache.load(p) {
                core.local_providers.insert(p.name.clone(), text);
            } else {
                p.updated_at = 0;
                p.count = 0;
            }
        }
        adapt_rules(&mut core);
        // DNS classification uses 443. Keep mappings for other ports while
        // routing actual HTTPS to a direct-only group.
        let ports = &mut core.traffic;
        if ports.wan_bypass_ports.contains(&443)
            || (!ports.common_ports.is_empty() && !ports.common_ports.contains(&443))
        {
            const BYPASS: &str = "__zte_direct_443";
            if core.groups.iter().any(|g| g.name == BYPASS)
                || core
                    .sources
                    .iter()
                    .flat_map(|s| &s.nodes)
                    .any(|n| n.name == BYPASS)
            {
                return Err(format!("保留的端口分流名称 {BYPASS}"));
            }
            ports.wan_bypass_ports.retain(|&p| p != 443);
            if !ports.common_ports.is_empty() && !ports.common_ports.contains(&443) {
                ports.common_ports.push(443);
            }
            core.groups.push(core_group(&config::ProxyGroupConfig {
                name: BYPASS.into(),
                proxies: vec!["DIRECT".into()],
                ..Default::default()
            }));
            let mut rules = vec![CustomRule {
                kind: "DST-PORT".into(),
                value: "443".into(),
                target: BYPASS.into(),
                no_resolve: false,
            }];
            for entry in std::mem::take(&mut core.rules.extra_proxy) {
                let raw = entry.trim();
                if raw.is_empty() || raw.starts_with('#') {
                    continue;
                }
                let (kind, value) = match raw.strip_prefix('=') {
                    Some(d) => ("DOMAIN", d.trim()),
                    None => (
                        "DOMAIN-SUFFIX",
                        raw.trim_start_matches("*.")
                            .trim_start_matches("+.")
                            .trim_start_matches('.'),
                    ),
                };
                rules.push(CustomRule {
                    kind: kind.into(),
                    value: value.trim_end_matches('.').into(),
                    target: core.default_group.clone(),
                    no_resolve: false,
                });
            }
            rules.append(&mut core.rules.custom_rules);
            core.rules.custom_rules = rules;
        }
        Ok(core)
    }
}

pub struct AppState {
    pub lan_ip: IpAddr,
    pub upstream_dns: SocketAddr,
    #[cfg(test)]
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub assets_dir: PathBuf,
    pub profile_name: &'static str,
    pub slot_capacity: usize,
    pub serial: AtomicI64,
    pub config: RwLock<AppConfig>,
    pub arp: Arc<ArpCache>,
    pub draft: Mutex<Option<DraftImport>>,
    pub engine: EngineHandle,
    pub roots_loaded: bool,
    runtime: Runtime,
    bridge: String,
    pub changes: tokio::sync::Mutex<()>,
}
impl AppState {
    pub async fn init(cli: CliArgs) -> Result<Arc<Self>, String> {
        let config_path = cli.data_dir.join("config.json");
        let mut cfg = AppConfig::load_from(&config_path)?;
        let mem = Memory(read_mem_total_kib() as u64);
        let arp = Arc::new(ArpCache(RwLock::new(parse_proc_arp(&cli.lan_bridge))));
        let runtime = Runtime {
            geo: Arc::new(IpCidrSet::from_mrs_zstd(include_bytes!(
                "../geosite/geoip-cn.mrs"
            ))?),
            lan: cli.lan_ip,
            dns: cli.dns_addr,
            redirect: cli.redir_addr,
            cache: Arc::new(Cache(cli.data_dir.join("providers"))),
        };
        let core = runtime.prepare(&cfg, None)?;
        let pem = ca_file(&cli.data_dir);
        let engine = Engine::builder(core)
            .upstream(cli.upstream_dns)
            .resources(&mem)
            .devices(arp.clone())
            .geo_ip_matcher(runtime.geo.clone())
            .provider_cache(runtime.cache.clone())
            .ca_pem(pem.as_deref().unwrap_or_default())?
            .build()?
            .start()
            .await?;
        sync_providers(&mut cfg, &engine.config());
        engine
            .telemetry()
            .log("信息", "启动", "ZTEClash 引擎初始化完成");
        Ok(Arc::new(Self {
            lan_ip: cli.lan_ip,
            upstream_dns: cli.upstream_dns,
            #[cfg(test)]
            data_dir: cli.data_dir,
            config_path,
            assets_dir: cli.assets_dir,
            profile_name: match mem.slots() {
                64 => "轻量",
                256 => "增强",
                _ => "标准",
            },
            slot_capacity: mem.slots(),
            serial: AtomicI64::new(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as i64,
            ),
            config: RwLock::new(cfg),
            arp,
            draft: Mutex::new(None),
            engine,
            roots_loaded: pem.is_some(),
            runtime,
            bridge: cli.lan_bridge,
            changes: tokio::sync::Mutex::new(()),
        }))
    }

    pub fn rules(&self) -> RuleEngine {
        let cfg = self.engine.config();
        let providers = cfg
            .rules
            .providers
            .iter()
            .filter_map(|p| {
                cfg.local_providers
                    .get(&p.name)
                    .map(|text| (p.name.clone(), parse_rule_provider(&p.behavior, text)))
            })
            .collect();
        let mut rules = RuleEngine::compile(&cfg, providers);
        // Rebuild the same matcher bindings for panel diagnostics.
        use rillroute_core::rules::CompiledMatcher;
        for r in rules
            .custom_rules
            .iter_mut()
            .chain(rules.providers.values_mut().flat_map(|p| &mut p.classical))
        {
            if let CompiledMatcher::GeoIp(code) = &r.matcher {
                r.matcher = CompiledMatcher::HostGeoIp(code.clone(), self.runtime.geo.clone());
            }
        }
        rules
    }

    pub async fn apply_config(&self, mut next: AppConfig, save: bool) -> Result<(), String> {
        next.ensure_default_groups();
        let old = self.engine.config();
        let core = self.runtime.prepare(&next, Some(&old))?;
        sync_providers(&mut next, &core);
        // Prepare a private file first. Publish only after the engine has accepted all listeners.
        let staged = save.then(|| next.stage(&self.config_path)).transpose()?;
        let closed = self.engine.reload(core).await?;
        if let Some(file) = staged {
            if let Err(e) = file.commit(&self.config_path) {
                self.engine
                    .reload(old)
                    .await
                    .map_err(|rollback| format!("保存失败 {e}，回滚失败 {rollback}"))?;
                return Err(format!("保存失败，已回滚配置 {e}"));
            }
        }
        sync_providers(&mut next, &self.engine.config());
        *self.config.write().unwrap() = next;
        self.serial.fetch_add(1, Ordering::Relaxed);
        if closed > 0 {
            self.engine
                .telemetry()
                .log("切换", "连接", &format!("出口变化，断开 {closed} 条连接"));
        }
        Ok(())
    }

    #[cfg(any(unix, test))]
    pub async fn reload_from_disk(&self) -> Result<(), String> {
        let _guard = self.changes.lock().await;
        self.apply_config(AppConfig::load_from(&self.config_path)?, false)
            .await
    }

    pub async fn refresh_rule_provider(&self, name: &str) -> Result<usize, String> {
        self.engine.refresh_rule_provider(name).await?;
        let mut cfg = self.config.write().unwrap();
        sync_providers(&mut cfg, &self.engine.config());
        self.serial.fetch_add(1, Ordering::Relaxed);
        cfg.rules
            .providers
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.count)
            .ok_or("未知规则集".into())
    }
    pub async fn check_group(&self, name: &str) -> Result<HashMap<String, i64>, String> {
        let pm = self.engine.proxies();
        let url = self.config.read().unwrap().test_url.clone();
        let results = self
            .engine
            .with_roots(pm.health_check_group(name, &url))
            .await?;
        if !Arc::ptr_eq(&pm, &self.engine.proxies()) {
            return Err("配置已更新，旧测速结果已丢弃".into());
        }
        let rules = self.rules();
        self.engine
            .telemetry()
            .recheck_routes(&rules, &pm, &self.config.read().unwrap().mixed);
        self.serial.fetch_add(1, Ordering::Relaxed);
        Ok(results)
    }
    pub async fn background(self: &Arc<Self>) {
        let monitor = async {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if !self.engine.healthy().await {
                    return;
                }
                let bridge = self.bridge.clone();
                if let Ok(map) = tokio::task::spawn_blocking(move || parse_proc_arp(&bridge)).await
                {
                    *self.arp.0.write().unwrap() = map;
                }
                if !self.config.read().unwrap().rules.providers.is_empty() {
                    let snapshot = self.engine.config();
                    sync_providers(&mut self.config.write().unwrap(), &snapshot);
                }
            }
        };
        tokio::select! {_=monitor=>{},_=self.subscriptions()=>{}}
    }
    pub fn refresh_jobs(&self, due_at: Option<i64>) -> Vec<(String, String)> {
        let cfg = self.config.read().unwrap();
        cfg.sources
            .iter()
            .filter(|s| {
                s.enabled
                    && !s.url.is_empty()
                    && due_at.is_none_or(|now| {
                        s.interval_hours > 0
                            && now.saturating_sub(s.updated_at)
                                >= i64::from(s.interval_hours) * 3600
                    })
            })
            .map(|s| (s.id.clone(), s.title.clone()))
            .collect()
    }

    // One path for scheduled, bulk and single refresh. Never hold a config
    // lock across network I/O or commit a result to a different subscription.
    pub async fn refresh_source(
        self: &Arc<Self>,
        id: &str,
        require_enabled: bool,
    ) -> Result<(), String> {
        use crate::sub::{
            apply_github_proxy, expand_proxy_providers, fetch_https, filter_nodes_by_regex,
            parse_subscription_content,
        };
        self.engine
            .with_roots(async {
                let (original, opts, github, proxy) = {
                    let cfg = self.config.read().unwrap();
                    let src = cfg
                        .sources
                        .iter()
                        .find(|s| s.id == id)
                        .ok_or("找不到订阅")?;
                    if src.url.is_empty() {
                        return Err("该来源为本地导入，没有 HTTPS 更新地址".into());
                    }
                    if require_enabled && !src.enabled {
                        return Err("订阅已停用".into());
                    }
                    let mut opts = src.options.clone();
                    if opts.user_agent.trim().is_empty() {
                        opts.user_agent.clone_from(&cfg.global_ua);
                    }
                    let (ob, _) = self.engine.proxies().resolve(&cfg.default_group, "");
                    let via = (cfg.enabled && ob.kind() != "direct").then_some(ob);
                    (src.url.clone(), opts, cfg.github_proxy.clone(), via)
                };
                let url = apply_github_proxy(&original, &github);
                let mut via = if opts.via_proxy {
                    proxy.as_deref()
                } else {
                    None
                };
                let (raw, usage) = match fetch_https(&url, &opts, self.upstream_dns, via).await {
                    Ok(data) => data,
                    Err(e) if proxy.is_some() => {
                        via = if via.is_some() {
                            None
                        } else {
                            proxy.as_deref()
                        };
                        fetch_https(&url, &opts, self.upstream_dns, via)
                            .await
                            .map_err(|_| e)?
                    }
                    Err(e) => return Err(e),
                };
                let mut bundle = parse_subscription_content(&raw)?;
                drop(raw);
                let failed =
                    expand_proxy_providers(&mut bundle, &opts, &github, self.upstream_dns, via)
                        .await;
                if failed > 0 {
                    return Err(format!("{failed} 个节点提供方更新失败，已保留旧配置"));
                }
                let mut cfg = self.config.read().unwrap().clone();
                let src = cfg
                    .sources
                    .iter_mut()
                    .find(|s| s.id == id && s.url == original)
                    .ok_or("订阅已删除或地址已更改")?;
                if require_enabled && !src.enabled {
                    return Err("订阅已停用".into());
                }
                let (mut nodes, _) =
                    filter_nodes_by_regex(bundle.nodes, &src.include_filter, &src.exclude_filter);
                if nodes.is_empty() {
                    return Err("更新后节点为空（或全部被过滤规则排除），已保留旧配置".into());
                }
                for n in &mut nodes {
                    n.source_id = Some(src.id.clone());
                }
                src.skip_verify.retain(|name, hash| {
                    nodes.iter().any(|n| {
                        n.name == *name
                            && n.fingerprint.is_none()
                            && !src.pins.contains_key(name)
                            && crate::config::compute_skip_binding(&src.id, &src.url, n) == *hash
                    })
                });
                src.nameserver_policy = bundle.nameserver_policy;
                src.nodes = nodes;
                src.usage = usage;
                src.updated_at = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as i64;
                self.apply_config(cfg, true).await
            })
            .await
    }

    async fn subscriptions(self: &Arc<Self>) {
        loop {
            tokio::time::sleep(Duration::from_secs(600)).await;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            for (id, title) in self.refresh_jobs(Some(now)) {
                let _guard = self.changes.lock().await;
                match self.refresh_source(&id, true).await {
                    Ok(()) => self.engine.telemetry().log(
                        "切换",
                        "定时更新",
                        &format!("{title} 更新成功"),
                    ),
                    Err(e) => self.engine.telemetry().log(
                        "警告",
                        "定时更新",
                        &format!("{title} 保留旧配置 {e}"),
                    ),
                }
            }
        }
    }
    pub async fn diagnose(&self, domain: &str) -> io::Result<Vec<IpAddr>> {
        let mut cfg = self.engine.config();
        cfg.dns.fake_ip = false;
        let rules = Arc::new(RuleEngine::compile(&Config::default(), HashMap::new()));
        let state = crate::dns::DnsServerState::new(self.upstream_dns, cfg.dns, rules);
        let mut req = vec![1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in domain.trim_end_matches('.').split('.') {
            if l.is_empty() || l.len() > 63 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            req.push(l.len() as u8);
            req.extend(l.as_bytes());
        }
        req.extend([0, 0, 1, 0, 1]);
        let answer = tokio::time::timeout(Duration::from_secs(6), state.handle_query(&req))
            .await?
            .ok_or(io::ErrorKind::InvalidData)?;
        if answer.len() < req.len() || answer[3] & 15 != 0 {
            return Err(io::Error::other("上游 DNS 查询失败"));
        }
        let mut pos = req.len();
        let mut ips = Vec::new();
        for _ in 0..u16::from_be_bytes([answer[6], answer[7]]) {
            pos = crate::netutil::skip_dns_name(&answer, pos)?;
            let h = answer
                .get(pos..pos + 10)
                .ok_or(io::ErrorKind::InvalidData)?;
            let len = usize::from(u16::from_be_bytes([h[8], h[9]]));
            pos += 10;
            let data = answer
                .get(pos..pos + len)
                .ok_or(io::ErrorKind::InvalidData)?;
            if h[..4] == [0, 1, 0, 1] && len == 4 {
                ips.push(IpAddr::from([data[0], data[1], data[2], data[3]]));
            }
            pos += len;
        }
        Ok(ips)
    }
    pub fn dns_addr(&self) -> SocketAddr {
        self.runtime.dns
    }
    pub async fn health(&self) -> (u16, serde_json::Value) {
        let snapshot = self.engine.listener_health().await;
        let dns = snapshot
            .get(&(Listener::Dns, self.runtime.dns))
            .copied()
            .unwrap_or(false);
        let redirect = snapshot
            .get(&(Listener::Redirect, self.runtime.redirect))
            .copied()
            .unwrap_or(false);
        let mixed = snapshot
            .iter()
            .find(|((kind, _), _)| *kind == Listener::Mixed)
            .map(|(_, ok)| *ok);
        let addr = self.dns_addr();
        let (udp, tcp) = tokio::join!(dns_alive(addr, false), dns_alive(addr, true));
        let ok =
            dns && udp && tcp && (redirect || !cfg!(target_os = "linux")) && mixed != Some(false);
        (
            if ok { 200 } else { 503 },
            serde_json::json!({"ok":ok,"dns_udp":udp,"dns_tcp":tcp,"redirect_tcp":redirect,"mixed":mixed}),
        )
    }
}
// A zero-question DNS request is answered locally with FORMERR. It never
// consumes a Fake-IP entry, increments query counters or reaches the upstream.
async fn dns_alive(addr: SocketAddr, tcp: bool) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(Duration::from_millis(700), async {
        let mut q = [0; 12];
        q[..2].copy_from_slice(&rand::random::<u16>().to_be_bytes());
        let mut r = [0; 12];
        if tcp {
            let mut s = tokio::net::TcpStream::connect(addr).await?;
            s.write_u16(12).await?;
            s.write_all(&q).await?;
            if s.read_u16().await? != 12 {
                return Ok(false);
            }
            s.read_exact(&mut r).await?;
        } else {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            s.connect(addr).await?;
            s.send(&q).await?;
            if s.recv(&mut r).await? != 12 {
                return Ok(false);
            }
        }
        Ok::<_, io::Error>(r[..2] == q[..2] && r[2] & 128 != 0 && r[3] & 15 == 1)
    })
    .await
    .is_ok_and(|v| v.unwrap_or(false))
}
fn sync_providers(cfg: &mut AppConfig, current: &Config) {
    for p in &mut cfg.rules.providers {
        if let Some(meta) = current
            .rules
            .providers
            .iter()
            .find(|m| m.name == p.name && m.url == p.url && m.behavior == p.behavior)
        {
            p.count = meta.count;
            p.updated_at = meta.updated_at;
        }
    }
}
const APP_GROUP_ORDER: &[(&str, &[&str])] = &[
    ("ai", &["ai", "copilot", "gemini"]),
    ("games", &["games"]),
    ("media", &["youtube", "media"]),
    ("social", &["social", "chat", "telegram"]),
    ("dev", &["dev"]),
    ("google", &["google"]),
];

/// High-frequency non-CN sets automatically covered by the default Community preset
/// (evaluated AFTER `cn` / `COMPAT_DIRECT`, so domestic sites always remain DIRECT).
const COMMUNITY_PROXY_SETS: &[&str] = &[
    "proxy", "ai", "gemini", "copilot", "google", "youtube", "social",
];

const LEGACY_PROXY_SUPPLEMENT: &[&str] = &[
    "cursor.com",
    "cursor.sh",
    "notion.so",
    "notion.site",
    "gitlab.com",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "vercel.com",
    "netlify.app",
    "github.com",
    "githubusercontent.com",
    "ghcr.io",
    "docker.io",
    "gcr.io",
    "k8s.io",
    "quay.io",
    "openai.com",
    "chatgpt.com",
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "grok.com",
    "x.ai",
    "perplexity.ai",
    "poe.com",
    "huggingface.co",
    "supabase.com",
    "linear.app",
    "figma.com",
    "wikipedia.org",
    "proton.me",
    "duckduckgo.com",
];

const COMPAT_DIRECT: &[&str] = &[
    "alicdn.net",
    "jdstatic.com",
    "douyinstc.com",
    "kscdn.com",
    "douyucdn.com",
    "sgtlb.com",
    "maoyan.net",
    "huawei.net",
    "zte.com",
    "zte.com.cn",
    "zteplus.org",
    "360img.com",
    "miwifi.com",
    "hiwifi.com",
    "tplogin.cn",
    "melogin.cn",
    "falogin.cn",
    "router.asus.com",
];

#[derive(Debug)]
pub struct IpCidrSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpCidrSet {
    pub fn from_mrs_zstd(compressed: &[u8]) -> Result<Self, String> {
        let mut decoder = ruzstd::StreamingDecoder::new(compressed)
            .map_err(|e| format!("zstd init error: {e}"))?;
        let mut raw = Vec::new();
        decoder
            .read_to_end(&mut raw)
            .map_err(|e| format!("zstd decode error: {e}"))?;
        Self::from_mrs_raw(&raw)
    }

    pub fn from_mrs_raw(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 22 || &raw[0..5] != b"MRS\x01\x01" {
            return Err("invalid MRS IP-CIDR header".into());
        }
        let extra = u64::from_be_bytes(raw[13..21].try_into().unwrap()) as usize;
        if 21 + extra >= raw.len() {
            return Err("invalid MRS IP-CIDR extra length".into());
        }
        let payload = &raw[21 + extra..];
        if payload.len() < 9 || payload[0] != 1 {
            return Err("unsupported MRS IP-CIDR version".into());
        }
        let range_count = u64::from_be_bytes(payload[1..9].try_into().unwrap()) as usize;
        if range_count == 0 || range_count > 500_000 || 9 + range_count * 32 > payload.len() {
            return Err("invalid MRS IP-CIDR range count".into());
        }

        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut pos = 9usize;
        for _ in 0..range_count {
            let from: [u8; 16] = payload[pos..pos + 16].try_into().unwrap();
            let to: [u8; 16] = payload[pos + 16..pos + 32].try_into().unwrap();
            pos += 32;
            const V4_MAP: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
            if from[..12] == V4_MAP && to[..12] == V4_MAP {
                let s = u32::from_be_bytes([from[12], from[13], from[14], from[15]]);
                let e = u32::from_be_bytes([to[12], to[13], to[14], to[15]]);
                v4.push((s, e));
            } else {
                v6.push((u128::from_be_bytes(from), u128::from_be_bytes(to)));
            }
        }
        v4.sort_unstable_by_key(|&(s, _)| s);
        v6.sort_unstable_by_key(|&(s, _)| s);
        Ok(Self { v4, v6 })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let x = u32::from(v4);
                let idx = self.v4.partition_point(|&(s, _)| s <= x);
                idx > 0 && x <= self.v4[idx - 1].1
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    let x = u32::from(mapped);
                    let idx = self.v4.partition_point(|&(s, _)| s <= x);
                    return idx > 0 && x <= self.v4[idx - 1].1;
                }
                let x = u128::from(v6);
                let idx = self.v6.partition_point(|&(s, _)| s <= x);
                idx > 0 && x <= self.v6[idx - 1].1
            }
        }
    }
}

impl rillroute_core::host::GeoIpMatcher for IpCidrSet {
    fn matches(&self, code: &str, ip: IpAddr) -> Option<bool> {
        code.eq_ignore_ascii_case("CN").then(|| self.contains(ip))
    }
}
fn adapt_rules(cfg: &mut Config) {
    // Translate compound suffix globs before the core's single-label shortcut.
    let filters = &mut cfg.dns.fake_ip_filter;
    for pattern in std::mem::take(filters) {
        if let Some(rest) = pattern.strip_prefix("+.").filter(|s| s.contains('*')) {
            filters.push(rest.to_string());
            filters.push(format!("**.{rest}"));
        } else if pattern.starts_with("*.") && pattern[2..].contains('*') {
            filters.push(format!("*{pattern}"));
        } else {
            filters.push(pattern)
        }
    }
    let r = &mut cfg.rules;
    if cfg.traffic.lan_ac_mode == "off" {
        cfg.devices.clear()
    }
    if cfg.mode == config::RunMode::Global {
        // Keep the host control plane local, even with a global proxy exit.
        cfg.mode = config::RunMode::Rule;
        r.extra_proxy.clear();
        r.extra_direct.clear();
        r.custom_rules.clear();
        r.preset = RulePreset::Global;
        r.direct_games = false;
        r.custom_rules.push(CustomRule {
            kind: "MATCH".into(),
            value: String::new(),
            target: cfg.default_group.clone(),
            no_resolve: false,
        });
    }
    r.extra_proxy.retain(|d| {
        let host = d
            .trim()
            .trim_start_matches('=')
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        host != "zteplus.org" && !host.ends_with(".zteplus.org")
    });
    r.extra_direct.push("zteplus.org".into());
    for rule in &mut r.custom_rules {
        if rule.kind.eq_ignore_ascii_case("geosite") {
            let canonical = match rule.value.to_ascii_lowercase().as_str() {
                "geolocation-cn" => "cn",
                "lan" => "private",
                "claude" => "category-ai-!cn",
                "google-gemini" => "gemini",
                "github-copilot" => "copilot",
                "category-games-!cn" | "steam" => "games",
                "category-entertainment" | "netflix" | "disney" | "spotify" => "media",
                "category-dev" | "github" => "dev",
                "category-social-media-!cn" | "twitter" | "reddit" | "discord" => "social",
                "category-communication" => "chat",
                _ => continue,
            };
            rule.value = canonical.into();
        }
    }
    let proxy = &cfg.default_group;
    let mut add = |kind: &str, value: &str, target: &str| {
        r.custom_rules.push(CustomRule {
            kind: kind.into(),
            value: value.into(),
            target: target.into(),
            no_resolve: false,
        })
    };
    // The persisted custom list always takes priority over the preset.
    if r.preset != RulePreset::Custom {
        if r.direct_games {
            add("GEOSITE", "games", "DIRECT");
        }
        if r.preset != RulePreset::Global {
            add("GEOSITE", "cn", "DIRECT");
            for domain in COMPAT_DIRECT {
                add("DOMAIN-SUFFIX", domain, "DIRECT");
            }
        }
        for &(category, sets) in APP_GROUP_ORDER {
            if let Some(target) = r.app_groups.get(category).filter(|v| !v.is_empty()) {
                for name in sets {
                    add("GEOSITE", name, target);
                }
            }
        }
        match r.preset {
            RulePreset::Community if r.builtin_proxy_list => {
                for set in COMMUNITY_PROXY_SETS {
                    add("GEOSITE", set, proxy);
                }
                for domain in LEGACY_PROXY_SUPPLEMENT {
                    add("DOMAIN-SUFFIX", domain, proxy);
                }
            }
            RulePreset::BypassCn | RulePreset::Global => add("DOMAIN-REGEX", ".+", proxy),
            _ => {}
        }
    }
    if let Some(target) = r
        .app_groups
        .get("social")
        .filter(|t| !t.is_empty() && r.proxy_telegram_ip)
    {
        add("GEOIP", "TELEGRAM", target);
    }
    match r.preset {
        RulePreset::BypassCn => {
            add("GEOIP", "CN", "DIRECT");
            add("MATCH", "", proxy);
        }
        RulePreset::Global => add("MATCH", "", proxy),
        _ if !r.proxy_telegram_ip => add("GEOIP", "TELEGRAM", "DIRECT"),
        _ => {}
    }
    for suffix in ["localdomain", "intranet", "corp"] {
        r.extra_direct.push(suffix.into());
    }
}
pub fn read_process_memory() -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return (0, 0);
    };
    let mut rss = 0u64;
    let mut hwm = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                rss = kb * 1024;
            }
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                hwm = kb * 1024;
            }
        }
    }
    (rss, hwm)
}

pub fn read_mem_total_kib() -> usize {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<usize>().ok())
            {
                return kb;
            }
        }
    }
    0
}

pub fn read_load_avg() -> String {
    let Ok(text) = std::fs::read_to_string("/proc/loadavg") else {
        return "0.00".to_string();
    };
    text.split_whitespace().next().unwrap_or("0.00").to_string()
}
#[derive(Default)]
pub struct ArpCache(RwLock<HashMap<String, String>>);
impl ArpCache {
    pub fn snapshot(&self) -> HashMap<String, String> {
        self.0.read().unwrap().clone()
    }
    pub fn lookup_mac(&self, ip: &str) -> Option<String> {
        self.0.read().unwrap().get(ip).cloned()
    }
}
impl DeviceResolver for ArpCache {
    fn lookup_mac(&self, ip: IpAddr) -> Option<String> {
        self.lookup_mac(&ip.to_string())
    }
}
fn parse_proc_arp(bridge: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(text) = std::fs::read_to_string("/proc/net/arp") else {
        return out;
    };
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        if !bridge.is_empty() && cols[5] != bridge {
            continue;
        }
        let Ok(ip) = cols[0].parse::<Ipv4Addr>() else {
            continue;
        };
        if !ip.is_private() {
            continue;
        }
        let flags = u32::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap_or(0);
        if (flags & 0x2) == 0 {
            continue;
        }
        if let Some(mac) = normalize_mac(cols[3]) {
            out.insert(cols[0].to_string(), mac);
        }
    }
    out
}

// On-disk v1 schema, including inactive sources and host-only subscription settings.
pub mod config {
    pub use rillroute_core::config::{
        CertBinding, CustomRule, DeviceRule, DownloadOptions, GroupKind, LoadBalanceStrategy,
        MixedConfig, RuleConfig, RulePreset, RuleProviderConfig, RunMode, SniffConfig,
        SubscriptionUsage, TrafficControlConfig,
    };
    use serde::{Deserialize, Serialize};
    use std::collections::HashMap;
    use std::fs;
    use std::path::Path;

    pub const MAX_CONFIG_BYTES: usize = 2 * 1024 * 1024;
    pub const MAX_SOURCES: usize = 8;
    #[allow(dead_code)]
    pub const MAX_NODES_TOTAL: usize = 512;

    #[derive(Debug, Clone, Serialize, Deserialize, Default)]
    pub struct Node {
        pub name: String,
        #[serde(rename = "type")]
        pub kind: String,
        pub server: String,
        pub port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub uuid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub cipher: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub alter_id: Option<u16>,
        #[serde(default)]
        pub tls: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub sni: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub alpn: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub fingerprint: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub client_fingerprint: Option<String>,
        #[serde(default)]
        pub skip_cert_verify_requested: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub flow: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub network: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ws_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ws_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ws_max_early_data: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ws_early_data_header: Option<String>,
        #[serde(default)]
        pub ws_v2ray_http_upgrade: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub http_method: Option<String>,
        #[serde(default, skip_serializing_if = "HashMap::is_empty")]
        pub headers: HashMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub grpc_service_name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub xhttp_mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub xhttp_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub xhttp_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reality_public_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub reality_short_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub shadow_tls_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub shadow_tls_password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub shadow_tls_version: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub snell_version: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub obfs: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub obfs_password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub ports: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub hop_interval: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub up_mbps: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub down_mbps: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub plugin: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub plugin_mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub plugin_host: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub plugin_path: Option<String>,
        #[serde(default)]
        pub plugin_tls: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub congestion_controller: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub idle_session_check_interval: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub idle_session_timeout: Option<u32>,
        #[serde(default)]
        pub disable_reuse: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub dialer_proxy: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub family: Option<String>,
        #[serde(default)]
        pub udp: bool,
    }

    impl Node {
        pub fn sni_or_server(&self) -> &str {
            self.sni
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&self.server)
        }

        /// Effective TLS SNI: explicit `servername`/`sni` (if valid DNS/IP), else `ws-opts.headers.Host` for WS/H2/HTTP, else `server`.
        pub fn effective_tls_sni(&self) -> &str {
            let is_valid_sni =
                |s: &str| !s.is_empty() && rustls::pki_types::ServerName::try_from(s).is_ok();
            if let Some(s) = self.sni.as_deref().filter(|s| is_valid_sni(s)) {
                return s;
            }
            if matches!(
                self.network.as_deref(),
                Some("ws") | Some("h2") | Some("http")
            ) {
                if let Some(h) = self.ws_host.as_deref().filter(|s| is_valid_sni(s)) {
                    return h;
                }
            }
            &self.server
        }

        pub fn supports_tls_pin(&self) -> bool {
            if self.reality_public_key.is_some() {
                return false;
            }
            matches!(
                self.kind.as_str(),
                "anytls" | "trojan" | "hysteria2" | "tuic"
            ) || (matches!(self.kind.as_str(), "vless" | "vmess" | "socks5" | "http") && self.tls)
                || (self.kind == "ss"
                    && self.plugin.as_deref() == Some("v2ray-plugin")
                    && self.plugin_tls)
                || self.shadow_tls_password.is_some()
        }

        pub fn pin_endpoint(&self) -> String {
            format!(
                "{}|{}:{}|{}",
                self.kind,
                self.server.to_lowercase(),
                self.port,
                self.sni_or_server().to_lowercase()
            )
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct SubscriptionSource {
        #[serde(default)]
        pub nameserver_policy: rillroute_core::config::NameServerPolicy,
        pub id: String,
        pub title: String,
        #[serde(default = "default_true")]
        pub enabled: bool,
        #[serde(default)]
        pub url: String,
        #[serde(default)]
        pub interval_hours: u32,
        #[serde(default)]
        pub updated_at: i64,
        #[serde(default)]
        pub options: DownloadOptions,
        #[serde(default)]
        pub usage: SubscriptionUsage,
        #[serde(default)]
        pub nodes: Vec<Node>,
        #[serde(default)]
        pub imported_groups: Vec<ProxyGroupConfig>,
        #[serde(default)]
        pub pins: HashMap<String, CertBinding>,
        #[serde(default)]
        pub skip_verify: HashMap<String, String>,
        #[serde(default)]
        pub allow_skip_verify: bool,
        #[serde(default)]
        pub include_filter: String,
        #[serde(default)]
        pub exclude_filter: String,
    }

    impl Default for SubscriptionSource {
        fn default() -> Self {
            Self {
                id: String::new(),
                title: String::new(),
                enabled: true,
                url: String::new(),
                interval_hours: 0,
                updated_at: 0,
                options: DownloadOptions::default(),
                usage: SubscriptionUsage::default(),
                nodes: Vec::new(),
                nameserver_policy: HashMap::new(),
                imported_groups: Vec::new(),
                pins: HashMap::new(),
                skip_verify: HashMap::new(),
                allow_skip_verify: false,
                include_filter: String::new(),
                exclude_filter: String::new(),
            }
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
    pub struct ProxyGroupConfig {
        pub name: String,
        #[serde(rename = "type")]
        pub kind: GroupKind,
        #[serde(default)]
        pub proxies: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub use_providers: Vec<String>,
        #[serde(default)]
        pub include_all: bool,
        /// When present, track only this subscription (including future refreshes).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub source_id: Option<String>,
        #[serde(default)]
        pub filter: Option<String>,
        #[serde(default)]
        pub exclude_filter: Option<String>,
        #[serde(default = "default_test_url")]
        pub url: String,
        #[serde(default = "default_interval")]
        pub interval: u32,
        #[serde(default = "default_tolerance")]
        pub tolerance: u32,
        #[serde(default)]
        pub lazy: bool,
        #[serde(default)]
        pub strategy: LoadBalanceStrategy,
        #[serde(default)]
        pub selected: Option<String>,
        /// True only for the single auto-managed active-subscription UrlTest group.
        /// User-created or user-edited groups always keep this false so subscription
        /// switches never overwrite or clear custom preferred groups.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub managed_active_sub: bool,
    }

    fn default_test_url() -> String {
        "https://www.gstatic.com/generate_204".to_string()
    }
    fn default_interval() -> u32 {
        300
    }
    fn default_tolerance() -> u32 {
        50
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct DnsConfig {
        #[serde(default = "default_true")]
        pub fake_ip: bool,
        #[serde(default = "default_true")]
        pub filter_ipv6: bool,
        #[serde(default = "default_true")]
        pub filter_https_svcb: bool,
        #[serde(default)]
        pub custom_upstreams: Vec<String>, // optional udp://, tcp://, https:// (DoH)
        #[serde(default)]
        pub fallback_upstreams: Vec<String>,
        #[serde(default)]
        pub nameserver_policy: HashMap<String, String>,
        #[serde(default = "default_fake_ip_filter_mode")]
        pub fake_ip_filter_mode: String, // blacklist | whitelist
        #[serde(default = "default_fake_ip_filter")]
        pub fake_ip_filter: Vec<String>,
        #[serde(default)]
        pub hosts: HashMap<String, String>,
    }

    fn default_fake_ip_filter_mode() -> String {
        "blacklist".to_string()
    }

    impl Default for DnsConfig {
        fn default() -> Self {
            Self {
                fake_ip: true,
                filter_ipv6: true,
                filter_https_svcb: true,
                custom_upstreams: Vec::new(),
                fallback_upstreams: Vec::new(),
                nameserver_policy: HashMap::new(),
                fake_ip_filter_mode: default_fake_ip_filter_mode(),
                fake_ip_filter: default_fake_ip_filter(),
                hosts: HashMap::new(),
            }
        }
    }

    fn default_fake_ip_filter() -> Vec<String> {
        vec![
            // Local & LAN discovery
            "*.lan".into(),
            "*.local".into(),
            "*.localdomain".into(),
            "*.arpa".into(),
            "*.home.arpa".into(),
            "Mijia Cloud".into(),
            // Local loopback login (QQ / WeChat Work)
            "localhost.ptlogin2.qq.com".into(),
            "localhost.sec.qq.com".into(),
            "localhost.work.weixin.qq.com".into(),
            // OS captive portal & connectivity checks
            "captive.apple.com".into(),
            "connectivitycheck.gstatic.com".into(),
            "connectivitycheck.platform.hicloud.com".into(),
            "connect.rom.miui.com".into(),
            "+.msftconnecttest.com".into(),
            "+.msftncsi.com".into(),
            // Apple Push & NTP time sync (UDP/123 breaks under Fake-IP)
            "+.push.apple.com".into(),
            "time.apple.com".into(),
            "time.asia.apple.com".into(),
            "time.euro.apple.com".into(),
            "time.windows.com".into(),
            "time.android.com".into(),
            "time.cloudflare.com".into(),
            "time.*.com".into(),
            "time.*.gov".into(),
            "time.*.edu.cn".into(),
            "ntp.*.com".into(),
            "ntp.*.edu.cn".into(),
            "*.ntp.org.cn".into(),
            "+.ntp.org".into(),
            "+.pool.ntp.org".into(),
            // STUN / NAT traversal & game consoles
            "stun.*.*".into(),
            "stun.*.*.*".into(),
            "+.stun.*.*".into(),
            "+.stun.*.*.*".into(),
            "+.nintendo.net".into(),
            "+.srv.nintendo.net".into(),
            "+.stun.playstation.net".into(),
            "xbox.*.microsoft.com".into(),
            "+.xboxlive.com".into(),
            "+.battlenet.com.cn".into(),
        ]
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct AppConfig {
        #[serde(default)]
        pub enabled: bool,
        #[serde(default)]
        pub mode: RunMode,
        #[serde(default = "default_global_group")]
        pub default_group: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub active_source_id: Option<String>,
        #[serde(default)]
        pub sources: Vec<SubscriptionSource>,
        #[serde(default)]
        pub groups: Vec<ProxyGroupConfig>,
        #[serde(default)]
        pub favorites: Vec<String>,
        #[serde(default)]
        pub rules: RuleConfig,
        #[serde(default)]
        pub dns: DnsConfig,
        #[serde(default)]
        pub sniff: SniffConfig,
        #[serde(default)]
        pub mixed: MixedConfig,
        #[serde(default)]
        pub traffic: TrafficControlConfig,
        #[serde(default)]
        pub devices: Vec<DeviceRule>,
        #[serde(default = "default_test_url")]
        pub test_url: String,
        #[serde(default)]
        pub urltest_tolerance: u32,
        #[serde(default)]
        pub urltest_interval: u32,
        #[serde(default)]
        pub github_proxy: String,
        #[serde(default)]
        pub global_ua: String,
        #[serde(default)]
        pub controller_secret: String,
        #[serde(default = "default_true")]
        pub allow_insecure_nodes: bool,
    }

    fn default_true() -> bool {
        true
    }
    fn default_global_group() -> String {
        "PROXY".to_string()
    }

    impl Default for AppConfig {
        fn default() -> Self {
            Self {
                enabled: false,
                mode: RunMode::Rule,
                default_group: "PROXY".to_string(),
                active_source_id: None,
                sources: Vec::new(),
                groups: vec![
                    ProxyGroupConfig {
                        name: "PROXY".into(),
                        kind: GroupKind::Select,
                        proxies: vec!["AUTO".into(), "FALLBACK".into(), "DIRECT".into()],
                        include_all: true,
                        url: default_test_url(),
                        interval: 300,
                        tolerance: 50,
                        lazy: true,
                        ..Default::default()
                    },
                    ProxyGroupConfig {
                        name: "AUTO".into(),
                        kind: GroupKind::UrlTest,
                        proxies: Vec::new(),
                        include_all: true,
                        url: default_test_url(),
                        interval: 300,
                        tolerance: 50,
                        lazy: true,
                        ..Default::default()
                    },
                    ProxyGroupConfig {
                        name: "FALLBACK".into(),
                        kind: GroupKind::Fallback,
                        proxies: Vec::new(),
                        include_all: true,
                        url: default_test_url(),
                        interval: 300,
                        tolerance: 50,
                        lazy: true,
                        ..Default::default()
                    },
                ],
                favorites: Vec::new(),
                rules: RuleConfig::default(),
                dns: DnsConfig::default(),
                sniff: SniffConfig::default(),
                mixed: MixedConfig {
                    username: "zteclash".into(),
                    ..Default::default()
                },
                traffic: TrafficControlConfig::default(),
                devices: Vec::new(),
                test_url: default_test_url(),
                urltest_tolerance: 0,
                urltest_interval: 0,
                github_proxy: String::new(),
                global_ua: String::new(),
                controller_secret: String::new(),
                allow_insecure_nodes: true,
            }
        }
    }

    impl AppConfig {
        /// The default path displayed by the transparent proxy dashboard.
        pub fn active_target(&self) -> &str {
            if !self.enabled || self.mode == RunMode::Direct {
                "DIRECT"
            } else {
                &self.default_group
            }
        }

        /// Switch the active subscription (`Some(id)` for a single subscription, `None` for all enabled).
        /// Updates ONLY the dedicated auto-managed UrlTest group (`managed_active_sub == true`) and points
        /// the default Select group to it, leaving all user-created / custom preferred groups 100% intact.
        /// Returns the name of the active UrlTest group for background latency testing.
        pub fn activate_source(&mut self, target_id: Option<&str>) -> Result<String, String> {
            let target_clean = target_id.map(str::trim).filter(|s| !s.is_empty());
            if let Some(tid) = target_clean {
                let Some(src) = self.sources.iter_mut().find(|s| s.id == tid) else {
                    return Err("找不到指定的订阅来源".into());
                };
                src.enabled = true;
                self.active_source_id = Some(tid.to_string());
            } else {
                self.active_source_id = None;
            }

            self.ensure_default_groups();

            let managed_idx = self.groups.iter().position(|g| g.managed_active_sub);

            let auto_name = if let Some(idx) = managed_idx {
                let g = &mut self.groups[idx];
                g.source_id = target_clean.map(|s| s.to_string());
                g.include_all = target_clean.is_none();
                g.proxies.clear();
                g.selected = None;
                g.name.clone()
            } else {
                let base_name = "⚡ 当前订阅优选";
                let name = if self.groups.iter().any(|g| g.name == base_name) {
                    "⚡ 订阅自动选优".to_string()
                } else {
                    base_name.to_string()
                };
                let auto_group = ProxyGroupConfig {
                    name: name.clone(),
                    kind: GroupKind::UrlTest,
                    proxies: Vec::new(),
                    use_providers: Vec::new(),
                    include_all: target_clean.is_none(),
                    source_id: target_clean.map(|s| s.to_string()),
                    filter: None,
                    exclude_filter: None,
                    url: self.test_url.clone(),
                    interval: 300,
                    tolerance: 50,
                    lazy: false,
                    strategy: Default::default(),
                    selected: None,
                    managed_active_sub: true,
                };
                let insert_pos = usize::from(!self.groups.is_empty());
                self.groups.insert(insert_pos, auto_group);
                name
            };

            let def_name = if self.default_group.is_empty() {
                "PROXY".to_string()
            } else {
                self.default_group.clone()
            };
            let sel_idx = self
                .groups
                .iter()
                .position(|g| g.name == def_name && g.kind == GroupKind::Select)
                .or_else(|| self.groups.iter().position(|g| g.kind == GroupKind::Select));
            if let Some(sidx) = sel_idx {
                let sg = &mut self.groups[sidx];
                if !sg.proxies.iter().any(|p| p == &auto_name) {
                    sg.proxies.insert(0, auto_name.clone());
                }
                sg.selected = Some(auto_name.clone());
                self.default_group = sg.name.clone();
            } else {
                self.default_group = auto_name.clone();
            }

            Ok(auto_name)
        }

        pub fn merge_imported_groups(
            &mut self,
            imported: Vec<ProxyGroupConfig>,
            is_first_source: bool,
        ) {
            if imported.is_empty() {
                return;
            }
            let is_factory_only = self.groups.len() == 3
                && self.groups[0].name == "PROXY"
                && self.groups[1].name == "AUTO"
                && self.groups[2].name == "FALLBACK"
                && self
                    .groups
                    .iter()
                    .all(|g| !g.managed_active_sub && g.source_id.is_none() && g.filter.is_none());
            if is_first_source && is_factory_only {
                self.groups = imported;
                if let Some(first) = self.groups.first() {
                    self.default_group = first.name.clone();
                }
                return;
            }
            for g in imported {
                if !self.groups.iter().any(|existing| existing.name == g.name) {
                    self.groups.push(g);
                }
            }
        }

        pub fn enabled_nodes(&self) -> Vec<&Node> {
            let mut out = Vec::new();
            for src in &self.sources {
                if !src.enabled {
                    continue;
                }
                for n in &src.nodes {
                    out.push(n);
                }
            }
            out
        }

        pub fn all_nodes(&self) -> Vec<&Node> {
            let mut out = Vec::new();
            for src in &self.sources {
                for n in &src.nodes {
                    out.push(n);
                }
            }
            out
        }

        pub fn effective_pin(&self, src: &SubscriptionSource, node: &Node) -> Option<String> {
            if let Some(binding) = src.pins.get(&node.name) {
                if binding.endpoint == node.pin_endpoint() && !binding.fingerprint.is_empty() {
                    return Some(binding.fingerprint.clone());
                }
            }
            node.fingerprint.clone().filter(|s| !s.is_empty())
        }

        pub fn skip_verify_active(&self, src: &SubscriptionSource, node: &Node) -> bool {
            if node.reality_public_key.is_some() {
                return false;
            }
            if self.effective_pin(src, node).is_some() {
                return false;
            }
            if node.skip_cert_verify_requested
                && (src.allow_skip_verify || self.allow_insecure_nodes)
            {
                return true;
            }
            if let Some(bound_hash) = src.skip_verify.get(&node.name) {
                return *bound_hash == compute_skip_binding(&src.id, &src.url, node);
            }
            false
        }

        pub fn load_from(path: &Path) -> Result<Self, String> {
            if !path.exists() {
                return Ok(Self::default());
            }
            let raw = fs::read(path).map_err(|e| format!("读取配置失败: {e}"))?;
            if raw.len() > MAX_CONFIG_BYTES {
                return Err("配置文件超过 2 MiB 限制".into());
            }
            let mut cfg: AppConfig =
                serde_json::from_slice(&raw).map_err(|e| format!("解析配置失败: {e}"))?;
            for source in &mut cfg.sources {
                for node in &mut source.nodes {
                    if node.reality_public_key.is_some() {
                        node.skip_cert_verify_requested = false;
                        source.skip_verify.remove(&node.name);
                    }
                }
            }
            cfg.ensure_default_groups();
            Ok(cfg)
        }

        pub(super) fn stage(&self, path: &Path) -> Result<super::Staged, String> {
            let data = serde_json::to_vec(self).map_err(|e| format!("序列化配置失败: {e}"))?;
            if data.len() > MAX_CONFIG_BYTES {
                return Err("配置超过 2 MiB 上限，请精简订阅或规则".into());
            }
            super::Staged::write(path, &data)
        }

        pub fn rename_target(&mut self, from: &str, to: &str) {
            let rename = |target: &mut String| {
                if target.trim() == from {
                    *target = to.to_owned();
                }
            };
            rename(&mut self.default_group);
            rename(&mut self.mixed.exit_target);
            for group in &mut self.groups {
                for member in &mut group.proxies {
                    rename(member);
                }
                if let Some(selected) = &mut group.selected {
                    rename(selected);
                }
            }
            for device in &mut self.devices {
                rename(&mut device.target);
            }
            for rule in &mut self.rules.custom_rules {
                rename(&mut rule.target);
            }
            for target in self.rules.app_groups.values_mut() {
                rename(target);
            }
        }

        pub fn ensure_default_groups(&mut self) {
            if self.groups.is_empty() {
                *self = AppConfig {
                    groups: AppConfig::default().groups,
                    ..self.clone()
                };
            }
            if self.default_group.is_empty() {
                self.default_group = self
                    .groups
                    .first()
                    .map(|g| g.name.clone())
                    .unwrap_or_else(|| "PROXY".into());
            }
        }
    }

    pub fn compute_skip_binding(source_id: &str, source_url: &str, node: &Node) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(source_id.as_bytes());
        h.update(b"\0");
        h.update(source_url.as_bytes());
        h.update(b"\0");
        h.update(node.name.as_bytes());
        h.update(b"\0");
        h.update(node.pin_endpoint().as_bytes());
        hex::encode(h.finalize())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn activate_source_switches_between_single_and_merged_modes() {
            let mut cfg = AppConfig::default();
            cfg.sources.push(SubscriptionSource {
                id: "sub_a".into(),
                title: "Sub A".into(),
                enabled: true,
                ..Default::default()
            });
            cfg.sources.push(SubscriptionSource {
                id: "sub_b".into(),
                title: "Sub B".into(),
                enabled: false,
                ..Default::default()
            });

            let auto = cfg.activate_source(Some("sub_b")).unwrap();
            assert_eq!(cfg.active_source_id.as_deref(), Some("sub_b"));
            assert!(cfg.sources[1].enabled);
            let ag = cfg.groups.iter().find(|g| g.name == auto).unwrap();
            assert_eq!(ag.source_id.as_deref(), Some("sub_b"));
            assert!(!ag.include_all);

            let auto2 = cfg.activate_source(None).unwrap();
            assert_eq!(cfg.active_source_id, None);
            let ag2 = cfg.groups.iter().find(|g| g.name == auto2).unwrap();
            assert_eq!(ag2.source_id, None);
            assert!(ag2.include_all);
        }

        #[test]
        fn activate_source_and_merge_preserve_custom_urltest_groups() {
            let mut cfg = AppConfig::default();
            cfg.sources.push(SubscriptionSource {
                id: "sub_a".into(),
                title: "Sub A".into(),
                enabled: true,
                ..Default::default()
            });
            cfg.sources.push(SubscriptionSource {
                id: "sub_b".into(),
                title: "Sub B".into(),
                enabled: true,
                ..Default::default()
            });

            cfg.groups.push(ProxyGroupConfig {
                name: "香港优选".into(),
                kind: GroupKind::UrlTest,
                include_all: false,
                source_id: Some("sub_a".into()),
                filter: Some("HK|香港".into()),
                ..Default::default()
            });
            cfg.groups.push(ProxyGroupConfig {
                name: "⚡ 自动选优".into(),
                kind: GroupKind::UrlTest,
                proxies: vec!["node-1".into(), "node-2".into()],
                include_all: false,
                ..Default::default()
            });
            cfg.groups[0].proxies.insert(0, "香港优选".into());

            let managed = cfg.activate_source(Some("sub_a")).unwrap();
            assert_eq!(managed, "⚡ 当前订阅优选");
            let _ = cfg.activate_source(Some("sub_b")).unwrap();
            let _ = cfg.activate_source(None).unwrap();
            let _ = cfg.activate_source(Some("sub_a")).unwrap();

            let hk = cfg.groups.iter().find(|g| g.name == "香港优选").unwrap();
            assert_eq!(hk.source_id.as_deref(), Some("sub_a"));
            assert_eq!(hk.filter.as_deref(), Some("HK|香港"));
            assert!(!hk.include_all);
            assert!(!hk.managed_active_sub);

            let custom_auto = cfg.groups.iter().find(|g| g.name == "⚡ 自动选优").unwrap();
            assert_eq!(custom_auto.proxies, vec!["node-1", "node-2"]);
            assert!(!custom_auto.include_all);
            assert!(!custom_auto.managed_active_sub);

            assert!(cfg.groups[0].proxies.contains(&"香港优选".to_string()));
            assert!(cfg.groups[0]
                .proxies
                .contains(&"⚡ 当前订阅优选".to_string()));

            cfg.merge_imported_groups(
                vec![ProxyGroupConfig {
                    name: "新机场分组".into(),
                    kind: GroupKind::Select,
                    proxies: vec!["DIRECT".into()],
                    ..Default::default()
                }],
                false,
            );
            assert!(cfg.groups.iter().any(|g| g.name == "香港优选"));
            assert!(cfg.groups.iter().any(|g| g.name == "⚡ 自动选优"));
            assert!(cfg.groups.iter().any(|g| g.name == "新机场分组"));
        }
    }
}
// Legacy draft import formats and proxy-provider expansion. Network I/O belongs to core.
pub mod sub {
    use crate::config::{
        CustomRule, DownloadOptions, GroupKind, LoadBalanceStrategy, Node, ProxyGroupConfig,
        RuleProviderConfig, SubscriptionUsage,
    };
    use crate::netutil::{is_public_ip, is_valid_hostname};
    use crate::outbound::Outbound;
    use base64::Engine;
    pub use rillroute_core::sub::{apply_github_proxy, parse_clash_rule_line, MAX_SOURCE_BYTES};
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, SocketAddr};
    #[derive(Debug, Clone, Default, serde::Serialize)]
    pub struct ProxyProviderSpec {
        pub name: String,
        pub url: String,
        pub filter: Option<String>,
        pub exclude_filter: Option<String>,
    }

    #[derive(Debug, Clone, Default, serde::Serialize)]
    pub struct ParsedBundle {
        pub nameserver_policy: rillroute_core::config::NameServerPolicy,
        pub nodes: Vec<Node>,
        pub groups: Vec<ProxyGroupConfig>,
        pub rules: Vec<CustomRule>,
        pub providers: Vec<RuleProviderConfig>,
        pub proxy_providers: Vec<ProxyProviderSpec>,
        pub fake_ip_filter: Vec<String>,
        pub hosts: HashMap<String, String>,
        pub skipped: usize,
        pub format: String,
        pub usage: SubscriptionUsage,
    }

    /// Download and expand external Clash `proxy-providers` into `bundle.nodes` and `group.proxies`.
    pub async fn expand_proxy_providers(
        bundle: &mut ParsedBundle,
        opts: &DownloadOptions,
        github_proxy: &str,
        upstream_dns: SocketAddr,
        via_proxy: Option<&dyn Outbound>,
    ) -> usize {
        if bundle.proxy_providers.is_empty() {
            return 0;
        }
        let mut failed = bundle.proxy_providers.len().saturating_sub(16);
        let specs = bundle.proxy_providers.clone();
        let mut seen_names: HashSet<String> = bundle.nodes.iter().map(|n| n.name.clone()).collect();
        let mut provider_nodes: HashMap<String, Vec<String>> = HashMap::new();

        for spec in specs.into_iter().take(16) {
            let eff_url = apply_github_proxy(&spec.url, github_proxy);
            let Ok((raw, _)) = fetch_https(&eff_url, opts, upstream_dns, via_proxy).await else {
                failed += 1;
                continue;
            };
            let Ok(sub_bundle) = parse_subscription_content(&raw) else {
                failed += 1;
                continue;
            };
            let (filtered, _) = filter_nodes_by_regex(
                sub_bundle.nodes,
                spec.filter.as_deref().unwrap_or(""),
                spec.exclude_filter.as_deref().unwrap_or(""),
            );
            let mut names_for_provider = Vec::with_capacity(filtered.len());
            for node in filtered {
                if bundle.nodes.len() >= 512 {
                    break;
                }
                names_for_provider.push(node.name.clone());
                if seen_names.insert(node.name.clone()) {
                    bundle.nodes.push(node);
                }
            }
            provider_nodes.insert(spec.name, names_for_provider);
        }

        // Expand `use: [provider_name]` on every proxy group (respecting group filter/exclude-filter)
        for g in &mut bundle.groups {
            if g.use_providers.is_empty() {
                continue;
            }
            let re_inc = g
                .filter
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .and_then(|p| regex_lite::Regex::new(p.trim()).ok());
            let re_exc = g
                .exclude_filter
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .and_then(|p| regex_lite::Regex::new(p.trim()).ok());
            let mut existing: HashSet<String> = g.proxies.iter().cloned().collect();
            for pname in &g.use_providers {
                if let Some(names) = provider_nodes.get(pname) {
                    for n in names {
                        if let Some(ref r) = re_inc {
                            if !r.is_match(n) {
                                continue;
                            }
                        }
                        if let Some(ref r) = re_exc {
                            if r.is_match(n) {
                                continue;
                            }
                        }
                        if existing.insert(n.clone()) {
                            g.proxies.push(n.clone());
                        }
                    }
                }
            }
        }
        failed
    }

    #[cfg(test)]
    tokio::task_local! {
        pub static TEST_RESPONSES: HashMap<String, Vec<u8>>;
    }

    /// Fetch HTTPS URL (direct or via outbound proxy) with safe redirect policy & Subscription-Userinfo parsing.
    pub async fn fetch_https(
        url_str: &str,
        opts: &DownloadOptions,
        upstream_dns: SocketAddr,
        via_proxy: Option<&dyn Outbound>,
    ) -> Result<(Vec<u8>, SubscriptionUsage), String> {
        #[cfg(test)]
        if let Ok(data) = TEST_RESPONSES.try_with(|responses| responses.get(url_str).cloned()) {
            return data
                .map(|bytes| (bytes, SubscriptionUsage::default()))
                .ok_or_else(|| "无对应的模拟订阅".into());
        }
        rillroute_core::sub::fetch_https(url_str, opts, upstream_dns, via_proxy).await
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
                if json_val
                    .get("outbounds")
                    .and_then(|v| v.as_array())
                    .is_some()
                {
                    return parse_singbox_json(&json_val);
                }
            }
        }

        // 2. Try Clash / Mihomo YAML (including configs with proxy-providers only)
        if trimmed.contains("proxies:")
            || trimmed.contains("proxy-groups:")
            || trimmed.contains("proxy-providers:")
        {
            {
                let bundle = parse_clash_yaml(trimmed)?;
                if !bundle.nodes.is_empty() || !bundle.proxy_providers.is_empty() {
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
            "snell://",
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
            nameserver_policy: if doc
                .get("dns")
                .and_then(|d| d.get("nameserver-policy"))
                .is_some()
            {
                #[derive(serde::Deserialize)]
                #[serde(untagged)]
                enum Servers {
                    One(String),
                    List(Vec<String>),
                }
                let map: HashMap<String, Servers> =
                    serde_yaml_ng::from_value(doc["dns"]["nameserver-policy"].clone())
                        .map_err(|_| "来源 DNS 策略无效")?;
                map.into_iter()
                    .map(|(pattern, value)| {
                        let list = match value {
                            Servers::One(v) => vec![v],
                            Servers::List(v) => v,
                        };
                        if pattern.trim().is_empty()
                            || list.is_empty()
                            || list.iter().any(|v| v.trim().is_empty())
                        {
                            return Err("来源 DNS 策略为空");
                        }
                        Ok((pattern, list))
                    })
                    .collect::<Result<_, _>>()?
            } else {
                HashMap::new()
            },
            format: "Clash YAML".into(),
            ..Default::default()
        };
        let mut seen = HashSet::new();

        if let Some(proxies) = doc.get("proxies").and_then(|v| v.as_sequence()) {
            for p in proxies.iter().take(512) {
                if val_str(p, "type").is_some_and(|v| {
                    matches!(v.to_ascii_lowercase().as_str(), "shadowtls" | "shadow-tls")
                }) || val_str(p, "plugin").is_some_and(|v| v.eq_ignore_ascii_case("shadowtls"))
                {
                    return Err("当前内核不支持 ShadowTLS，请更换节点".into());
                }
                match parse_clash_proxy(p) {
                    Some(node) if seen.insert(node.name.clone()) => bundle.nodes.push(node),
                    _ => bundle.skipped += 1,
                }
            }
        }

        // Parse full Clash proxy-groups (select, url-test, fallback, load-balance + filters!)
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
                let use_providers: Vec<String> = g
                    .get("use")
                    .and_then(|v| v.as_sequence())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let include_all = val_bool(g, "include-all")
                    || val_bool(g, "include-all-proxies")
                    || val_bool(g, "include-all-providers");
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
                    use_providers,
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
                    managed_active_sub: false,
                });
            }
        }

        // Parse proxy-providers (external HTTP node lists, expanded during import/refresh)
        if let Some(pp) = doc.get("proxy-providers").and_then(|v| v.as_mapping()) {
            for (k, v) in pp.iter().take(16) {
                if let (Some(name), Some(url)) = (k.as_str(), val_str(v, "url")) {
                    if url.starts_with("https://") {
                        bundle.proxy_providers.push(ProxyProviderSpec {
                            name: name.to_string(),
                            url,
                            filter: val_str(v, "filter"),
                            exclude_filter: val_str(v, "exclude-filter"),
                        });
                    }
                }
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
            "snell" => "snell",
            "socks5" => "socks5",
            "http" => "http",
            _ => return None,
        }
        .to_string();
        let server = validate_server(&val_str(v, "server")?)?;
        let ports_spec = val_str(v, "ports");
        let mut port = val_u16(v, "port").unwrap_or(0);
        if port == 0 && kind == "hysteria2" {
            if let Some(ref ps) = ports_spec {
                port = crate::outbound::quic::pick_hop_port(Some(ps.as_str()), 0);
            }
        }
        if name.is_empty() || name.len() > 180 || port == 0 {
            return None;
        }

        let mut n = Node {
            name,
            kind: kind.clone(),
            server,
            port,
            uuid: val_str(v, "uuid"),
            password: val_str(v, "password")
                .or_else(|| val_str(v, "psk"))
                .or_else(|| val_str(v, "auth"))
                .or_else(|| val_str(v, "token")),
            snell_version: if kind == "snell" {
                v.get("version").and_then(|x| x.as_u64()).map(|n| n as u8)
            } else {
                None
            },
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
            ports: ports_spec,
            hop_interval: v
                .get("hop-interval")
                .and_then(|x| x.as_u64())
                .map(|x| x as u32),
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
        if let Some(ws_hdrs) = v.get("ws-headers").and_then(|x| x.as_mapping()) {
            for (k, val) in ws_hdrs {
                if let (Some(ks), Some(vs)) = (k.as_str(), val.as_str()) {
                    if ks.eq_ignore_ascii_case("host") && n.ws_host.is_none() {
                        n.ws_host = Some(vs.to_string());
                    }
                    n.headers
                        .entry(ks.to_string())
                        .or_insert_with(|| vs.to_string());
                }
            }
        }
        if let Some(ws) = v
            .get("ws-opts")
            .or_else(|| v.get("http-upgrade-opts"))
            .or_else(|| v.get("httpupgrade-opts"))
        {
            n.ws_host = val_str(ws, "host");
            n.ws_path = val_str(ws, "path");
            n.ws_max_early_data = ws
                .get("max-early-data")
                .and_then(|x| x.as_u64())
                .map(|x| x as u32);
            n.ws_early_data_header = val_str(ws, "early-data-header-name");
            n.ws_v2ray_http_upgrade = val_bool(ws, "v2ray-http-upgrade");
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
            n.reality_public_key = Some(val_str(ro, "public-key")?);
            if v.get("fingerprint").is_some() && n.fingerprint.is_none() {
                n.fingerprint = Some(String::new());
            }
            n.reality_short_id = val_str(ro, "short-id");
        }
        if let Some(ho) = v.get("http-opts") {
            n.http_method = val_str(ho, "method");
            if let Some(p) = ho.get("path") {
                n.ws_path = p.as_str().map(|s| s.to_string()).or_else(|| {
                    p.as_sequence()
                        .and_then(|a| a.first())
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string())
                });
            }
            if let Some(hdrs) = ho.get("headers").and_then(|x| x.as_mapping()) {
                for (k, val) in hdrs {
                    if let Some(ks) = k.as_str() {
                        let vs = val.as_str().map(|s| s.to_string()).or_else(|| {
                            val.as_sequence()
                                .and_then(|a| a.first())
                                .and_then(|x| x.as_str())
                                .map(|s| s.to_string())
                        });
                        if let Some(vs) = vs {
                            if ks.eq_ignore_ascii_case("host") {
                                n.ws_host = Some(vs.clone());
                            }
                            n.headers.insert(ks.to_string(), vs);
                        }
                    }
                }
            }
        }
        if let Some(h2) = v.get("h2-opts") {
            if let Some(p) = val_str(h2, "path") {
                n.ws_path = Some(p);
            }
            if let Some(h) = h2.get("host") {
                n.ws_host = h.as_str().map(|s| s.to_string()).or_else(|| {
                    h.as_sequence()
                        .and_then(|a| a.first())
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string())
                });
            }
        }
        if let Some(sto) = v.get("shadow-tls-opts") {
            n.shadow_tls_host = val_str(sto, "host");
            n.shadow_tls_password = val_str(sto, "password");
            n.shadow_tls_version = sto.get("version").and_then(|x| x.as_u64()).map(|x| x as u8);
        }
        if let Some(oo) = v.get("obfs-opts") {
            let mode = val_str(oo, "mode");
            if mode.as_deref() == Some("shadow-tls") {
                n.shadow_tls_host = val_str(oo, "host");
                n.shadow_tls_password = val_str(oo, "password");
                n.shadow_tls_version = oo.get("version").and_then(|x| x.as_u64()).map(|x| x as u8);
            } else {
                n.plugin_mode = mode;
                n.plugin_host = val_str(oo, "host");
            }
        }
        if let Some(po) = v.get("plugin-opts") {
            if n.plugin.as_deref() == Some("shadow-tls") {
                n.shadow_tls_host = val_str(po, "host");
                n.shadow_tls_password = val_str(po, "password");
                n.shadow_tls_version = po.get("version").and_then(|x| x.as_u64()).map(|x| x as u8);
            } else {
                n.plugin_mode = val_str(po, "mode");
                n.plugin_host = val_str(po, "host");
                n.plugin_path = val_str(po, "path");
                n.plugin_tls = val_bool(po, "tls");
            }
        }
        if n.reality_public_key.is_some() {
            n.skip_cert_verify_requested = false;
            n.tls = true;
        }
        Some(n)
    }

    fn parse_mbps(v: Option<&serde_yaml_ng::Value>) -> Option<u32> {
        let x = v?;
        if let Some(n) = x.as_u64() {
            return Some(n as u32);
        }
        let s = x.as_str()?.trim();
        let lower = s.to_ascii_lowercase();
        let num_str: String = lower
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let val: f64 = num_str.parse().ok()?;
        let unit = lower[num_str.len()..].trim();
        let mbps = if unit.starts_with("gbps") || unit.starts_with("gb") || unit == "g" {
            val * 1000.0
        } else if unit.starts_with("kbps") || unit.starts_with("kb") || unit == "k" {
            (val / 1000.0).max(1.0)
        } else {
            val
        };
        if mbps <= 0.0 {
            None
        } else {
            Some(mbps.round().min(100_000.0) as u32)
        }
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
            let Some(port) = ob
                .get("server_port")
                .and_then(|v| v.as_u64())
                .and_then(|p| u16::try_from(p).ok())
            else {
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
                if let Some(cert_s) = tls_obj
                    .and_then(|t| t.get("certificate"))
                    .and_then(|c| c.as_str())
                {
                    if let Ok(info) = crate::tls::inspect_leaf_pem(cert_s) {
                        fp = Some(info.fingerprint);
                    }
                }
            }
            let utls_fp = tls_obj
                .and_then(|t| t.get("utls"))
                .and_then(|u| u.get("fingerprint"))
                .and_then(|s| s.as_str())
                .map(|s| s.to_string());
            let reality_obj = tls_obj.and_then(|t| t.get("reality"));
            let reality_pk = reality_obj
                .and_then(|r| r.get("public_key"))
                .and_then(|s| s.as_str())
                .map(|s| s.to_string());
            let reality_sid = reality_obj
                .and_then(|r| r.get("short_id"))
                .and_then(|s| s.as_str())
                .map(|s| s.to_string());
            let tr = ob.get("transport");
            let raw_net = tr
                .and_then(|t| t.get("type"))
                .and_then(|s| s.as_str())
                .map(|s| s.to_ascii_lowercase());
            let is_httpupgrade = raw_net.as_deref() == Some("httpupgrade");
            let network = if is_httpupgrade {
                Some("ws".to_string())
            } else {
                raw_net
            };
            let ws_path = tr
                .and_then(|t| t.get("path"))
                .and_then(|s| s.as_str())
                .map(|s| s.to_string());
            let ws_host = tr
                .and_then(|t| t.get("host").and_then(|s| s.as_str()))
                .or_else(|| {
                    tr.and_then(|t| t.get("headers"))
                        .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                        .and_then(|s| s.as_str())
                })
                .map(|s| s.to_string());
            let ws_max_ed = tr
                .and_then(|t| t.get("max_early_data"))
                .and_then(|v| v.as_u64())
                .map(|n| n as u32);
            let ws_ed_hdr = tr
                .and_then(|t| t.get("early_data_header_name"))
                .and_then(|s| s.as_str())
                .map(|s| s.to_string());
            let grpc_svc = tr
                .and_then(|t| t.get("service_name"))
                .and_then(|s| s.as_str())
                .map(|s| s.to_string());
            let obfs_obj = ob.get("obfs");
            let obfs = obfs_obj
                .and_then(|o| o.get("type"))
                .and_then(|s| s.as_str())
                .map(|s| s.to_string());
            let obfs_pw = obfs_obj
                .and_then(|o| o.get("password"))
                .and_then(|s| s.as_str())
                .map(|s| s.to_string());

            bundle.nodes.push(Node {
                name,
                kind: kind.to_string(),
                server,
                port,
                uuid: ob
                    .get("uuid")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                password: ob
                    .get("password")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                username: ob
                    .get("username")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                cipher: ob
                    .get("method")
                    .or_else(|| ob.get("security"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                tls: tls_enabled || reality_pk.is_some(),
                sni,
                fingerprint: fp,
                client_fingerprint: utls_fp,
                flow: ob
                    .get("flow")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string()),
                skip_cert_verify_requested: reality_pk.is_none() && skip_req,
                reality_public_key: reality_pk,
                reality_short_id: reality_sid,
                network,
                ws_path,
                ws_host,
                ws_max_early_data: ws_max_ed,
                ws_early_data_header: ws_ed_hdr,
                ws_v2ray_http_upgrade: is_httpupgrade,
                grpc_service_name: grpc_svc,
                obfs,
                obfs_password: obfs_pw,
                up_mbps: ob.get("up_mbps").and_then(|v| v.as_u64()).map(|n| n as u32),
                down_mbps: ob
                    .get("down_mbps")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as u32),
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
            let port = v.get("port").and_then(|x| {
                x.as_u64()
                    .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
            })? as u16;
            let name = v
                .get("ps")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("vmess-{server}:{port}"));
            let net_raw = v
                .get("net")
                .and_then(|x| x.as_str())
                .map(|s| s.to_ascii_lowercase());
            let is_http_type = v
                .get("type")
                .and_then(|x| x.as_str())
                .map(|s| s.eq_ignore_ascii_case("http"))
                .unwrap_or(false);
            let network =
                if is_http_type && (net_raw.is_none() || net_raw.as_deref() == Some("tcp")) {
                    Some("http".to_string())
                } else {
                    net_raw
                };
            let alpn: Vec<String> = v
                .get("alpn")
                .and_then(|x| x.as_str())
                .map(|s| {
                    s.split(',')
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            return Some(Node {
                name,
                kind: "vmess".into(),
                server,
                port,
                uuid: v.get("id").and_then(|x| x.as_str()).map(|s| s.to_string()),
                cipher: v.get("scy").and_then(|x| x.as_str()).map(|s| s.to_string()),
                alter_id: v
                    .get("aid")
                    .and_then(|x| {
                        x.as_u64()
                            .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
                    })
                    .map(|x| x as u16),
                tls: v.get("tls").and_then(|x| x.as_str()) == Some("tls"),
                sni: v
                    .get("sni")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string()),
                client_fingerprint: v
                    .get("fp")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string()),
                alpn,
                network,
                ws_host: v
                    .get("host")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string()),
                ws_path: v
                    .get("path")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string()),
                ..Default::default()
            });
        }

        if let Some(rest) = link.strip_prefix("ss://") {
            let (body, frag) = rest
                .split_once('#')
                .map(|(a, b)| (a, Some(pct_decode(b))))
                .unwrap_or((rest, None));
            let (main_part, query) = body.split_once('?').unwrap_or((body, ""));
            let (method, password, server, port) =
                if let Some((userinfo, hostport)) = main_part.split_once('@') {
                    let dec = try_base64_decode(userinfo)
                        .and_then(|b| String::from_utf8(b).ok())
                        .unwrap_or_else(|| pct_decode(userinfo));
                    let (m, p) = dec.split_once(':')?;
                    let (h, po) = hostport.rsplit_once(':')?;
                    (
                        m.to_string(),
                        p.to_string(),
                        validate_server(h)?,
                        po.parse::<u16>().ok()?,
                    )
                } else {
                    let dec = String::from_utf8(try_base64_decode(main_part)?).ok()?;
                    let (mp, hp) = dec.rsplit_once('@')?;
                    let (m, p) = mp.split_once(':')?;
                    let (h, po) = hp.rsplit_once(':')?;
                    (
                        m.to_string(),
                        p.to_string(),
                        validate_server(h)?,
                        po.parse::<u16>().ok()?,
                    )
                };
            let name = frag
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("ss-{server}:{port}"));
            let mut node = Node {
                name,
                kind: "ss".into(),
                server,
                port,
                cipher: Some(method),
                password: Some(password),
                ..Default::default()
            };
            // Parse SIP002 ?plugin=... (obfs-local / simple-obfs / v2ray-plugin / shadow-tls)
            for pair in query.split('&') {
                if let Some(raw_val) = pair.strip_prefix("plugin=") {
                    let decoded = pct_decode(raw_val);
                    let mut parts = decoded.split(';');
                    let pname = parts.next().unwrap_or("").trim().to_ascii_lowercase();
                    let mut opts: HashMap<String, String> = HashMap::new();
                    for kv in parts {
                        if let Some((k, v)) = kv.split_once('=') {
                            opts.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        } else if !kv.trim().is_empty() {
                            opts.insert(kv.trim().to_ascii_lowercase(), "true".to_string());
                        }
                    }
                    if pname.contains("obfs") {
                        node.plugin = Some("obfs".into());
                        node.plugin_mode = opts.get("obfs").or_else(|| opts.get("mode")).cloned();
                        node.plugin_host =
                            opts.get("obfs-host").or_else(|| opts.get("host")).cloned();
                    } else if pname.contains("v2ray-plugin") {
                        node.plugin = Some("v2ray-plugin".into());
                        node.plugin_mode = opts
                            .get("mode")
                            .cloned()
                            .or_else(|| Some("websocket".into()));
                        node.plugin_host = opts.get("host").cloned();
                        node.plugin_path = opts.get("path").cloned();
                        node.plugin_tls = opts.contains_key("tls");
                    } else if pname.contains("shadow-tls") {
                        node.plugin = Some("shadow-tls".into());
                        node.shadow_tls_host =
                            opts.get("host").or_else(|| opts.get("sni")).cloned();
                        node.shadow_tls_password =
                            opts.get("password").or_else(|| opts.get("passwd")).cloned();
                        node.shadow_tls_version = opts.get("version").and_then(|s| s.parse().ok());
                    }
                }
            }
            return Some(node);
        }

        let u = url::Url::parse(link).ok()?;
        let scheme = u.scheme().to_ascii_lowercase();
        let kind = match scheme.as_str() {
            "trojan" => "trojan",
            "vless" => "vless",
            "hysteria2" | "hy2" => "hysteria2",
            "tuic" => "tuic",
            "anytls" => "anytls",
            "snell" => "snell",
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
                || q.get("security")
                    .map(|s| s == "tls" || s == "reality")
                    .unwrap_or(false),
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
            client_fingerprint: q.get("fp").cloned(),
            flow: q.get("flow").cloned(),
            reality_public_key: q.get("pbk").cloned(),
            reality_short_id: q.get("sid").cloned(),
            alpn: q
                .get("alpn")
                .map(|s| {
                    s.split(',')
                        .map(|p| p.trim().to_string())
                        .filter(|p| !p.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            skip_cert_verify_requested: q
                .get("insecure")
                .or_else(|| q.get("allowinsecure"))
                .map(|v| v == "1" || v == "true")
                .unwrap_or(false),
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
            "hysteria2" => {
                n.password = Some(match pass {
                    Some(p) => format!("{user}:{p}"),
                    None => user,
                });
            }
            "trojan" | "anytls" => n.password = Some(user),
            "snell" => {
                n.password = Some(user);
                n.snell_version = q.get("version").and_then(|s| s.parse().ok());
                n.plugin_mode = q.get("obfs").cloned();
                n.plugin_host = q.get("obfs-host").cloned();
            }
            "socks5" | "http" => {
                if !user.is_empty() {
                    n.username = Some(user);
                }
                n.password = pass;
            }
            _ => {}
        }
        if n.reality_public_key.is_some() {
            n.skip_cert_verify_requested = false;
            n.tls = true;
        }
        Some(n)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_clash_proxy_providers_snell_shadowtls_and_http_h2_opts() {
            let yaml = r#"
proxy-providers:
  airport-a:
    type: http
    url: https://example.com/sub.yaml
    filter: "HK|JP"
proxies:
  - name: snell-v4
    type: snell
    server: 1.2.3.4
    port: 443
    psk: secret-psk
    version: 4
    obfs-opts:
      mode: tls
      host: bing.com
  - name: ss-stls
    type: ss
    server: 1.2.3.5
    port: 443
    cipher: 2022-blake3-aes-128-gcm
    password: AAAAAAAAAAAAAAAAAAAAAA==
    plugin: shadow-tls
    plugin-opts:
      host: www.apple.com
      password: stls-password
      version: 3
  - name: vmess-http
    type: vmess
    server: 1.2.3.6
    port: 80
    uuid: 11111111-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    network: http
    http-opts:
      method: GET
      path:
        - /video
      headers:
        Host:
          - cdn.example.com
  - name: hy2-ports-only
    type: hysteria2
    server: 1.2.3.7
    ports: 20000-20010
    password: pass
    down: 1 Gbps
proxy-groups:
  - name: Proxy
    type: select
    use:
      - airport-a
"#;
            let b = parse_subscription_content(yaml.as_bytes()).unwrap();
            assert_eq!(b.proxy_providers.len(), 1);
            assert_eq!(b.proxy_providers[0].name, "airport-a");
            assert_eq!(b.groups[0].use_providers, vec!["airport-a".to_string()]);

            let snell = b.nodes.iter().find(|n| n.name == "snell-v4").unwrap();
            assert_eq!(snell.kind, "snell");
            assert_eq!(snell.snell_version, Some(4));
            assert_eq!(snell.plugin_mode.as_deref(), Some("tls"));

            let stls = b.nodes.iter().find(|n| n.name == "ss-stls").unwrap();
            assert_eq!(stls.shadow_tls_host.as_deref(), Some("www.apple.com"));
            assert_eq!(stls.shadow_tls_password.as_deref(), Some("stls-password"));
            assert_eq!(stls.shadow_tls_version, Some(3));

            let vh = b.nodes.iter().find(|n| n.name == "vmess-http").unwrap();
            assert_eq!(vh.http_method.as_deref(), Some("GET"));
            assert_eq!(vh.ws_path.as_deref(), Some("/video"));
            assert_eq!(vh.ws_host.as_deref(), Some("cdn.example.com"));

            let hy2 = b.nodes.iter().find(|n| n.name == "hy2-ports-only").unwrap();
            assert!((20000..=20010).contains(&hy2.port));
            assert_eq!(hy2.down_mbps, Some(1000));
        }

        #[test]
        fn parses_ss_sip002_plugin_and_snell_share_links() {
            let links = "ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:443?plugin=shadow-tls%3Bhost%3Dwww.bing.com%3Bpassword%3Dpw123%3Bversion%3D3#ss-stls-link\nsnell://mypsk@5.6.7.8:8443?version=4&obfs=http&obfs-host=bing.com#snell-link";
            let b = parse_subscription_content(links.as_bytes()).unwrap();
            assert_eq!(b.nodes.len(), 2);
            assert_eq!(b.nodes[0].shadow_tls_host.as_deref(), Some("www.bing.com"));
            assert_eq!(b.nodes[0].shadow_tls_password.as_deref(), Some("pw123"));
            assert_eq!(b.nodes[0].shadow_tls_version, Some(3));
            assert_eq!(b.nodes[1].kind, "snell");
            assert_eq!(b.nodes[1].snell_version, Some(4));
            assert_eq!(b.nodes[1].plugin_mode.as_deref(), Some("http"));
        }
    }
}

#[cfg(test)]
pub fn test_cli(dir: PathBuf) -> CliArgs {
    let addr = || {
        static PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(31000);
        loop {
            let addr = SocketAddr::from(([127, 0, 0, 1], PORT.fetch_add(1, Ordering::Relaxed)));
            if std::net::TcpListener::bind(addr).is_ok() && std::net::UdpSocket::bind(addr).is_ok()
            {
                return addr;
            }
        }
    };
    CliArgs {
        dns_addr: addr(),
        redir_addr: addr(),
        web_addr: addr(),
        lan_ip: "127.0.0.1".parse().unwrap(),
        upstream_dns: "127.0.0.1:53".parse().unwrap(),
        data_dir: dir.clone(),
        assets_dir: dir,
        lan_bridge: String::new(),
    }
}

#[cfg(test)]
mod migration {
    use super::*;
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UdpSocket},
        time::timeout,
    };

    #[tokio::test]
    async fn four_groups_share_four_probe_slots() {
        use rillroute_core::{
            groups::ProxyManager,
            netutil::TargetAddr,
            outbound::{DialFuture, Outbound},
        };
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        #[derive(Default)]
        struct Probe {
            active: AtomicUsize,
            peak: AtomicUsize,
            calls: AtomicUsize,
        }
        impl Outbound for Probe {
            fn name(&self) -> &str {
                "probe"
            }
            fn kind(&self) -> &str {
                "socks5"
            }
            fn dial_tcp<'a>(&'a self, _: &'a TargetAddr) -> DialFuture<'a> {
                Box::pin(async move {
                    self.calls.fetch_add(1, SeqCst);
                    self.peak
                        .fetch_max(self.active.fetch_add(1, SeqCst) + 1, SeqCst);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    self.active.fetch_sub(1, SeqCst);
                    Err(io::ErrorKind::ConnectionRefused.into())
                })
            }
        }
        let mut cfg = Config::default();
        let nodes = (0..4)
            .map(|n| rillroute_core::config::Node {
                name: format!("n{n}"),
                kind: "socks5".into(),
                server: "node.example".into(),
                port: 443,
                ..Default::default()
            })
            .collect::<Vec<_>>();
        for name in ["a", "b", "c", "d"] {
            cfg.groups.push(core_group(&config::ProxyGroupConfig {
                name: name.into(),
                url: "http://1.1.1.1/".into(),
                proxies: nodes.iter().map(|n| n.name.clone()).collect(),
                ..Default::default()
            }));
        }
        cfg.sources
            .push(rillroute_core::config::SubscriptionSource {
                id: "s".into(),
                nodes,
                ..Default::default()
            });
        let mut pm = ProxyManager::build(&cfg, "127.0.0.1:53".parse().unwrap()).unwrap();
        let probe = Arc::new(Probe::default());
        for name in &pm.groups["a"].members {
            pm.outbounds.insert(name.clone(), probe.clone());
        }
        let check = |g| pm.health_check_group(g, "http://1.1.1.1/");
        tokio::try_join!(check("a"), check("b"), check("c"), check("d")).unwrap();
        assert_eq!(probe.calls.load(SeqCst), 16);
        assert_eq!(probe.peak.load(SeqCst), 4);
        assert_eq!(probe.active.load(SeqCst), 0);
    }
    #[tokio::test]
    async fn isolated_policy_bootstraps_once_and_blocks_private_node() {
        use rillroute_core::netutil::TargetAddr;
        fn answer(mut b: Vec<u8>, label: &str) -> Vec<u8> {
            assert_eq!(&b[13..13 + label.len()], label.as_bytes());
            b[2] |= 128;
            b[7] = 1;
            b.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 127, 0, 0, 1]);
            b
        }
        let dir = Temp::new();
        let boot = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cli = dir.cli();
        cli.upstream_dns = boot.local_addr().unwrap();
        let state = AppState::init(cli).await.unwrap();
        let mut cfg = AppConfig::default();
        for (id, spec) in [
            (
                "first",
                format!(
                    "tcp://resolver.example:{}",
                    resolver.local_addr().unwrap().port()
                ),
            ),
            ("second", "[udp://127.0.0.1:1]".into()),
        ] {
            let content=format!("dns:\n  nameserver-policy:\n    '+.example': {spec}\nproxies:\n  - {{name: same, type: socks5, server: node.example, port: 443}}");
            let mut bundle = sub::parse_subscription_content(content.as_bytes()).unwrap();
            bundle.nodes[0].family = Some("ipv4_only".into());
            cfg.sources.push(config::SubscriptionSource {
                id: id.into(),
                enabled: true,
                nameserver_policy: bundle.nameserver_policy,
                nodes: bundle.nodes,
                ..Default::default()
            });
        }
        state.apply_config(cfg, true).await.unwrap();
        let saved = AppConfig::load_from(&state.config_path).unwrap();
        assert_ne!(
            saved.sources[0].nameserver_policy,
            saved.sources[1].nameserver_policy
        );
        assert!(saved.dns.nameserver_policy.is_empty());
        let pm = state.engine.proxies();
        let ob = pm.resolve(pm.node_key("first", "same"), "").0;
        let endpoint = async {
            let mut buf = [0; 512];
            let (n, peer) = boot.recv_from(&mut buf).await.unwrap();
            boot.send_to(&answer(buf[..n].to_vec(), "resolver"), peer)
                .await
                .unwrap();
            let (mut s, _) = resolver.accept().await.unwrap();
            let mut q = vec![0; s.read_u16().await.unwrap() as usize];
            s.read_exact(&mut q).await.unwrap();
            let a = answer(q, "node");
            s.write_u16(a.len() as u16).await.unwrap();
            s.write_all(&a).await.unwrap();
        };
        let target = TargetAddr::Domain("target.example".into(), 443);
        let (_, result) = timeout(Duration::from_secs(3), async {
            tokio::join!(endpoint, ob.dial_tcp(&target))
        })
        .await
        .unwrap();
        assert_eq!(
            result.err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(boot.try_recv_from(&mut [0; 512]).is_err());
        state.engine.shutdown().await;
    }
    #[tokio::test]
    async fn listeners_and_classical_cn() {
        let dir = Temp::new();
        let state = AppState::init(dir.cli()).await.unwrap();
        let p = RuleProviderConfig {
            name: "cn".into(),
            url: "https://rules.example/cn".into(),
            behavior: "classical".into(),
            interval_hours: 24,
            count: 0,
            updated_at: 0,
        };
        state.runtime.cache.store(&p, "GEOIP,CN").unwrap();
        let mut cfg = AppConfig {
            enabled: true,
            ..Default::default()
        };
        cfg.rules.providers.push(p);
        cfg.rules.custom_rules.push(CustomRule {
            kind: "RULE-SET".into(),
            value: "cn".into(),
            target: "REJECT".into(),
            no_resolve: false,
        });
        state.apply_config(cfg, false).await.unwrap();
        let r = state.rules();
        for (ip, cn) in [("223.5.5.5", true), ("111.87.1.1", false)] {
            assert_eq!(
                r.evaluate("", Some(ip.parse().unwrap()), 443, None, None)
                    .target
                    == "REJECT",
                cn
            );
        }
        let (status, health) = state.health().await;
        assert_eq!(status, 200, "{health}");
        assert_eq!(health["dns_tcp"], true);
        assert_eq!(health["dns_udp"], true);
        assert_eq!(state.engine.dns_stats().fake_pool_len, 0);
        state.engine.shutdown().await;
    }
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("zteclash-test-{}", rand::random::<u64>()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn cli(&self) -> CliArgs {
            test_cli(self.0.clone())
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn legacy_sources_and_atomic_failure() {
        let dir = Temp::new();
        let path = dir.0.join("config.json");
        let fixture = json!({"active_source_id":"first","sources":[
{"id":"first","title":"local","nodes":[{"name":"first","type":"http","server":"proxy.example","port":443}]},
{"id":"second","title":"off","enabled":false,"nodes":[{"name":"old","type":"snell","server":"old.example","port":443,"snell_version":4,"shadow_tls_version":3,"ws_max_early_data":512}]}],
"groups":[{"name":"PROXY","type":"select","proxies":["first"],"managed_active_sub":true,"use_providers":["test"]}]});
        fs::write(&path, fixture.to_string()).unwrap();
        let state = AppState::init(dir.cli()).await.unwrap();
        assert_eq!(state.engine.config().sources.len(), 1);
        let mut cfg = state.config.read().unwrap().clone();
        assert_eq!(cfg.active_source_id.as_deref(), Some("first"));
        assert!(cfg.groups[0].managed_active_sub);
        cfg.enabled = true;
        state.apply_config(cfg.clone(), true).await.unwrap();
        let raw = fs::read(&path).unwrap();
        let saved: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        for k in ["snell_version", "shadow_tls_version", "ws_max_early_data"] {
            assert_eq!(
                saved["sources"][1]["nodes"][0][k],
                fixture["sources"][1]["nodes"][0][k]
            );
        }
        assert_eq!(saved["groups"][0]["use_providers"], json!(["test"]));
        let old = state.engine.proxies();
        cfg.sources[1].enabled = true;
        assert!(state
            .apply_config(cfg.clone(), true)
            .await
            .unwrap_err()
            .contains("Snell"));
        cfg.sources[1].nodes[0].kind = "ss".into();
        assert!(state
            .apply_config(cfg.clone(), true)
            .await
            .unwrap_err()
            .contains("ShadowTLS"));
        cfg.sources[1].enabled = false;
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.mixed.enabled = true;
        cfg.mixed.port = busy.local_addr().unwrap().port();
        assert!(state.apply_config(cfg, true).await.is_err());
        assert!(Arc::ptr_eq(&old, &state.engine.proxies()));
        assert_eq!(fs::read(&path).unwrap(), raw);
        fs::write(&path, b"{").unwrap();
        assert!(state.reload_from_disk().await.is_err());
        assert!(AppState::init(dir.cli()).await.is_err());
        assert!(state.engine.config().enabled);
        assert!(state.engine.healthy().await);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(state
            .apply_config(AppConfig::default(), true)
            .await
            .is_err());
        assert!(state.engine.config().enabled);
        assert!(state.config.read().unwrap().enabled);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
        state.engine.shutdown().await;
    }

    #[tokio::test]
    async fn provider_cache_survives_restart_and_rejects_oversize() {
        let dir = Temp::new();
        let cache = Cache(dir.0.join("providers"));
        let mut p = RuleProviderConfig {
            name: "../../sample".into(),
            url: "https://rules.example/a".into(),
            behavior: "domain".into(),
            count: 0,
            interval_hours: 24,
            updated_at: 0,
        };
        cache.store(&p, "+.sample.example.org").unwrap();
        assert_eq!(cache.path(&p).parent(), Some(cache.0.as_path()));
        assert_eq!(&*cache.load(&mut p).unwrap(), "+.sample.example.org");
        let mut cfg = AppConfig {
            enabled: true,
            ..Default::default()
        };
        cfg.rules.custom_rules.push(CustomRule {
            kind: "RULE-SET".into(),
            value: p.name.clone(),
            target: "REJECT".into(),
            no_resolve: false,
        });
        cfg.rules.providers.push(p.clone());
        let path = dir.0.join("config.json");
        cfg.stage(&path).unwrap().commit(&path).unwrap();
        let state = AppState::init(dir.cli()).await.unwrap();
        assert_eq!(
            state
                .rules()
                .evaluate("a.sample.example.org", None, 443, None, None)
                .target,
            "REJECT"
        );
        assert_eq!(state.config.read().unwrap().rules.providers[0].count, 1);
        state.engine.shutdown().await;
        let large = "x".repeat(2097153);
        assert!(cache.store(&p, &large).is_err());
        fs::write(cache.path(&p), large).unwrap();
        assert!(cache.load(&mut p).is_none());
        p.name = "old".into();
        fs::write(cache.0.join("old.txt"), "old.example").unwrap();
        assert!(cache.load(&mut p).is_some());
    }

    #[tokio::test]
    async fn community_and_exact_ip_policy() {
        let dir = Temp::new();
        let state = AppState::init(dir.cli()).await.unwrap();
        let mut cfg = AppConfig {
            enabled: true,
            ..Default::default()
        };
        state.apply_config(cfg.clone(), false).await.unwrap();
        let rules = state.rules();
        for name in [
            "gemini.google.com",
            "aistudio.google.com",
            "claude.ai",
            "claude.com",
            "grok.com",
            "x.ai",
            "perplexity.ai",
            "api.githubcopilot.com",
            "www.youtube.com",
            "discord.com",
            "x.com",
            "t.me",
            "github.com",
            "ghcr.io",
            "huggingface.co",
        ] {
            assert!(
                rules.evaluate(name, None, 443, None, None).is_proxy,
                "{name}"
            );
        }
        for name in [
            "www.baidu.com",
            "qq.com",
            "www.bilibili.com",
            "www.taobao.com",
            "www.jd.com",
            "miwifi.com",
            "tplogin.cn",
            "nas.localdomain",
            "unlisted-demo.example.org",
        ] {
            assert!(
                !rules.evaluate(name, None, 443, None, None).is_proxy,
                "{name}"
            );
        }
        let tg = Some("149.154.167.51".parse().unwrap());
        assert!(rules.evaluate("", tg, 443, None, None).is_proxy);
        cfg.rules.proxy_telegram_ip = false;
        state.apply_config(cfg.clone(), false).await.unwrap();
        assert!(!state.rules().evaluate("", tg, 443, None, None).is_proxy);
        cfg.rules.preset = RulePreset::BypassCn;
        state.apply_config(cfg.clone(), false).await.unwrap();
        let rules = state.rules();
        for ip in [
            "223.5.5.5",
            "114.114.114.114",
            "180.76.76.76",
            "2400:3200::1",
            "192.168.5.1",
        ] {
            assert!(
                !rules
                    .evaluate("", Some(ip.parse().unwrap()), 443, None, None)
                    .is_proxy,
                "{ip}"
            );
        }
        for ip in [
            "1.1.1.1",
            "8.8.8.8",
            "111.87.1.1",
            "14.1.1.1",
            "2606:4700:4700::1111",
        ] {
            assert!(
                rules
                    .evaluate("", Some(ip.parse().unwrap()), 443, None, None)
                    .is_proxy,
                "{ip}"
            );
        }
        cfg.rules.preset = RulePreset::Global;
        cfg.rules.extra_proxy.push("=api.zteplus.org".into());
        state.apply_config(cfg, false).await.unwrap();
        assert_eq!(
            state
                .rules()
                .evaluate("api.zteplus.org", None, 443, None, None)
                .target,
            "DIRECT"
        );
        let rules = state.rules();
        assert!(
            rules
                .evaluate("", Some("223.5.5.5".parse().unwrap()), 443, None, None)
                .is_proxy
        );
        assert!(
            !rules
                .evaluate("", Some("192.168.1.1".parse().unwrap()), 443, None, None)
                .is_proxy
        );
        state.engine.shutdown().await;
    }

    async fn open_socks(addr: SocketAddr, name: &str, port: u16) -> TcpStream {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(&[5, 1, 0]).await.unwrap();
        let mut hello = [0; 2];
        tcp.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello, [5, 0]);
        let mut req = vec![5, 1, 0, 3, name.len() as u8];
        req.extend(name.as_bytes());
        req.extend(port.to_be_bytes());
        tcp.write_all(&req).await.unwrap();
        tcp
    }

    // Hold both dials at a local resolver. No upstream route or public service is needed.
    #[tokio::test]
    async fn switch_cancels_only_changed_dial() {
        let dir = Temp::new();
        let mut cli = dir.cli();
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.upstream_dns = dns.local_addr().unwrap();
        let addr = dir.cli().web_addr;
        let state = AppState::init(cli).await.unwrap();
        let mut cfg = AppConfig {
            enabled: true,
            ..Default::default()
        };
        cfg.mixed.enabled = true;
        cfg.mixed.use_rules = true;
        cfg.mixed.port = addr.port();
        cfg.groups = vec![config::ProxyGroupConfig {
            name: "PROXY".into(),
            proxies: vec!["DIRECT".into(), "REJECT".into()],
            selected: Some("DIRECT".into()),
            ..Default::default()
        }];
        cfg.rules.extra_proxy = vec!["switch.example.org".into()];
        cfg.rules.extra_direct = vec!["keep.example.org".into()];
        state.apply_config(cfg.clone(), true).await.unwrap();
        let mut buf = [0; 512];
        let mut changing = open_socks(addr, "switch.example.org", 443).await;
        timeout(Duration::from_secs(1), dns.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let mut stable = open_socks(addr, "keep.example.org", 443).await;
        timeout(Duration::from_secs(1), dns.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        cfg.groups[0].selected = Some("REJECT".into());
        state.apply_config(cfg, true).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(1), changing.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(timeout(Duration::from_millis(50), stable.read(&mut buf))
            .await
            .is_err());
        assert_eq!(state.engine.telemetry().disconnect_all(), 1);
        assert_eq!(
            timeout(Duration::from_secs(1), stable.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        state.engine.shutdown().await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "CI runs in an isolated namespace with 11.0.0.1/32 assigned to lo"]
    async fn established_streams_survive_selective_reload() {
        timeout(Duration::from_secs(10), async {
            let dir = Temp::new();
            let state = AppState::init(dir.cli()).await.unwrap();
            let mut cfg = AppConfig {
                enabled: true,
                ..Default::default()
            };
            let addr = dir.cli().web_addr;
            cfg.mixed.enabled = true;
            cfg.mixed.use_rules = true;
            cfg.mixed.port = addr.port();
            cfg.groups = vec![config::ProxyGroupConfig {
                name: "PROXY".into(),
                proxies: vec!["DIRECT".into(), "REJECT".into()],
                selected: Some("DIRECT".into()),
                ..Default::default()
            }];
            let mut streams = Vec::new();
            let mut servers = Vec::new();
            for target in ["PROXY", "DIRECT"] {
                let listener = tokio::net::TcpListener::bind("11.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                cfg.rules.custom_rules.push(CustomRule {
                    kind: "DST-PORT".into(),
                    value: port.to_string(),
                    target: target.into(),
                    no_resolve: false,
                });
                servers.push(listener);
            }
            state.apply_config(cfg.clone(), true).await.unwrap();
            for listener in &servers {
                let mut stream =
                    open_socks(addr, "11.0.0.1", listener.local_addr().unwrap().port()).await;
                let (mut echo, _) = listener.accept().await.unwrap();
                let mut response = [0; 10];
                stream.read_exact(&mut response).await.unwrap();
                assert_eq!(response[1], 0);
                stream.write_all(b"x").await.unwrap();
                assert_eq!(echo.read_u8().await.unwrap(), b'x');
                streams.push((stream, echo));
            }
            let flows = state.engine.telemetry().snapshot_flows();
            assert_eq!(flows.len(), 2);
            cfg.groups[0].selected = Some("REJECT".into());
            state.apply_config(cfg, true).await.unwrap();
            assert_eq!(streams[0].0.read(&mut [0; 1]).await.unwrap(), 0);
            streams[1].1.write_all(b"y").await.unwrap();
            assert_eq!(streams[1].0.read_u8().await.unwrap(), b'y');
            let remaining = state.engine.telemetry().snapshot_flows();
            assert_eq!(remaining.len(), 1);
            assert!(flows.iter().any(|f| f.id == remaining[0].id));
            assert!(state.engine.telemetry().disconnect_flow(remaining[0].id));
            assert_eq!(streams[1].0.read(&mut [0; 1]).await.unwrap(), 0);
            state.engine.shutdown().await;
        })
        .await
        .unwrap();
    }
}
