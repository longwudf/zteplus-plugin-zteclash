use crate::config::AppConfig;
use crate::dns::DnsServerState;
use crate::groups::ProxyManager;
use crate::netutil::{read_mem_total_kib, ArpCache};
use crate::rules::{parse_rule_provider, RuleEngine, RuleProviderData};
use crate::sub::ParsedBundle;
use crate::telemetry::Telemetry;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, Semaphore};

pub struct DraftImport {
    pub ticket: String,
    pub url: String,
    pub title: String,
    pub options: crate::config::DownloadOptions,
    pub bundle: ParsedBundle,
    pub expires: Instant,
}

pub struct AppState {
    pub lan_ip: IpAddr,
    pub upstream_dns: SocketAddr,
    pub data_dir: PathBuf,
    pub config_path: PathBuf,
    pub assets_dir: PathBuf,
    pub profile_name: String,
    pub slot_capacity: usize,
    pub slots: Arc<Semaphore>,
    pub serial: AtomicI64,
    pub config: RwLock<AppConfig>,
    pub rules: RwLock<Arc<RuleEngine>>,
    pub proxies: RwLock<Arc<ProxyManager>>,
    pub providers_data: RwLock<HashMap<String, RuleProviderData>>,
    pub dns: Arc<DnsServerState>,
    pub telemetry: Arc<Telemetry>,
    pub arp: Arc<ArpCache>,
    pub draft: Mutex<Option<DraftImport>>,
    mixed_stop: Mutex<Option<(u16, oneshot::Sender<()>)>>,
}

impl AppState {
    pub fn init(
        lan_ip: IpAddr,
        upstream_dns: SocketAddr,
        data_dir: PathBuf,
        assets_dir: PathBuf,
        bridge: String,
    ) -> Arc<Self> {
        let config_path = data_dir.join("config.json");
        let mut cfg = AppConfig::load_from(&config_path).unwrap_or_default();
        cfg.ensure_default_groups();

        let mem_kib = read_mem_total_kib();
        let (profile_name, slot_capacity) = if mem_kib == 0 {
            ("标准".to_string(), 160)
        } else if mem_kib < 360 * 1024 {
            ("轻量".to_string(), 64)
        } else if mem_kib < 768 * 1024 {
            ("标准".to_string(), 160)
        } else {
            ("增强".to_string(), 256)
        };

        let providers_data = load_cached_providers(&data_dir, &cfg);
        let rule_engine = Arc::new(RuleEngine::compile(&cfg, providers_data.clone()));
        let proxy_mgr = Arc::new(ProxyManager::build(&cfg, upstream_dns));
        let dns = Arc::new(DnsServerState::new(
            upstream_dns,
            cfg.dns.clone(),
            rule_engine.clone(),
        ));
        let telemetry = Arc::new(Telemetry::new(cfg.enabled));
        telemetry.log("信息", "启动", "ZTEClash 引擎初始化完成");

        let state = Arc::new(Self {
            lan_ip,
            upstream_dns,
            data_dir,
            config_path,
            assets_dir,
            profile_name,
            slot_capacity,
            slots: Arc::new(Semaphore::new(slot_capacity)),
            serial: AtomicI64::new(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(1),
            ),
            config: RwLock::new(cfg.clone()),
            rules: RwLock::new(rule_engine),
            proxies: RwLock::new(proxy_mgr),
            providers_data: RwLock::new(providers_data),
            dns,
            telemetry,
            arp: Arc::new(ArpCache::new(bridge)),
            draft: Mutex::new(None),
            mixed_stop: Mutex::new(None),
        });

        state.sync_mixed_listener();
        state
    }

    pub fn apply_config(self: &Arc<Self>, mut next: AppConfig, save: bool) -> Result<(), String> {
        next.ensure_default_groups();
        if save {
            next.save_to(&self.config_path)?;
        }
        let provs = self.providers_data.read().unwrap().clone();
        if next.urltest_tolerance > 0 || next.urltest_interval > 0 {
            for g in &mut next.groups {
                if next.urltest_tolerance > 0 {
                    g.tolerance = next.urltest_tolerance;
                }
                if next.urltest_interval > 0 {
                    g.interval = next.urltest_interval;
                }
            }
        }
        let next_rules = Arc::new(RuleEngine::compile(&next, provs));
        let prev_lats = self.proxies.read().unwrap().get_latencies();
        let next_proxies = Arc::new(ProxyManager::build(&next, self.upstream_dns));
        for (k, v) in prev_lats {
            next_proxies.record_latency(&k, v);
        }

        self.dns.update(next.dns.clone(), next_rules.clone());
        *self.rules.write().unwrap() = next_rules;
        *self.proxies.write().unwrap() = next_proxies;
        self.telemetry.set_enabled(next.enabled);
        *self.config.write().unwrap() = next;
        self.serial.fetch_add(1, Ordering::Relaxed);
        self.sync_mixed_listener();
        Ok(())
    }

    pub fn sync_mixed_listener(self: &Arc<Self>) {
        let mixed = self.config.read().unwrap().mixed.clone();
        let mut guard = self.mixed_stop.lock().unwrap();
        if !mixed.enabled {
            if let Some((_, tx)) = guard.take() {
                let _ = tx.send(());
            }
            return;
        }
        if let Some((running_port, _)) = *guard {
            if running_port == mixed.port {
                return;
            }
            if let Some((_, tx)) = guard.take() {
                let _ = tx.send(());
            }
        }
        let (tx, rx) = oneshot::channel();
        let addr = SocketAddr::new(self.lan_ip, mixed.port);
        let st = self.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::inbound::run_mixed_server(addr, st.clone(), rx).await {
                st.telemetry
                    .log("警告", "混合代理", &format!("监听 {} 失败: {e}", addr));
            }
        });
        *guard = Some((mixed.port, tx));
    }

    pub fn reload_from_disk(self: &Arc<Self>) {
        match AppConfig::load_from(&self.config_path) {
            Ok(cfg) => {
                if self.apply_config(cfg, false).is_ok() {
                    self.telemetry.log("切换", "热重载", "已收到 SIGHUP 并重载配置");
                }
            }
            Err(e) => {
                self.telemetry
                    .log("错误", "热重载", &format!("重载配置失败: {e}"));
            }
        }
    }

    pub async fn refresh_rule_provider(self: &Arc<Self>, name: &str) -> Result<usize, String> {
        let (url, behavior, opts) = {
            let cfg = self.config.read().unwrap();
            let p = cfg
                .rules
                .providers
                .iter()
                .find(|x| x.name == name)
                .ok_or_else(|| format!("未找到规则集: {name}"))?;
            let eff_url = crate::sub::apply_github_proxy(&p.url, &cfg.github_proxy);
            (
                eff_url,
                p.behavior.clone(),
                crate::config::DownloadOptions {
                    follow_https: true,
                    user_agent: cfg.global_ua.clone(),
                    ..Default::default()
                },
            )
        };
        let (raw, _) = crate::sub::fetch_https(&url, &opts, self.upstream_dns, None).await?;
        let text = String::from_utf8_lossy(&raw).to_string();
        let parsed = parse_rule_provider(&behavior, &text);
        let count = parsed.entry_count();

        // Persist provider cache in runtime/data dir
        let pdir = self.data_dir.join("providers");
        let _ = std::fs::create_dir_all(&pdir);
        let safe_name: String = name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        let _ = std::fs::write(pdir.join(format!("{safe_name}.txt")), text.as_bytes());

        self.providers_data
            .write()
            .unwrap()
            .insert(name.to_string(), parsed);

        let mut cfg = self.config.read().unwrap().clone();
        if let Some(p) = cfg.rules.providers.iter_mut().find(|x| x.name == name) {
            p.count = count;
            p.updated_at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
        }
        self.apply_config(cfg, true)?;
        Ok(count)
    }

    pub fn start_background_tasks(self: &Arc<Self>) {
        // 1. 2-second telemetry ticker (speed chart + idle connection reaper)
        let st1 = self.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(2));
            loop {
                iv.tick().await;
                st1.telemetry.sample_tick();
            }
        });

        // 2. 30-second ZTEPlus Host API summary reporter & periodic group health check
        let st2 = self.clone();
        tokio::spawn(async move {
            let mut tick_count: u64 = 0;
            let mut iv = tokio::time::interval(Duration::from_secs(30));
            loop {
                iv.tick().await;
                tick_count += 1;

                // Report sanitized concise status to ZTEPlus plugin card & MCP
                let (enabled, mode, default_grp, active_exit) = {
                    let cfg = st2.config.read().unwrap();
                    let pm = st2.proxies.read().unwrap();
                    let (ob, _) = pm.resolve(cfg.active_target(), "");
                    (
                        cfg.enabled,
                        cfg.mode.label().to_string(),
                        cfg.default_group.clone(),
                        ob.name().to_string(),
                    )
                };
                let (rss, _) = st2.telemetry.memory_bytes();
                let rss_mb = (rss as f64) / (1024.0 * 1024.0);
                let active = st2.telemetry.active.load(Ordering::Relaxed);
                let state_txt = if enabled {
                    format!("{mode} · {active_exit} · {active} 连接 · {rss_mb:.1} MiB")
                } else {
                    format!("已暂停 · {rss_mb:.1} MiB")
                };
                crate::telemetry::report_host_summary(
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

                // Periodic url-test / fallback health check for non-lazy active groups
                if enabled && tick_count % 2 == 0 {
                    let (test_url, auto_groups) = {
                        let cfg = st2.config.read().unwrap();
                        let now_s = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let pm = st2.proxies.read().unwrap();
                        let list: Vec<String> = pm
                            .snapshots()
                            .into_iter()
                            .filter(|g| {
                                matches!(
                                    g.kind,
                                    crate::config::GroupKind::UrlTest
                                        | crate::config::GroupKind::Fallback
                                ) && !g.lazy
                                    && now_s.saturating_sub(g.last_check) >= g.interval as u64
                            })
                            .map(|g| g.name)
                            .collect();
                        (cfg.test_url.clone(), list)
                    };
                    let pm = st2.proxies.read().unwrap().clone();
                    for gname in auto_groups.into_iter().take(2) {
                        let _ = pm.health_check_group(&gname, &test_url).await;
                    }
                }

                // Periodic subscription auto-update (check every 10 minutes = 20 ticks)
                if tick_count % 20 == 0 {
                    let now_ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let due: Vec<(String, String, crate::config::DownloadOptions)> = {
                        let cfg = st2.config.read().unwrap();
                        cfg.sources
                            .iter()
                            .filter(|s| {
                                !s.url.is_empty()
                                    && s.interval_hours > 0
                                    && now_ts - s.updated_at >= (s.interval_hours as i64) * 3600
                            })
                            .map(|s| (s.id.clone(), s.url.clone(), s.options.clone()))
                            .collect()
                    };
                    for (sid, url, opts) in due {
                        let via = if opts.via_proxy {
                            let cfg = st2.config.read().unwrap();
                            let pm = st2.proxies.read().unwrap();
                            let (ob, _) = pm.resolve(&cfg.default_group, "");
                            if ob.kind() != "direct" { Some(ob) } else { None }
                        } else {
                            None
                        };
                        if let Ok((raw, usage)) = crate::sub::fetch_https(
                            &url,
                            &opts,
                            st2.upstream_dns,
                            via.as_deref(),
                        )
                        .await
                        {
                            if let Ok(bundle) = crate::sub::parse_subscription_content(&raw) {
                                let mut cfg = st2.config.read().unwrap().clone();
                                if let Some(src) = cfg.sources.iter_mut().find(|x| x.id == sid) {
                                    let (mut nodes, _) = crate::sub::filter_nodes_by_regex(
                                        bundle.nodes,
                                        &src.include_filter,
                                        &src.exclude_filter,
                                    );
                                    if !nodes.is_empty() {
                                        for n in &mut nodes {
                                            n.source_id = Some(src.id.clone());
                                        }
                                        src.nodes = nodes;
                                        src.usage = usage;
                                        src.updated_at = now_ts;
                                    }
                                }
                                if st2.apply_config(cfg, true).is_ok() {
                                    st2.telemetry.log("切换", "定时更新", "自动更新订阅成功");
                                }
                            }
                        }
                    }
                }
            }
        });
    }
}

fn load_cached_providers(
    data_dir: &std::path::Path,
    cfg: &AppConfig,
) -> HashMap<String, RuleProviderData> {
    let mut out = HashMap::new();
    let pdir = data_dir.join("providers");
    for p in &cfg.rules.providers {
        let safe_name: String = p
            .name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        if let Ok(text) = std::fs::read_to_string(pdir.join(format!("{safe_name}.txt"))) {
            out.insert(p.name.clone(), parse_rule_provider(&p.behavior, &text));
        }
    }
    out
}
