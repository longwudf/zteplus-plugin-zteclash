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
    probe_epoch: tokio::sync::watch::Sender<()>,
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
            probe_epoch: tokio::sync::watch::channel(()).0,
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
        let next_rules = Arc::new(RuleEngine::compile(&next, provs));
        let previous = self.proxies.read().unwrap().clone();
        let next_proxies = Arc::new(ProxyManager::build(&next, self.upstream_dns));
        next_proxies.inherit_runtime(&previous);

        self.dns.update(next.dns.clone(), next_rules.clone());
        *self.rules.write().unwrap() = next_rules;
        *self.proxies.write().unwrap() = next_proxies;
        self.probe_epoch.send_replace(());
        self.telemetry.set_enabled(next.enabled);
        *self.config.write().unwrap() = next;
        self.recheck_after(Some(&previous));
        self.serial.fetch_add(1, Ordering::Relaxed);
        self.sync_mixed_listener();
        Ok(())
    }

    pub fn recheck_routes(&self) {
        self.recheck_after(None);
    }

    fn recheck_after(&self, previous: Option<&ProxyManager>) {
        let count = self.telemetry.recheck_routes(
            &self.rules.read().unwrap(),
            &self.proxies.read().unwrap(),
            previous,
            &self.config.read().unwrap().mixed,
        );
        if count > 0 {
            self.telemetry.log("切换", "连接", &format!("出口已改变，断开 {count} 条旧连接"));
        }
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
        if let Some((running_port, ref stop)) = *guard {
            if running_port == mixed.port && !stop.is_closed() {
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

    pub async fn check_group(&self, name: &str) -> Result<HashMap<String, i64>, String> {
        let mut epoch = self.probe_epoch.subscribe();
        let pm = self.proxies.read().unwrap().clone();
        let url = self.config.read().unwrap().test_url.clone();
        let g = pm.groups.get(name).ok_or("未找到策略组")?;
        let before = g.current.read().unwrap().clone();
        let results = tokio::select! {
            biased;
            _ = epoch.changed() => return Err("配置已更新，已取消旧测速".into()),
            result = pm.health_check_group(name, &url) => result?,
        };
        let after = g.current.read().unwrap().clone();
        if before != after && matches!(g.config.kind, crate::config::GroupKind::UrlTest | crate::config::GroupKind::Fallback) {
            self.recheck_routes();
            self.telemetry.log("切换", "自动选优", &format!(
                "{name} · {before} → {after}（{} ms）", results.get(&after).copied().unwrap_or(-1)
            ));
        } else if !results.is_empty() && results.values().all(|ms| *ms < 0) {
            self.telemetry.log("警告", "策略组测速", &format!("{name} 全部失败，保留当前出口并等待下次检测"));
        }
        self.serial.fetch_add(1, Ordering::Relaxed);
        Ok(results)
    }

    pub fn schedule_checks(self: &Arc<Self>) {
        let cfg = self.config.read().unwrap();
        if !cfg.enabled {
            return;
        }
        let pm = self.proxies.read().unwrap();
        for name in pm.due_groups(cfg.active_target()) {
            let state = self.clone();
            tokio::spawn(async move {
                let _ = state.check_group(&name).await;
            });
        }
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
            let (ob, _) = self.proxies.read().unwrap().resolve(&cfg.default_group, "");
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
            expand_proxy_providers(&mut bundle, &opts, &github, self.upstream_dns, via).await;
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
        src.nodes = nodes;
        src.usage = usage;
        src.updated_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.apply_config(cfg, true)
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

        // Independent of host reporting, subscription downloads and panel polling.
        let scheduler = self.clone();
        tokio::spawn(async move {
            let mut timer = tokio::time::interval(Duration::from_secs(1));
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                timer.tick().await;
                scheduler.schedule_checks();
            }
        });

        // 2. 30-second ZTEPlus Host API summary reporter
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

                // Periodic subscription auto-update (check every 10 minutes = 20 ticks)
                if tick_count % 20 == 0 {
                    let now_ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    for (id, title) in st2.refresh_jobs(Some(now_ts)) {
                        match st2.refresh_source(&id, true).await {
                            Ok(()) => st2.telemetry.log("切换", "定时更新", &format!("{title} 更新成功")),
                            Err(_) => st2.telemetry.log("警告", "定时更新", &format!("{title} 更新失败，保留旧配置")),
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
