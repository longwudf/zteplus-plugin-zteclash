use crate::config::{AppConfig, GroupKind, LoadBalanceStrategy, ProxyGroupConfig};
use crate::outbound::{build_outbound, probe_outbound, DialContext, Outbound};
use regex_lite::Regex;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, serde::Serialize)]
pub struct GroupSnapshot {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: GroupKind,
    pub now: String,
    pub all: Vec<String>,
    pub interval: u32,
    pub tolerance: u32,
    pub url: String,
    pub lazy: bool,
    pub strategy: LoadBalanceStrategy,
    pub last_check: u64,
}

pub struct ProxyManager {
    pub outbounds: HashMap<String, Arc<dyn Outbound>>,
    pub groups: HashMap<String, GroupRuntime>,
    pub group_order: Vec<String>,
    pub latencies: Arc<RwLock<HashMap<String, i64>>>, // -1 = failed/timeout, >=0 = ms
}

pub struct GroupRuntime {
    pub config: ProxyGroupConfig,
    pub members: Vec<String>,
    pub current: RwLock<String>,
    pub rr_counter: AtomicUsize,
    pub last_check: RwLock<u64>,
}

impl ProxyManager {
    pub fn build(cfg: &AppConfig, upstream_dns: SocketAddr) -> Self {
        let mut outbounds: HashMap<String, Arc<dyn Outbound>> = HashMap::new();

        // Built-in virtual outbounds
        let direct_node = crate::config::Node {
            name: "DIRECT".into(),
            kind: "direct".into(),
            ..Default::default()
        };
        let reject_node = crate::config::Node {
            name: "REJECT".into(),
            kind: "reject".into(),
            ..Default::default()
        };
        let reject_drop_node = crate::config::Node {
            name: "REJECT-DROP".into(),
            kind: "reject-drop".into(),
            ..Default::default()
        };
        outbounds.insert(
            "DIRECT".into(),
            build_outbound(
                direct_node,
                DialContext {
                    upstream_dns,
                    family: String::new(),
                    pinned_sha256: None,
                    skip_verify: false,
                    relay: None,
                },
            )
            .unwrap(),
        );
        outbounds.insert(
            "REJECT".into(),
            build_outbound(
                reject_node,
                DialContext {
                    upstream_dns,
                    family: String::new(),
                    pinned_sha256: None,
                    skip_verify: false,
                    relay: None,
                },
            )
            .unwrap(),
        );
        outbounds.insert(
            "REJECT-DROP".into(),
            build_outbound(
                reject_drop_node,
                DialContext {
                    upstream_dns,
                    family: String::new(),
                    pinned_sha256: None,
                    skip_verify: false,
                    relay: None,
                },
            )
            .unwrap(),
        );

        // Pass 1: build all non-chained nodes
        let mut chained = Vec::new();
        let mut all_node_names = Vec::new();
        for src in &cfg.sources {
            for node in &src.nodes {
                all_node_names.push(node.name.clone());
                if node.dialer_proxy.is_some() {
                    chained.push((src, node));
                    continue;
                }
                let ctx = DialContext {
                    upstream_dns,
                    family: node
                        .family
                        .clone()
                        .unwrap_or_else(|| src.options.family.clone()),
                    pinned_sha256: cfg.effective_pin(src, node),
                    skip_verify: cfg.skip_verify_active(src, node),
                    relay: None,
                };
                if let Ok(ob) = build_outbound(node.clone(), ctx) {
                    outbounds.insert(node.name.clone(), ob);
                }
            }
        }

        // Pass 2: build dialer-proxy chained nodes (OpenClash relay support!)
        for (src, node) in chained {
            let relay_name = node.dialer_proxy.as_deref().unwrap_or("");
            let relay = outbounds.get(relay_name).cloned();
            let ctx = DialContext {
                upstream_dns,
                family: node
                    .family
                    .clone()
                    .unwrap_or_else(|| src.options.family.clone()),
                pinned_sha256: cfg.effective_pin(src, node),
                skip_verify: cfg.skip_verify_active(src, node),
                relay,
            };
            if let Ok(ob) = build_outbound(node.clone(), ctx) {
                outbounds.insert(node.name.clone(), ob);
            }
        }

        // Build Proxy Groups with dynamic include-all + filter + exclude-filter
        let group_names: HashSet<String> = cfg.groups.iter().map(|g| g.name.clone()).collect();
        let mut groups = HashMap::new();
        let mut group_order = Vec::new();

        for g in &cfg.groups {
            let mut members = Vec::new();
            let mut seen = HashSet::new();
            for m in &g.proxies {
                if (outbounds.contains_key(m) || group_names.contains(m)) && seen.insert(m.clone())
                {
                    members.push(m.clone());
                }
            }
            if g.include_all || (members.is_empty() && g.proxies.is_empty()) {
                let re_inc = g.filter.as_deref().and_then(|p| Regex::new(p).ok());
                let re_exc = g.exclude_filter.as_deref().and_then(|p| Regex::new(p).ok());
                for name in &all_node_names {
                    if !outbounds.contains_key(name) {
                        continue;
                    }
                    if let Some(ref re) = re_inc {
                        if !re.is_match(name) {
                            continue;
                        }
                    }
                    if let Some(ref re) = re_exc {
                        if re.is_match(name) {
                            continue;
                        }
                    }
                    if seen.insert(name.clone()) {
                        members.push(name.clone());
                    }
                }
            }
            if members.is_empty() {
                members.push("DIRECT".into());
            }
            let initial = g
                .selected
                .as_deref()
                .filter(|s| members.iter().any(|m| m == s))
                .map(|s| s.to_string())
                .unwrap_or_else(|| members[0].clone());
            group_order.push(g.name.clone());
            groups.insert(
                g.name.clone(),
                GroupRuntime {
                    config: g.clone(),
                    members,
                    current: RwLock::new(initial),
                    rr_counter: AtomicUsize::new(0),
                    last_check: RwLock::new(0),
                },
            );
        }

        Self {
            outbounds,
            groups,
            group_order,
            latencies: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Resolve a target (group or node name) down to a concrete Outbound + resolution chain.
    pub fn resolve(
        &self,
        target: &str,
        host_hint: &str,
    ) -> (Arc<dyn Outbound>, Vec<String>) {
        let mut chain = Vec::with_capacity(4);
        let mut cur = target.to_string();
        let mut visited = HashSet::new();

        for _ in 0..8 {
            if !visited.insert(cur.clone()) {
                break;
            }
            chain.push(cur.clone());
            if let Some(ob) = self.outbounds.get(&cur) {
                return (ob.clone(), chain);
            }
            if let Some(grp) = self.groups.get(&cur) {
                let next = match grp.config.kind {
                    GroupKind::LoadBalance => self.pick_load_balance(grp, host_hint),
                    _ => grp.current.read().unwrap().clone(),
                };
                cur = next;
                continue;
            }
            break;
        }
        (self.outbounds["DIRECT"].clone(), vec!["DIRECT".into()])
    }

    fn pick_load_balance(&self, grp: &GroupRuntime, host_hint: &str) -> String {
        let lats = self.latencies.read().unwrap();
        let healthy: Vec<&String> = grp
            .members
            .iter()
            .filter(|m| lats.get(*m).copied().unwrap_or(0) >= 0)
            .collect();
        let pool: Vec<&String> = if healthy.is_empty() {
            grp.members.iter().collect()
        } else {
            healthy
        };
        if pool.is_empty() {
            return "DIRECT".into();
        }
        match grp.config.strategy {
            LoadBalanceStrategy::RoundRobin => {
                let idx = grp.rr_counter.fetch_add(1, Ordering::Relaxed) % pool.len();
                pool[idx].clone()
            }
            LoadBalanceStrategy::ConsistentHashing => {
                let key = etld_plus_one(host_hint);
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for b in key.as_bytes() {
                    h ^= *b as u64;
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
                pool[(h as usize) % pool.len()].clone()
            }
        }
    }

    pub fn select_in_group(&self, group_name: &str, member: &str) -> Result<(), String> {
        let grp = self
            .groups
            .get(group_name)
            .ok_or_else(|| format!("未找到策略组: {group_name}"))?;
        if !grp.members.iter().any(|m| m == member) {
            return Err(format!("策略组 {group_name} 不包含成员 {member}"));
        }
        *grp.current.write().unwrap() = member.to_string();
        Ok(())
    }

    pub fn snapshots(&self) -> Vec<GroupSnapshot> {
        self.group_order
            .iter()
            .filter_map(|name| self.groups.get(name))
            .map(|g| GroupSnapshot {
                name: g.config.name.clone(),
                kind: g.config.kind,
                now: g.current.read().unwrap().clone(),
                all: g.members.clone(),
                interval: g.config.interval,
                tolerance: g.config.tolerance,
                url: g.config.url.clone(),
                lazy: g.config.lazy,
                strategy: g.config.strategy,
                last_check: *g.last_check.read().unwrap(),
            })
            .collect()
    }

    pub fn record_latency(&self, name: &str, ms: i64) {
        self.latencies
            .write()
            .unwrap()
            .insert(name.to_string(), ms);
    }

    pub fn get_latencies(&self) -> HashMap<String, i64> {
        self.latencies.read().unwrap().clone()
    }

    /// Test all leaf nodes in a group (bounded concurrency = 4) and update selection for url-test/fallback.
    pub async fn health_check_group(&self, group_name: &str, default_url: &str) -> Result<HashMap<String, i64>, String> {
        let (kind, members, test_url, tolerance, current) = {
            let grp = self
                .groups
                .get(group_name)
                .ok_or_else(|| format!("未找到策略组: {group_name}"))?;
            let url = if grp.config.url.is_empty() {
                default_url.to_string()
            } else {
                grp.config.url.clone()
            };
            (
                grp.config.kind,
                grp.members.clone(),
                url,
                grp.config.tolerance as i64,
                grp.current.read().unwrap().clone(),
            )
        };

        let mut results = HashMap::new();
        // Probe up to 32 members sequentially in small batches of 4 to stay under 8 MiB RAM
        let testable: Vec<String> = members
            .iter()
            .filter(|m| *m != "DIRECT" && *m != "REJECT" && *m != "REJECT-DROP")
            .take(32)
            .cloned()
            .collect();

        for chunk in testable.chunks(4) {
            let mut futs = Vec::new();
            for m in chunk {
                let (ob, _) = self.resolve(m, "");
                let m_name = m.clone();
                let u = test_url.clone();
                futs.push(async move {
                    let res = probe_outbound(ob.as_ref(), &u).await;
                    let ms = match res {
                        Ok(pr) => pr.millis as i64,
                        Err(_) => -1,
                    };
                    (m_name, ms)
                });
            }
            for fut in futs {
                let (m_name, ms) = fut.await;
                self.record_latency(&m_name, ms);
                results.insert(m_name, ms);
            }
        }

        // Update auto-selection for url-test and fallback groups
        if let Some(grp) = self.groups.get(group_name) {
            let now_ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            *grp.last_check.write().unwrap() = now_ts;

            match kind {
                GroupKind::UrlTest => {
                    let mut best: Option<(String, i64)> = None;
                    for m in &members {
                        if let Some(&ms) = results.get(m) {
                            if ms >= 0 && best.as_ref().map(|(_, b)| ms < *b).unwrap_or(true) {
                                best = Some((m.clone(), ms));
                            }
                        }
                    }
                    if let Some((best_name, best_ms)) = best {
                        let cur_ms = results.get(&current).copied().unwrap_or(-1);
                        if cur_ms < 0 || (cur_ms - best_ms) > tolerance {
                            *grp.current.write().unwrap() = best_name;
                        }
                    }
                }
                GroupKind::Fallback => {
                    for m in &members {
                        if let Some(&ms) = results.get(m) {
                            if ms >= 0 {
                                *grp.current.write().unwrap() = m.clone();
                                break;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(results)
    }
}

fn etld_plus_one(host: &str) -> &str {
    let h = host.trim_end_matches('.');
    let mut dots = 0usize;
    for (idx, b) in h.bytes().enumerate().rev() {
        if b == b'.' {
            dots += 1;
            if dots == 2 {
                return &h[idx + 1..];
            }
        }
    }
    h
}
