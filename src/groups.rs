use crate::config::{AppConfig, GroupKind, LoadBalanceStrategy, ProxyGroupConfig};
use crate::outbound::{build_outbound, probe_outbound, DialContext, Outbound};
use regex_lite::Regex;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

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
    pub healthy: usize,
    pub config: ProxyGroupConfig,
}

pub struct ProxyManager {
    pub outbounds: HashMap<String, Arc<dyn Outbound>>,
    pub groups: HashMap<String, GroupRuntime>,
    pub group_order: Vec<String>,
    pub latencies: Arc<RwLock<HashMap<String, i64>>>, // -1 = failed/timeout, >=0 = ms
    probe_slots: Arc<Semaphore>,
    endpoints: HashMap<String, blake3::Hash>,
    aliases: HashMap<String, HashMap<String, String>>,
}

const EARLY_FAILURES: u8 = 3;
const EARLY_COOLDOWN: Duration = Duration::from_secs(30);
const DIAL_WINDOW: Duration = Duration::from_secs(120);

#[derive(Clone, Default)]
struct MemberHealth {
    latency: Option<i64>,
    // One failure bit per actual dial, most recent in the low bit.
    failures: u8,
    samples: u8,
    last_dial: Option<Instant>,
}

impl MemberHealth {
    fn record(&mut self, ok: bool, now: Instant) {
        if self
            .last_dial
            .is_none_or(|last| now.duration_since(last) >= DIAL_WINDOW)
        {
            self.samples = 0;
            self.failures = 0;
        }
        self.samples = (self.samples + 1).min(8);
        self.failures = (self.failures << 1) | u8::from(!ok);
        self.last_dial = Some(now);
    }

    fn score(&self, now: Instant) -> i64 {
        let penalty = if self.samples >= EARLY_FAILURES
            && self
                .last_dial
                .is_some_and(|last| now.duration_since(last) < DIAL_WINDOW)
        {
            200 * i64::from(self.failures.count_ones()) / i64::from(self.samples)
        } else {
            0
        };
        self.latency.unwrap_or_default() + penalty
    }
}

#[derive(Clone, Default)]
struct GroupHealth {
    members: HashMap<String, MemberHealth>,
    consecutive: u8,
    last_early: Option<Instant>,
}

pub struct GroupRuntime {
    pub config: ProxyGroupConfig,
    pub members: Vec<String>,
    pub current: RwLock<String>,
    pub rr_counter: AtomicUsize,
    pub last_check: RwLock<u64>,
    pub interval: u32,
    pub tolerance: u32,
    pub healthy: AtomicUsize,
    last_used: AtomicU64,
    history: RwLock<GroupHealth>,
    checking: Mutex<()>,
}

// The digest is internal only. JSON values canonicalize header-map order.
fn endpoint_id(
    source: &str,
    node: &crate::config::Node,
    ctx: &DialContext,
    relay: Option<&blake3::Hash>,
) -> blake3::Hash {
    let data = serde_json::json!([
        source,
        node,
        ctx.family,
        ctx.pinned_sha256,
        ctx.skip_verify,
        relay.map(|h| h.as_bytes())
    ]);
    blake3::hash(data.to_string().as_bytes())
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
        let mut endpoints = HashMap::new();
        let mut chained = Vec::new();
        let mut all_node_names = Vec::new();
        let mut owners = HashMap::new();
        let mut aliases = HashMap::<String, HashMap<String, String>>::new();
        for src in &cfg.sources {
            if !src.enabled {
                continue;
            }
            for node in &src.nodes {
                owners.insert(node.name.as_str(), src.id.as_str());
            }
        }
        for src in &cfg.sources {
            if !src.enabled {
                continue;
            }
            for node in &src.nodes {
                // Keep the existing unqualified name for the last owner. Give
                // earlier owners a distinct key so scoped groups never dial a
                // same-named node belonging to another subscription.
                let mut key = node.name.clone();
                if owners[node.name.as_str()] != src.id {
                    key = format!("{} [{}]", node.name, src.id);
                    while owners.contains_key(key.as_str()) || outbounds.contains_key(&key) {
                        key.push('_');
                    }
                    aliases
                        .entry(src.id.clone())
                        .or_default()
                        .insert(node.name.clone(), key.clone());
                }
                all_node_names.push((&src.id, &node.name, key.clone()));
                if node.dialer_proxy.is_some() {
                    chained.push((src, node, key));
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
                let mut named = node.clone();
                named.name = key.clone();
                let id = endpoint_id(&src.id, node, &ctx, None);
                if let Ok(ob) = build_outbound(named, ctx) {
                    endpoints.insert(key.clone(), id);
                    outbounds.insert(key, ob);
                }
            }
        }

        // Pass 2: build dialer-proxy chained nodes (relay support)
        for (src, node, key) in chained {
            let relay_name = node.dialer_proxy.as_deref().unwrap_or("");
            let relay_key = aliases
                .get(&src.id)
                .and_then(|names| names.get(relay_name))
                .map(String::as_str)
                .unwrap_or(relay_name);
            let Some(relay) = outbounds.get(relay_key).cloned() else {
                continue;
            };
            let ctx = DialContext {
                upstream_dns,
                family: node
                    .family
                    .clone()
                    .unwrap_or_else(|| src.options.family.clone()),
                pinned_sha256: cfg.effective_pin(src, node),
                skip_verify: cfg.skip_verify_active(src, node),
                relay: Some(relay),
            };
            let mut named = node.clone();
            named.name = key.clone();
            let id = endpoint_id(&src.id, node, &ctx, endpoints.get(relay_key));
            if let Ok(ob) = build_outbound(named, ctx) {
                endpoints.insert(key.clone(), id);
                outbounds.insert(key, ob);
            }
        }

        // Build Proxy Groups with dynamic include-all + filter + exclude-filter
        let group_names: HashSet<String> = cfg.groups.iter().map(|g| g.name.clone()).collect();
        let mut groups = HashMap::new();
        let mut group_order = Vec::new();

        for g in &cfg.groups {
            let mut members = Vec::new();
            let mut seen = HashSet::new();
            for m in g.proxies.iter().filter(|_| g.source_id.is_none()) {
                if (outbounds.contains_key(m) || group_names.contains(m)) && seen.insert(m.clone())
                {
                    members.push(m.clone());
                }
            }
            if g.source_id.is_some() || g.include_all || g.proxies.is_empty() {
                let re_inc = g.filter.as_deref().and_then(|p| Regex::new(p).ok());
                let re_exc = g.exclude_filter.as_deref().and_then(|p| Regex::new(p).ok());
                for (id, original, name) in &all_node_names {
                    if g.source_id.as_ref().is_some_and(|wanted| wanted != *id) {
                        continue;
                    }
                    if !outbounds.contains_key(name) {
                        continue;
                    }
                    if let Some(ref re) = re_inc {
                        if !re.is_match(original) {
                            continue;
                        }
                    }
                    if let Some(ref re) = re_exc {
                        if re.is_match(original) {
                            continue;
                        }
                    }
                    if seen.insert(name.clone()) {
                        members.push(name.clone());
                    }
                }
            }
            // A missing or empty pool cannot silently turn into direct access.
            let empty_exit = "REJECT";
            let initial = g
                .selected
                .as_deref()
                .filter(|s| members.iter().any(|m| m == s))
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    members
                        .first()
                        .cloned()
                        .unwrap_or_else(|| empty_exit.into())
                });
            group_order.push(g.name.clone());
            groups.insert(
                g.name.clone(),
                GroupRuntime {
                    config: g.clone(),
                    members,
                    current: RwLock::new(initial),
                    rr_counter: AtomicUsize::new(0),
                    last_check: RwLock::new(0),
                    interval: if cfg.urltest_interval > 0 {
                        cfg.urltest_interval
                    } else {
                        g.interval
                    }
                    .max(1),
                    tolerance: if cfg.urltest_tolerance > 0 {
                        cfg.urltest_tolerance
                    } else {
                        g.tolerance
                    },
                    healthy: AtomicUsize::new(0),
                    last_used: AtomicU64::new(0),
                    history: RwLock::new(GroupHealth::default()),
                    checking: Mutex::new(()),
                },
            );
        }

        Self {
            outbounds,
            groups,
            group_order,
            latencies: Arc::new(RwLock::new(HashMap::new())),
            probe_slots: Arc::new(Semaphore::new(4)),
            endpoints,
            aliases,
        }
    }

    pub fn node_key<'a>(&'a self, source: &str, name: &'a str) -> &'a str {
        self.aliases
            .get(source)
            .and_then(|names| names.get(name))
            .map(String::as_str)
            .unwrap_or(name)
    }

    /// Resolve a target (group or node name) down to a concrete Outbound + resolution chain.
    pub fn resolve(&self, target: &str, host_hint: &str) -> (Arc<dyn Outbound>, Vec<String>) {
        // Introspection and probes must not consume a round-robin slot.
        self.resolve_route(target, host_hint, Some(&[]))
    }

    // Revalidating an existing flow must never advance a round-robin group.
    pub fn resolve_route(
        &self,
        target: &str,
        host_hint: &str,
        previous: Option<&[String]>,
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
                    GroupKind::LoadBalance => {
                        let prior = previous.and_then(|path| {
                            path.windows(2)
                                .find(|pair| pair[0] == cur)
                                .map(|pair| &pair[1])
                        });
                        self.pick_load_balance(grp, host_hint, previous.is_some(), prior)
                    }
                    _ => grp.current.read().unwrap().clone(),
                };
                cur = next;
                continue;
            }
            break;
        }
        chain.push("REJECT".into());
        (self.outbounds["REJECT"].clone(), chain)
    }

    fn pick_load_balance(
        &self,
        grp: &GroupRuntime,
        host_hint: &str,
        recheck: bool,
        prior: Option<&String>,
    ) -> String {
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
            return grp.current.read().unwrap().clone();
        }
        match grp.config.strategy {
            LoadBalanceStrategy::RoundRobin => {
                if let Some(member) = prior.filter(|m| pool.contains(m)) {
                    return member.clone();
                }
                let idx = if recheck {
                    grp.rr_counter.load(Ordering::Relaxed)
                } else {
                    grp.rr_counter.fetch_add(1, Ordering::Relaxed)
                } % pool.len();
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

    pub fn same_endpoint(&self, previous: &Self, node: &str) -> bool {
        self.outbounds.contains_key(node)
            && previous.outbounds.contains_key(node)
            && self.endpoints.get(node) == previous.endpoints.get(node)
    }

    // Mode changes rebuild the manager. Keep runtime selections for unchanged
    // groups, including automatic failover and controller-only overrides.
    pub fn inherit_runtime(&self, previous: &Self) {
        for (name, ms) in previous.get_latencies() {
            if self.same_endpoint(previous, &name) {
                self.record_latency(&name, ms);
            }
        }
        for (name, group) in &self.groups {
            let Some(old) = previous.groups.get(name) else {
                continue;
            };
            if old.config.kind != group.config.kind || old.config.selected != group.config.selected
            {
                continue;
            }
            let member = old.current.read().unwrap().clone();
            if group.members.contains(&member) {
                *group.current.write().unwrap() = member;
            }
            group
                .rr_counter
                .store(old.rr_counter.load(Ordering::Relaxed), Ordering::Relaxed);
            group
                .last_used
                .store(old.last_used.load(Ordering::Relaxed), Ordering::Relaxed);
            if old.members == group.members
                && group
                    .members
                    .iter()
                    .all(|m| self.same_endpoint(previous, m))
                && old.config.url == group.config.url
                && old.config.source_id == group.config.source_id
                && old.tolerance == group.tolerance
            {
                *group.history.write().unwrap() = old.history.read().unwrap().clone();
                *group.last_check.write().unwrap() = *old.last_check.read().unwrap();
                group
                    .healthy
                    .store(old.healthy.load(Ordering::Relaxed), Ordering::Relaxed);
            }
        }
    }

    pub fn validate_member(&self, group_name: &str, member: &str) -> Result<(), String> {
        let grp = self
            .groups
            .get(group_name)
            .ok_or_else(|| format!("未找到策略组: {group_name}"))?;
        if !grp.members.iter().any(|m| m == member) {
            return Err(format!("策略组 {group_name} 不包含成员 {member}"));
        }
        Ok(())
    }

    pub fn select_in_group(&self, group_name: &str, member: &str) -> Result<(), String> {
        self.validate_member(group_name, member)?;
        let group = &self.groups[group_name];
        *group.current.write().unwrap() = member.to_string();
        group.history.write().unwrap().consecutive = 0;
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
                interval: g.interval,
                tolerance: g.tolerance,
                url: g.config.url.clone(),
                lazy: g.config.lazy,
                strategy: g.config.strategy,
                last_check: *g.last_check.read().unwrap(),
                healthy: g.healthy.load(Ordering::Relaxed),
                config: g.config.clone(),
            })
            .collect()
    }

    pub fn record_latency(&self, name: &str, ms: i64) {
        self.latencies.write().unwrap().insert(name.to_string(), ms);
    }

    pub fn get_latencies(&self) -> HashMap<String, i64> {
        self.latencies.read().unwrap().clone()
    }

    pub fn note_use(&self, chain: &[String]) {
        let now = now_secs();
        for name in chain {
            if let Some(g) = self.groups.get(name) {
                g.last_used.store(now, Ordering::Relaxed);
            }
        }
    }

    // Count actual outbound dials only. Probes, cancelled dials and intentional
    // rejections must not cause a new round of background checks.
    pub fn record_dial(&self, chain: &[String], ok: bool) {
        let now = Instant::now();
        for pair in chain.windows(2) {
            let Some(group) = self.groups.get(&pair[0]) else {
                continue;
            };
            if !matches!(group.config.kind, GroupKind::UrlTest | GroupKind::Fallback)
                || *group.current.read().unwrap() != pair[1]
            {
                continue;
            }
            let mut history = group.history.write().unwrap();
            let member = history.members.entry(pair[1].clone()).or_default();
            let fresh = member
                .last_dial
                .is_some_and(|t| now.duration_since(t) < DIAL_WINDOW);
            member.record(ok, now);
            history.consecutive = if ok {
                0
            } else if fresh {
                history.consecutive.saturating_add(1)
            } else {
                1
            };
        }
    }

    // Lazy groups are eligible while selected (including nested AUTO) or
    // when a device/application rule used them in the last interval.
    pub fn due_groups(&self, target: &str) -> Vec<String> {
        let now = now_secs();
        let (_, active) = self.resolve_route(target, "", Some(&[]));
        self.group_order
            .iter()
            .filter(|name| {
                let g = &self.groups[*name];
                let interval = u64::from(g.interval);
                matches!(g.config.kind, GroupKind::UrlTest | GroupKind::Fallback)
                    && !g.members.is_empty()
                    && (g.early_due(Instant::now())
                        || (now.saturating_sub(*g.last_check.read().unwrap()) >= interval
                            && (!g.config.lazy
                                || active.contains(name)
                                || now.saturating_sub(g.last_used.load(Ordering::Relaxed))
                                    <= interval + 1)))
                    && g.checking.try_lock().is_ok()
            })
            .cloned()
            .collect()
    }

    pub async fn health_check_group(
        &self,
        group_name: &str,
        default_url: &str,
    ) -> Result<HashMap<String, i64>, String> {
        let g = self.groups.get(group_name).ok_or("未找到策略组")?;
        let _guard = g.checking.try_lock().map_err(|_| "该策略组正在测速")?;
        let now = Instant::now();
        if g.early_due(now) {
            let mut history = g.history.write().unwrap();
            history.last_early = Some(now);
            history.consecutive = 0;
        }
        let url = if g.config.url.is_empty() {
            default_url
        } else {
            &g.config.url
        };
        let mut results = HashMap::new();
        let mut tasks = JoinSet::new();
        for member in &g.members {
            if matches!(member.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP") {
                continue;
            }
            let (ob, _) = self.resolve_route(member, "", Some(&[]));
            if matches!(ob.kind(), "direct" | "reject" | "reject-drop") {
                continue;
            }
            let name = member.clone();
            let url = url.to_owned();
            // One shared budget across background and manual group checks.
            let slot = self
                .probe_slots
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| "测速已停止")?;
            tasks.spawn(async move {
                let _slot = slot;
                let ms = match tokio::time::timeout(
                    Duration::from_secs(10),
                    probe_outbound(ob.as_ref(), &url),
                )
                .await
                {
                    Ok(Ok(probe)) => probe.millis as i64,
                    _ => -1,
                };
                (name, ms)
            });
            if tasks.len() >= 4 {
                let (name, ms) = tasks
                    .join_next()
                    .await
                    .unwrap()
                    .map_err(|_| "测速任务异常")?;
                results.insert(name, ms);
            }
        }
        while let Some(result) = tasks.join_next().await {
            let (name, ms) = result.map_err(|_| "测速任务异常")?;
            results.insert(name, ms);
        }
        self.latencies
            .write()
            .unwrap()
            .extend(results.iter().map(|(name, ms)| (name.clone(), *ms)));
        g.finish_check(&results);
        Ok(results)
    }
}

impl GroupRuntime {
    fn early_due(&self, now: Instant) -> bool {
        let history = self.history.read().unwrap();
        history.consecutive >= EARLY_FAILURES
            && history
                .last_early
                .is_none_or(|last| now.duration_since(last) >= EARLY_COOLDOWN)
    }

    fn finish_check(&self, results: &HashMap<String, i64>) {
        let mut current = self.current.write().unwrap();
        let mut available = self.members.iter().filter_map(|name| {
            results
                .get(name)
                .filter(|ms| **ms >= 0)
                .map(|ms| (name, *ms))
        });
        let healthy = available.clone().count();
        let first_success = self.healthy.swap(healthy, Ordering::Relaxed) == 0;
        match self.config.kind {
            GroupKind::UrlTest => {
                let now = Instant::now();
                let mut history = self.history.write().unwrap();
                for (name, &ms) in results {
                    let sample = history.members.entry(name.clone()).or_default();
                    sample.latency = (ms >= 0).then(|| match sample.latency {
                        Some(prev) => (prev + ms + 1) / 2,
                        None => ms,
                    });
                }
                let score = |name: &String| history.members[name].score(now);
                if let Some((best, _)) =
                    available.min_by_key(|(name, ms)| if first_success { *ms } else { score(name) })
                {
                    let old_failed = results.get(&*current).is_none_or(|ms| *ms < 0);
                    if first_success
                        || old_failed
                        || score(&current) - score(best) > i64::from(self.tolerance)
                    {
                        *current = best.clone();
                    }
                }
            }
            GroupKind::Fallback => {
                if let Some((first, _)) = available.next() {
                    *current = first.clone();
                }
            }
            _ => {}
        }
        self.history.write().unwrap().consecutive = 0;
        // With no successful response retain the existing exit and retry next round.
        *self.last_check.write().unwrap() = now_secs();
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

#[cfg(test)]
mod selection_tests {
    use super::*;
    use crate::config::{Node, SubscriptionSource};

    fn config() -> AppConfig {
        let mut cfg = AppConfig::default();
        cfg.sources.push(SubscriptionSource {
            id: "demo".into(),
            nodes: ["A", "B"]
                .into_iter()
                .map(|name| Node {
                    name: name.into(),
                    kind: "socks5".into(),
                    server: "demo.example.org".into(),
                    port: 1080,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        });
        cfg
    }

    fn manager(cfg: &AppConfig) -> ProxyManager {
        ProxyManager::build(cfg, "127.0.0.1:53".parse().unwrap())
    }

    fn sample(g: &GroupRuntime, a: i64, b: i64) -> String {
        g.finish_check(&HashMap::from([("A".into(), a), ("B".into(), b)]));
        g.current.read().unwrap().clone()
    }

    #[test]
    fn smooth_threshold_failure_and_ordered_fallback() {
        let pm = manager(&config());
        let g = &pm.groups["AUTO"];
        assert_eq!(sample(g, 100, 90), "B");
        // A's smoothed advantage is exactly the 50ms tolerance.
        assert_eq!(sample(g, 20, 130), "B");
        assert_eq!(sample(g, 20, 130), "A");
        assert_eq!(sample(g, -1, 550), "B");
        assert_eq!(sample(g, -1, -1), "B");
        assert_eq!(sample(g, 90, 80), "B");
        let fallback = &pm.groups["FALLBACK"];
        assert_eq!(sample(fallback, 300, 50), "A");
        assert_eq!(sample(fallback, -1, 50), "B");
        assert_eq!(sample(fallback, -1, -1), "B");
    }

    #[test]
    fn early_retry_uses_recent_dials_and_survives_unrelated_edits() {
        let mut cfg = config();
        let pm = manager(&cfg);
        let g = &pm.groups["AUTO"];
        assert_eq!(sample(g, 30, 100), "A");
        let path = pm.resolve("PROXY", "").1;
        for success in [false, false, true, false, false] {
            pm.record_dial(&path, success);
            assert!(!g.early_due(Instant::now()));
        }
        pm.record_dial(&path, false);
        assert!(pm.due_groups("PROXY").contains(&"AUTO".to_string()));
        let now = Instant::now();
        g.history.write().unwrap().last_early = Some(now);
        assert!(!g.early_due(now + Duration::from_secs(29)));
        assert!(g.early_due(now + EARLY_COOLDOWN));
        assert_eq!(sample(g, 30, 100), "B");
        let history = g.history.read().unwrap();
        assert_eq!(history.members["A"].score(now + DIAL_WINDOW), 30);
        drop(history);
        pm.record_latency("A", 30);
        let unchanged = manager(&cfg);
        unchanged.inherit_runtime(&pm);
        assert!(!unchanged.due_groups("PROXY").contains(&"AUTO".to_string()));
        assert_eq!(unchanged.get_latencies()["A"], 30);
        cfg.sources[0].nodes[0].port += 1;
        let changed = manager(&cfg);
        changed.inherit_runtime(&pm);
        assert!(changed.due_groups("PROXY").contains(&"AUTO".to_string()));
        assert!(!changed.get_latencies().contains_key("A"));
        assert!(changed.groups["AUTO"]
            .history
            .read()
            .unwrap()
            .members
            .is_empty());
    }
}
