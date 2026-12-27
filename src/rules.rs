use crate::config::{AppConfig, CustomRule, RulePreset, RunMode};
use crate::geosite::{self, is_telegram_domain, is_telegram_ip, match_geoip};
use crate::netutil::{is_public_ip, normalize_mac};
use regex_lite::Regex;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if let Some((ip_s, p_s)) = s.split_once('/') {
            let addr: IpAddr = ip_s.parse().ok()?;
            let prefix: u8 = p_s.parse().ok()?;
            let max = if addr.is_ipv4() { 32 } else { 128 };
            if prefix > max {
                return None;
            }
            Some(Self { addr, prefix })
        } else {
            let addr: IpAddr = s.parse().ok()?;
            let prefix = if addr.is_ipv4() { 32 } else { 128 };
            Some(Self { addr, prefix })
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(a)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - self.prefix);
                (u32::from(net) & mask) == (u32::from(a) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(a)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - self.prefix);
                (u128::from(net) & mask) == (u128::from(a) & mask)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RuleProviderData {
    pub exact_domains: HashSet<String>,
    pub suffix_domains: HashSet<String>,
    pub cidrs: Vec<IpNet>,
    pub classical: Vec<CompiledRule>,
}

impl RuleProviderData {
    pub fn matches(&self, domain: &str, dst_ip: Option<IpAddr>, dst_port: u16, src_ip: Option<IpAddr>, src_mac: Option<&str>) -> bool {
        if !domain.is_empty() {
            if self.exact_domains.contains(domain) {
                return true;
            }
            if !self.suffix_domains.is_empty() && has_domain_suffix(&self.suffix_domains, domain) {
                return true;
            }
        }
        if let Some(ip) = dst_ip {
            if self.cidrs.iter().any(|c| c.contains(ip)) {
                return true;
            }
        }
        for r in &self.classical {
            if r.matches_without_providers(domain, dst_ip, dst_port, src_ip, src_mac) {
                return true;
            }
        }
        false
    }

    pub fn entry_count(&self) -> usize {
        self.exact_domains.len() + self.suffix_domains.len() + self.cidrs.len() + self.classical.len()
    }
}

#[derive(Debug, Clone)]
pub enum CompiledMatcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(Regex),
    GeoSite(String),
    GeoIp(String),
    IpCidr(IpNet),
    DstPort(u16, u16),
    SrcIpCidr(IpNet),
    SrcMac(String),
    RuleSet(String),
    MatchAll,
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub matcher: CompiledMatcher,
    pub target: String,
    pub desc: String,
    #[allow(dead_code)]
    pub no_resolve: bool,
}

impl CompiledRule {
    pub fn compile(r: &CustomRule) -> Option<Self> {
        let kind = r.kind.trim().to_ascii_uppercase();
        let val = r.value.trim();
        let target = r.target.trim().to_string();
        if target.is_empty() {
            return None;
        }
        let matcher = match kind.as_str() {
            "DOMAIN" => CompiledMatcher::Domain(val.trim_end_matches('.').to_ascii_lowercase()),
            "DOMAIN-SUFFIX" => CompiledMatcher::DomainSuffix(
                val.trim_start_matches("*.")
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase(),
            ),
            "DOMAIN-KEYWORD" => CompiledMatcher::DomainKeyword(val.to_ascii_lowercase()),
            "DOMAIN-REGEX" => CompiledMatcher::DomainRegex(Regex::new(val).ok()?),
            "GEOSITE" => CompiledMatcher::GeoSite(val.to_ascii_lowercase()),
            "GEOIP" => CompiledMatcher::GeoIp(val.to_ascii_uppercase()),
            "IP-CIDR" | "IP-CIDR6" => CompiledMatcher::IpCidr(IpNet::parse(val)?),
            "DST-PORT" => {
                if let Some((a, b)) = val.split_once('-') {
                    CompiledMatcher::DstPort(a.parse().ok()?, b.parse().ok()?)
                } else {
                    let p: u16 = val.parse().ok()?;
                    CompiledMatcher::DstPort(p, p)
                }
            }
            "SRC-IP-CIDR" => CompiledMatcher::SrcIpCidr(IpNet::parse(val)?),
            "SRC-MAC" => CompiledMatcher::SrcMac(normalize_mac(val)?),
            "RULE-SET" => CompiledMatcher::RuleSet(val.to_string()),
            "MATCH" | "FINAL" => CompiledMatcher::MatchAll,
            _ => return None,
        };
        let desc = if kind == "MATCH" || kind == "FINAL" {
            "MATCH".to_string()
        } else {
            format!("{kind},{val}")
        };
        Some(Self {
            matcher,
            target,
            desc,
            no_resolve: r.no_resolve,
        })
    }

    pub fn matches_without_providers(
        &self,
        domain: &str,
        dst_ip: Option<IpAddr>,
        dst_port: u16,
        src_ip: Option<IpAddr>,
        src_mac: Option<&str>,
    ) -> bool {
        match &self.matcher {
            CompiledMatcher::Domain(d) => !domain.is_empty() && domain == d,
            CompiledMatcher::DomainSuffix(s) => {
                !domain.is_empty() && (domain == s || domain.ends_with(&format!(".{s}")))
            }
            CompiledMatcher::DomainKeyword(kw) => !domain.is_empty() && domain.contains(kw.as_str()),
            CompiledMatcher::DomainRegex(re) => !domain.is_empty() && re.is_match(domain),
            CompiledMatcher::GeoSite(set) => !domain.is_empty() && geosite::catalog().has(set, domain),
            CompiledMatcher::GeoIp(code) => dst_ip.map(|ip| match_geoip(code, ip)).unwrap_or(false),
            CompiledMatcher::IpCidr(net) => dst_ip.map(|ip| net.contains(ip)).unwrap_or(false),
            CompiledMatcher::DstPort(lo, hi) => dst_port >= *lo && dst_port <= *hi,
            CompiledMatcher::SrcIpCidr(net) => src_ip.map(|ip| net.contains(ip)).unwrap_or(false),
            CompiledMatcher::SrcMac(m) => src_mac.map(|sm| sm == m).unwrap_or(false),
            CompiledMatcher::RuleSet(_) => false,
            CompiledMatcher::MatchAll => true,
        }
    }

    pub fn matches(
        &self,
        domain: &str,
        dst_ip: Option<IpAddr>,
        dst_port: u16,
        src_ip: Option<IpAddr>,
        src_mac: Option<&str>,
        providers: &HashMap<String, RuleProviderData>,
    ) -> bool {
        if let CompiledMatcher::RuleSet(ref name) = self.matcher {
            return providers
                .get(name)
                .map(|p| p.matches(domain, dst_ip, dst_port, src_ip, src_mac))
                .unwrap_or(false);
        }
        self.matches_without_providers(domain, dst_ip, dst_port, src_ip, src_mac)
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RouteDecision {
    pub target: String, // "DIRECT", "REJECT", "REJECT-DROP", or group/node name
    pub rule: String,
    pub is_proxy: bool,
}

#[derive(Clone)]
pub struct RuleEngine {
    pub(crate) enabled: bool,
    pub mode: RunMode,
    pub default_group: String,
    pub preset: RulePreset,
    pub builtin_proxy_list: bool,
    pub direct_games: bool,
    pub proxy_telegram_ip: bool,
    pub app_groups: HashMap<String, String>,
    pub extra_proxy_exact: HashSet<String>,
    pub extra_proxy_suffix: HashSet<String>,
    pub extra_direct_exact: HashSet<String>,
    pub extra_direct_suffix: HashSet<String>,
    pub custom_rules: Vec<CompiledRule>,
    dynamic_mapping: bool,
    pub device_rules: HashMap<String, String>, // normalized MAC or IP -> target
    pub lan_ac_mode: String,                   // off | blacklist | whitelist
    pub common_ports: HashSet<u16>,
    pub wan_bypass_ports: HashSet<u16>,
    pub wan_bypass_ips: Vec<IpNet>,
    pub providers: HashMap<String, RuleProviderData>,
}

const RESERVED_TLDS: &[&str] = &[
    "localhost",
    "local",
    "localdomain",
    "lan",
    "arpa",
    "home",
    "internal",
    "intranet",
    "corp",
    "invalid",
    "test",
    "onion",
];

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

impl RuleEngine {
    pub fn compile(cfg: &AppConfig, providers: HashMap<String, RuleProviderData>) -> Self {
        let mut extra_proxy_exact = HashSet::new();
        let mut extra_proxy_suffix = HashSet::new();
        for entry in &cfg.rules.extra_proxy {
            insert_domain_entry(entry, &mut extra_proxy_exact, &mut extra_proxy_suffix);
        }
        let mut extra_direct_exact = HashSet::new();
        let mut extra_direct_suffix = HashSet::new();
        for entry in &cfg.rules.extra_direct {
            insert_domain_entry(entry, &mut extra_direct_exact, &mut extra_direct_suffix);
        }
        let custom_rules: Vec<_> = cfg
            .rules
            .custom_rules
            .iter()
            .filter_map(CompiledRule::compile)
            .collect();
        let mut device_rules = HashMap::new();
        for d in cfg.devices.iter().filter(|_| cfg.traffic.lan_ac_mode != "off") {
            let k = normalize_mac(&d.key).unwrap_or_else(|| d.key.trim().to_string());
            if !k.is_empty() && !d.target.trim().is_empty() {
                device_rules.insert(k, d.target.trim().to_string());
            }
        }
        // DNS can be shared by several clients and has no destination port.
        // A non-direct source/port rule must remain reachable at TCP accept time.
        let dynamic = |r: &CompiledRule| matches!(r.matcher,
            CompiledMatcher::DstPort(..) | CompiledMatcher::SrcMac(_) | CompiledMatcher::SrcIpCidr(_));
        let dynamic_mapping = device_rules.values().any(|t| !t.eq_ignore_ascii_case("DIRECT"))
            || custom_rules.iter().any(|r| {
                !r.target.eq_ignore_ascii_case("DIRECT") && (dynamic(r)
                    || matches!(&r.matcher, CompiledMatcher::RuleSet(name)
                        if providers.get(name).is_some_and(|p| p.classical.iter().any(dynamic))))
            });
        let common_ports: HashSet<u16> = cfg.traffic.common_ports.iter().copied().collect();
        let wan_bypass_ports: HashSet<u16> = cfg.traffic.wan_bypass_ports.iter().copied().collect();
        let wan_bypass_ips: Vec<IpNet> = cfg
            .traffic
            .wan_bypass_ips
            .iter()
            .filter_map(|s| IpNet::parse(s))
            .collect();
        Self {
            enabled: cfg.enabled,
            mode: cfg.mode,
            default_group: cfg.default_group.clone(),
            preset: cfg.rules.preset,
            builtin_proxy_list: cfg.rules.builtin_proxy_list,
            direct_games: cfg.rules.direct_games,
            proxy_telegram_ip: cfg.rules.proxy_telegram_ip,
            app_groups: cfg.rules.app_groups.clone(),
            extra_proxy_exact,
            extra_proxy_suffix,
            extra_direct_exact,
            extra_direct_suffix,
            custom_rules,
            dynamic_mapping,
            device_rules,
            lan_ac_mode: cfg.traffic.lan_ac_mode.clone(),
            common_ports,
            wan_bypass_ports,
            wan_bypass_ips,
            providers,
        }
    }

    /// Decide routing for a connection or DNS query.
    pub fn evaluate(
        &self,
        raw_domain: &str,
        dst_ip: Option<IpAddr>,
        dst_port: u16,
        src_ip: Option<IpAddr>,
        src_mac: Option<&str>,
    ) -> RouteDecision {
        self.evaluate_mode(self.mode, raw_domain, dst_ip, dst_port, src_ip, src_mac)
    }

    fn evaluate_mode(
        &self,
        mode: RunMode,
        raw_domain: &str,
        dst_ip: Option<IpAddr>,
        dst_port: u16,
        src_ip: Option<IpAddr>,
        src_mac: Option<&str>,
    ) -> RouteDecision {
        let domain = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();

        // 1. Direct mode bypasses everything cleanly
        if mode == RunMode::Direct {
            return RouteDecision {
                target: "DIRECT".into(),
                rule: "直连模式".into(),
                is_proxy: false,
            };
        }

        // 2. Always protect reserved/private local hostnames & LAN IPs
        if !domain.is_empty() {
            if is_private_domain(&domain) {
                return RouteDecision {
                    target: "DIRECT".into(),
                    rule: "保留/私有域名".into(),
                    is_proxy: false,
                };
            }
        } else if let Some(ip) = dst_ip {
            if !is_public_ip(ip) {
                return RouteDecision {
                    target: "DIRECT".into(),
                    rule: "内网/保留 IP".into(),
                    is_proxy: false,
                };
            }
        }

        // 3. Per-device LAN access control (MAC takes priority over LAN IPv4)
        let mut matched_device = false;
        if let Some(mac) = src_mac {
            if let Some(target) = self.device_rules.get(mac) {
                matched_device = true;
                if self.lan_ac_mode != "whitelist" || target.eq_ignore_ascii_case("DIRECT") || target.eq_ignore_ascii_case("REJECT") {
                    return decision(target, &format!("设备 MAC ({mac})"));
                }
            }
        }
        if !matched_device {
            if let Some(sip) = src_ip {
                let s = sip.to_string();
                if let Some(target) = self.device_rules.get(&s) {
                    matched_device = true;
                    if self.lan_ac_mode != "whitelist" || target.eq_ignore_ascii_case("DIRECT") || target.eq_ignore_ascii_case("REJECT") {
                        return decision(target, &format!("设备 IP ({s})"));
                    }
                }
            }
        }
        if self.lan_ac_mode == "whitelist" && (src_ip.is_some() || src_mac.is_some()) && !matched_device {
            return decision("DIRECT", "局域网白名单未放行");
        }

        // 3.5 Traffic control: WAN bypassed IPs / ports & Common Ports Proxy Mode
        if dst_port > 0 {
            if self.wan_bypass_ports.contains(&dst_port) {
                return decision("DIRECT", &format!("WAN 绕过端口 ({dst_port})"));
            }
            if !self.common_ports.is_empty() && !self.common_ports.contains(&dst_port) {
                return decision("DIRECT", &format!("非常用端口直连 ({dst_port})"));
            }
        }
        if let Some(ip) = dst_ip {
            if self.wan_bypass_ips.iter().any(|net| net.contains(ip)) {
                return decision("DIRECT", "WAN 目标 IP 绕过");
            }
        }

        // 4. Global mode sends all non-private traffic to default group
        if mode == RunMode::Global {
            return decision(&self.default_group, "全局模式");
        }

        // 5. Explicit user extra_direct / extra_proxy overrides (exact > direct > proxy)
        if !domain.is_empty() {
            if self.extra_direct_exact.contains(&domain) {
                return decision("DIRECT", "自定义精确直连");
            }
            if self.extra_proxy_exact.contains(&domain) {
                return decision(&self.default_group, "自定义精确代理");
            }
            if has_domain_suffix(&self.extra_direct_suffix, &domain) {
                return decision("DIRECT", "自定义直连后缀");
            }
            if has_domain_suffix(&self.extra_proxy_suffix, &domain) {
                return decision(&self.default_group, "自定义代理后缀");
            }
        }

        // 6. Full Clash custom_rules list (in exact user order!)
        for rule in &self.custom_rules {
            if rule.matches(&domain, dst_ip, dst_port, src_ip, src_mac, &self.providers) {
                return decision(&rule.target, &rule.desc);
            }
        }

        // 7. Direct-IP routing for captured non-CN/Telegram IPv4 ranges
        if domain.is_empty() && self.proxy_telegram_ip {
            if let Some(ip) = dst_ip {
                if is_telegram_ip(ip) {
                    if let Some(target) = self.app_groups.get("social").filter(|s| !s.is_empty()) {
                        return decision(target, "应用分组:social (GEOIP,TELEGRAM)");
                    }
                    if self.preset == RulePreset::Global
                        || self.preset == RulePreset::BypassCn
                        || (self.preset == RulePreset::Community && self.builtin_proxy_list)
                    {
                        return decision(&self.default_group, "GEOIP,TELEGRAM");
                    }
                    return decision("DIRECT", "默认直连");
                }
            }
        }

        // 8. Built-in Presets
        if self.preset == RulePreset::Custom {
            return decision("DIRECT", "自定义规则未命中");
        }

        if !domain.is_empty() {
            let cat = geosite::catalog();
            if self.direct_games && cat.has("games", &domain) {
                return decision("DIRECT", "游戏平台域名直连");
            }
            if self.preset != RulePreset::Global {
                if cat.has("cn", &domain)
                    || COMPAT_DIRECT
                        .iter()
                        .any(|s| domain == *s || domain.ends_with(&format!(".{s}")))
                {
                    return decision("DIRECT", "GEOSITE,cn");
                }
            }
            // Application category routing (Telegram > AI > Games > Media(!Games) > Social > Dev > Google)
            for &(cat_id, sets) in APP_GROUP_ORDER {
                if let Some(target) = self.app_groups.get(cat_id) {
                    if target.is_empty() {
                        continue;
                    }
                    if cat_id == "media" && cat.has("games", &domain) {
                        continue;
                    }
                    let hit = sets.iter().any(|s| cat.has(s, &domain));
                    if hit {
                        return decision(target, &format!("应用分组:{cat_id}"));
                    }
                }
            }
            match self.preset {
                RulePreset::Global => return decision(&self.default_group, "全域名代理"),
                RulePreset::BypassCn => return decision(&self.default_group, "非国内域名代理"),
                RulePreset::Community => {
                    if self.builtin_proxy_list
                        && (COMMUNITY_PROXY_SETS.iter().any(|s| cat.has(s, &domain))
                            || is_telegram_domain(&domain)
                            || LEGACY_PROXY_SUPPLEMENT
                                .iter()
                                .any(|s| domain == *s || domain.ends_with(&format!(".{s}"))))
                    {
                        return decision(&self.default_group, "GEOSITE,proxy");
                    }
                    return decision("DIRECT", "默认直连");
                }
                RulePreset::Custom => return decision("DIRECT", "默认直连"),
            }
        }

        // Fallback for direct IP connections (e.g. Mixed Port direct IP)
        if let Some(ip) = dst_ip {
            if self.preset == RulePreset::Global {
                return decision(&self.default_group, "全 IP 代理");
            }
            if self.preset == RulePreset::BypassCn && !match_geoip("CN", ip) {
                return decision(&self.default_group, "GEOIP,!CN");
            }
        }
        decision("DIRECT", "默认直连")
    }

    // Direct changes the egress of a connection, not the address that a
    // rule-routed client caches. This also works on a cold start in Direct.
    pub fn needs_mapping(&self, domain: &str) -> bool {
        let mode = if self.mode == RunMode::Direct { RunMode::Rule } else { self.mode };
        if is_private_domain(domain) {
            return false;
        }
        // Port zero skips port bypasses. Only a real flow can decide those.
        self.dynamic_mapping || self.evaluate_mode(mode, domain, None, 0, None, None).is_proxy
    }

    pub fn should_fake_ip(&self, domain: &str) -> bool {
        self.enabled && self.needs_mapping(domain)
    }
}

fn decision(target: &str, rule: &str) -> RouteDecision {
    let upper = target.to_ascii_uppercase();
    let is_proxy = upper != "DIRECT";
    RouteDecision {
        target: target.to_string(),
        rule: rule.to_string(),
        is_proxy,
    }
}

fn insert_domain_entry(raw: &str, exact: &mut HashSet<String>, suffix: &mut HashSet<String>) {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('#') {
        return;
    }
    if let Some(rest) = s.strip_prefix('=') {
        let clean = rest.trim().trim_end_matches('.').to_ascii_lowercase();
        if !clean.is_empty() {
            exact.insert(clean);
        }
    } else {
        let clean = s
            .trim_start_matches("*.")
            .trim_start_matches("+.")
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !clean.is_empty() {
            suffix.insert(clean);
        }
    }
}

pub fn has_domain_suffix(set: &HashSet<String>, domain: &str) -> bool {
    let mut cur = domain;
    loop {
        if set.contains(cur) {
            return true;
        }
        match cur.split_once('.') {
            Some((_, rest)) => cur = rest,
            None => return false,
        }
    }
}

pub fn is_private_domain(domain: &str) -> bool {
    is_reserved_domain(domain) || geosite::catalog().has("private", domain)
}

pub fn is_reserved_domain(domain: &str) -> bool {
    if !domain.contains('.') {
        return true;
    }
    for tld in RESERVED_TLDS {
        if domain == *tld || domain.ends_with(&format!(".{tld}")) {
            return true;
        }
    }
    false
}

/// Parse a rule-provider file (domain / ipcidr / classical, YAML payload or plain text lines).
pub fn parse_rule_provider(behavior: &str, text: &str) -> RuleProviderData {
    let mut out = RuleProviderData::default();
    let mut lines: Vec<String> = Vec::new();
    if let Ok(val) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text) {
        if let Some(arr) = val.get("payload").and_then(|v| v.as_sequence()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    lines.push(s.to_string());
                }
            }
        }
    }
    if lines.is_empty() {
        for line in text.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with("payload:") {
                continue;
            }
            let cleaned = l
                .trim_start_matches('-')
                .trim()
                .trim_matches('\'')
                .trim_matches('"');
            if !cleaned.is_empty() {
                lines.push(cleaned.to_string());
            }
        }
    }
    let bh = behavior.to_ascii_lowercase();
    for entry in lines.into_iter().take(50_000) {
        if bh == "domain" {
            if let Some(s) = entry.strip_prefix("+.").or_else(|| entry.strip_prefix('.')) {
                out.suffix_domains
                    .insert(s.trim_end_matches('.').to_ascii_lowercase());
            } else {
                out.exact_domains
                    .insert(entry.trim_end_matches('.').to_ascii_lowercase());
            }
        } else if bh == "ipcidr" {
            if let Some(net) = IpNet::parse(&entry) {
                out.cidrs.push(net);
            }
        } else {
            // classical: TYPE,VALUE[,no-resolve]
            let parts: Vec<&str> = entry.split(',').map(|s| s.trim()).collect();
            if parts.len() >= 2 {
                let cr = CustomRule {
                    kind: parts[0].to_string(),
                    value: parts[1].to_string(),
                    target: "PROXY".to_string(),
                    no_resolve: parts.get(2).map(|s| s.eq_ignore_ascii_case("no-resolve")).unwrap_or(false),
                };
                if let Some(compiled) = CompiledRule::compile(&cr) {
                    out.classical.push(compiled);
                }
            }
        }
    }
    out
}

/// Wildcard matcher used by `fake-ip-filter` (`*.lan`, `+.ntp.org`, `time.*.com`, `+.stun.*.*`).
pub fn match_wildcard(pattern: &str, domain: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if p.is_empty() || d.is_empty() {
        return false;
    }
    if let Some(suffix) = p.strip_prefix("+.") {
        if !suffix.contains('*') {
            return d == suffix || d.ends_with(&format!(".{suffix}"));
        }
        // e.g. `+.stun.*.*` matches both `stun.a.b` and `sub.stun.a.b`
        let mut cur = d.as_str();
        loop {
            if match_glob_simple(suffix, cur) {
                return true;
            }
            match cur.split_once('.') {
                Some((_, rest)) => cur = rest,
                None => return false,
            }
        }
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if !suffix.contains('*') {
            if let Some(prefix) = d.strip_suffix(&format!(".{suffix}")) {
                return !prefix.contains('.');
            }
            return false;
        }
    }
    if !p.contains('*') {
        return d == p;
    }
    match_glob_simple(&p, &d)
}

fn match_glob_simple(p: &str, d: &str) -> bool {
    let p_parts: Vec<&str> = p.split('*').collect();
    let mut rem = d;
    for (idx, part) in p_parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            if !rem.starts_with(part) {
                return false;
            }
            rem = &rem[part.len()..];
        } else if idx == p_parts.len() - 1 {
            return rem.ends_with(part);
        } else if let Some(pos) = rem.find(part) {
            rem = &rem[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

pub fn _unused_ip_imports(_: (Ipv4Addr, Ipv6Addr)) {}

#[cfg(test)]
mod overview_tests {
    use super::*;

    #[test]
    fn device_and_port_exceptions_can_override_a_direct_domain() {
        let mut cfg = AppConfig::default();
        cfg.enabled = true;
        cfg.rules.preset = RulePreset::Custom;
        cfg.devices.push(crate::config::DeviceRule {
            key: "192.168.1.5".into(), target: "PROXY".into(), label: String::new(),
        });
        cfg.traffic.lan_ac_mode = "blacklist".into();
        let rules = RuleEngine::compile(&cfg, HashMap::new());
        let host = "example.org";
        assert!(rules.should_fake_ip(host));
        assert!(!rules.should_fake_ip("nas.lan"));
        let device = Some("192.168.1.5".parse().unwrap());
        assert!(rules.evaluate(host, None, 80, device, None).is_proxy);
        assert!(!rules.evaluate(host, None, 80, None, None).is_proxy);
        cfg.traffic.lan_ac_mode = "off".into();
        assert!(!RuleEngine::compile(&cfg, HashMap::new()).should_fake_ip(host));
        cfg.rules.custom_rules.push(CustomRule {
            kind: "DST-PORT".into(), value: "8080".into(), target: "PROXY".into(), no_resolve: false,
        });
        let rules = RuleEngine::compile(&cfg, HashMap::new());
        assert!(rules.should_fake_ip(host));
        assert!(rules.evaluate(host, None, 8080, None, None).is_proxy);
        assert!(!rules.evaluate(host, None, 443, device, None).is_proxy);
    }

    #[test]
    fn direct_keeps_rule_mappings_but_changes_egress() {
        let mut cfg = AppConfig::default();
        cfg.enabled = true;
        for (mode, preset, proxy) in [
            (RunMode::Direct, RulePreset::BypassCn, [false, false, false]),
            (RunMode::Global, RulePreset::Community, [true, true, true]),
            (RunMode::Rule, RulePreset::BypassCn, [false, true, true]),
            (RunMode::Rule, RulePreset::Community, [false, true, false]),
            (RunMode::Rule, RulePreset::Global, [true, true, true]),
            (RunMode::Rule, RulePreset::Custom, [false, false, false]),
        ] {
            cfg.mode = mode;
            cfg.rules.preset = preset;
            let rules = RuleEngine::compile(&cfg, HashMap::new());
            assert_eq!(cfg.active_target() == "DIRECT", mode == RunMode::Direct);
            for (host, expected) in ["www.baidu.com", "www.google.com", "unlisted-demo.example.org"].into_iter().zip(proxy) {
                let d = rules.evaluate(host, None, 443, None, None);
                assert_eq!(d.is_proxy, expected, "{mode:?} {preset:?} {host} {d:?}");
                let mapped = if mode == RunMode::Direct { host != "www.baidu.com" } else { expected };
                assert_eq!(rules.should_fake_ip(host), mapped);
            }
            assert!(!rules.should_fake_ip("localhost"));
        }
        cfg.enabled = false;
        cfg.mode = RunMode::Global;
        assert_eq!(cfg.active_target(), "DIRECT");
        assert!(!RuleEngine::compile(&cfg, HashMap::new()).should_fake_ip("www.google.com"));
    }

    #[test]
    fn optimized_default_community_rules_cover_modern_ai_social_and_respect_telegram_flag() {
        let mut cfg = AppConfig::default();
        cfg.enabled = true;
        let rules = RuleEngine::compile(&cfg, HashMap::new());

        // Modern AI / Dev / Social / Google / YouTube / Telegram should proxy by default
        for host in [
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
            let d = rules.evaluate(host, None, 443, None, None);
            assert!(d.is_proxy, "expected default proxy for {host}, got {d:?}");
        }

        // Domestic & private/router domains must stay DIRECT
        for host in [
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
            let d = rules.evaluate(host, None, 443, None, None);
            assert!(!d.is_proxy, "expected DIRECT for {host}, got {d:?}");
        }

        // Telegram direct IP respects proxy_telegram_ip toggle
        let tg_ip: IpAddr = "149.154.167.51".parse().unwrap();
        assert!(rules.evaluate("", Some(tg_ip), 443, None, None).is_proxy);
        cfg.rules.proxy_telegram_ip = false;
        let rules_no_tg = RuleEngine::compile(&cfg, HashMap::new());
        assert!(!rules_no_tg.evaluate("", Some(tg_ip), 443, None, None).is_proxy);

        // BypassCn & Global direct-IP routing (CN vs APNIC neighbors vs private LAN)
        cfg.rules.preset = RulePreset::BypassCn;
        let bypass_rules = RuleEngine::compile(&cfg, HashMap::new());
        assert!(!bypass_rules.evaluate("", Some("223.5.5.5".parse().unwrap()), 443, None, None).is_proxy);
        assert!(bypass_rules.evaluate("", Some("111.87.1.1".parse().unwrap()), 443, None, None).is_proxy);
        assert!(bypass_rules.evaluate("", Some("14.1.1.1".parse().unwrap()), 443, None, None).is_proxy);
        assert!(!bypass_rules.evaluate("", Some("192.168.5.1".parse().unwrap()), 443, None, None).is_proxy);

        cfg.rules.preset = RulePreset::Global;
        let global_rules = RuleEngine::compile(&cfg, HashMap::new());
        assert!(global_rules.evaluate("", Some("223.5.5.5".parse().unwrap()), 443, None, None).is_proxy);
        assert!(global_rules.evaluate("", Some("1.1.1.1".parse().unwrap()), 443, None, None).is_proxy);
        assert!(!global_rules.evaluate("", Some("192.168.5.1".parse().unwrap()), 443, None, None).is_proxy);

        // Multi-wildcard fake-ip-filter matching
        assert!(match_wildcard("*.lan", "nas.lan"));
        assert!(!match_wildcard("*.lan", "a.b.lan"));
        assert!(match_wildcard("+.ntp.org", "0.pool.ntp.org"));
        assert!(match_wildcard("+.stun.*.*", "stun.l.google.com"));
        assert!(match_wildcard("+.stun.*.*", "sub.stun.l.google.com"));
        assert!(match_wildcard("*.*.ntp.org", "0.cn.ntp.org"));
        assert!(!match_wildcard("time.*.com", "time.com"));
    }
}
