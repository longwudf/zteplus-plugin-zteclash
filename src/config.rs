use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;

pub const MAX_CONFIG_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SOURCES: usize = 8;
#[allow(dead_code)]
pub const MAX_NODES_TOTAL: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RunMode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl RunMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            RunMode::Rule => "rule",
            RunMode::Global => "global",
            RunMode::Direct => "direct",
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            RunMode::Rule => "规则模式",
            RunMode::Global => "全局模式",
            RunMode::Direct => "直连模式",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RulePreset {
    #[default]
    Community,
    BypassCn,
    Global,
    Custom,
}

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
        let is_valid_sni = |s: &str| {
            !s.is_empty() && rustls::pki_types::ServerName::try_from(s).is_ok()
        };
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
            || (self.kind == "ss" && self.plugin.as_deref() == Some("v2ray-plugin") && self.plugin_tls)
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertBinding {
    pub endpoint: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DownloadOptions {
    #[serde(default)]
    pub family: String,
    #[serde(default)]
    pub via_proxy: bool,
    #[serde(default)]
    pub user_agent: String,
    #[serde(default)]
    pub follow_https: bool,
    #[serde(default)]
    pub redirect_host: String,
    #[serde(default)]
    pub custom_headers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubscriptionUsage {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionSource {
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
            imported_groups: Vec::new(),
            pins: HashMap::new(),
            skip_verify: HashMap::new(),
            allow_skip_verify: false,
            include_filter: String::new(),
            exclude_filter: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum GroupKind {
    #[default]
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum LoadBalanceStrategy {
    #[default]
    ConsistentHashing,
    RoundRobin,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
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
pub struct RuleProviderConfig {
    pub name: String,
    pub url: String,
    #[serde(default = "default_behavior")]
    pub behavior: String, // domain | ipcidr | classical
    #[serde(default = "default_provider_interval")]
    pub interval_hours: u32,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub count: usize,
}

fn default_behavior() -> String {
    "domain".to_string()
}
fn default_provider_interval() -> u32 {
    24
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRule {
    pub kind: String, // DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, DOMAIN-REGEX, GEOSITE, GEOIP, IP-CIDR, DST-PORT, SRC-IP-CIDR, SRC-MAC, RULE-SET, MATCH
    pub value: String,
    pub target: String, // Proxy group name, node name, DIRECT, REJECT, REJECT-DROP
    #[serde(default)]
    pub no_resolve: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleConfig {
    #[serde(default)]
    pub preset: RulePreset,
    #[serde(default = "default_true")]
    pub builtin_proxy_list: bool,
    #[serde(default)]
    pub direct_games: bool,
    #[serde(default = "default_true")]
    pub proxy_telegram_ip: bool,
    #[serde(default)]
    pub app_groups: HashMap<String, String>, // category_id -> group/node/DIRECT/REJECT
    #[serde(default)]
    pub extra_proxy: Vec<String>,
    #[serde(default)]
    pub extra_direct: Vec<String>,
    #[serde(default)]
    pub custom_rules: Vec<CustomRule>,
    #[serde(default)]
    pub providers: Vec<RuleProviderConfig>,
}

impl Default for RuleConfig {
    fn default() -> Self {
        Self {
            preset: RulePreset::Community,
            builtin_proxy_list: true,
            direct_games: false,
            proxy_telegram_ip: true,
            app_groups: HashMap::new(),
            extra_proxy: Vec::new(),
            extra_direct: Vec::new(),
            custom_rules: Vec::new(),
            providers: Vec::new(),
        }
    }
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
pub struct SniffConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub sniff_tls: bool,
    #[serde(default = "default_true")]
    pub sniff_http: bool,
    #[serde(default)]
    pub override_destination: bool,
    #[serde(default)]
    pub skip_domains: Vec<String>,
}

impl Default for SniffConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            sniff_tls: true,
            sniff_http: true,
            override_destination: true,
            skip_domains: vec!["Mijia Cloud".into()],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MixedConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_mixed_port")]
    pub port: u16,
    #[serde(default)]
    pub allow_lan: bool, // true = any LAN device; false = restrict to single allowed_client
    #[serde(default)]
    pub allowed_client: String,
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default = "default_mixed_user")]
    pub username: String,
    #[serde(default)]
    pub password_sha256: String,
    #[serde(default)]
    pub use_rules: bool, // true = route through Clash rule engine; false = force exit_target
    #[serde(default)]
    pub exit_target: String, // group or node name (empty = default PROXY group)
}

impl Default for MixedConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 7890,
            allow_lan: true,
            allowed_client: String::new(),
            require_auth: false,
            username: default_mixed_user(),
            password_sha256: String::new(),
            use_rules: true,
            exit_target: String::new(),
        }
    }
}

fn default_mixed_port() -> u16 {
    7890
}
fn default_mixed_user() -> String {
    "zteclash".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRule {
    pub key: String, // MAC (aa:bb:cc:dd:ee:ff) or LAN IPv4
    #[serde(default)]
    pub label: String,
    pub target: String, // DIRECT, REJECT, or group/node name
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficControlConfig {
    #[serde(default = "default_lan_ac_mode")]
    pub lan_ac_mode: String, // off | blacklist | whitelist
    #[serde(default)]
    pub common_ports: Vec<u16>, // empty = proxy all ports
    #[serde(default)]
    pub wan_bypass_ips: Vec<String>,
    #[serde(default)]
    pub wan_bypass_ports: Vec<u16>,
}

fn default_lan_ac_mode() -> String {
    "off".to_string()
}

impl Default for TrafficControlConfig {
    fn default() -> Self {
        Self {
            lan_ac_mode: default_lan_ac_mode(),
            common_ports: Vec::new(),
            wan_bypass_ips: Vec::new(),
            wan_bypass_ports: Vec::new(),
        }
    }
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
            mixed: MixedConfig::default(),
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

        // Only update the dedicated auto-managed active-subscription group.
        // Never mutate or clear any user-created / user-edited UrlTest group!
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

        // Ensure default group (or first Select group) includes and selects the managed group
        // without removing any user-created custom groups already present in sg.proxies.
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

    /// Merge groups from a newly imported subscription without wiping existing custom groups.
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
            && self.groups.iter().all(|g| {
                !g.managed_active_sub && g.source_id.is_none() && g.filter.is_none()
            });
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
        if self.effective_pin(src, node).is_some() {
            return false;
        }
        if node.skip_cert_verify_requested && (src.allow_skip_verify || self.allow_insecure_nodes) {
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
            return Err("配置文件超过 512 KiB 限制".into());
        }
        let mut cfg: AppConfig =
            serde_json::from_slice(&raw).map_err(|e| format!("解析配置失败: {e}"))?;
        cfg.ensure_default_groups();
        Ok(cfg)
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        let data = serde_json::to_vec(self).map_err(|e| format!("序列化配置失败: {e}"))?;
        if data.len() > MAX_CONFIG_BYTES {
            return Err("配置超过 512 KiB 上限，请精简订阅或规则".into());
        }
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let _ = fs::create_dir_all(dir);
        let tmp = dir.join(format!(".config-{}.tmp", std::process::id()));
        let mut f = fs::File::create(&tmp).map_err(|e| format!("创建临时文件失败: {e}"))?;
        f.write_all(&data)
            .and_then(|_| f.sync_all())
            .map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("写入配置失败: {e}")
            })?;
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("替换配置文件失败: {e}")
        })?;
        Ok(())
    }

    // Update all routing references in the same transaction as the group list.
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

        // Activating a disabled subscription re-enables it and scopes the UrlTest group
        let auto = cfg.activate_source(Some("sub_b")).unwrap();
        assert_eq!(cfg.active_source_id.as_deref(), Some("sub_b"));
        assert!(cfg.sources[1].enabled);
        let ag = cfg.groups.iter().find(|g| g.name == auto).unwrap();
        assert_eq!(ag.source_id.as_deref(), Some("sub_b"));
        assert!(!ag.include_all);

        // Switching to merged mode (None) sets include_all = true and clears source_id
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

        // User creates two custom preferred url-test groups (one filtered, one hand-picked)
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

        // Switch sub_a -> sub_b -> None -> sub_a
        let managed = cfg.activate_source(Some("sub_a")).unwrap();
        assert_eq!(managed, "⚡ 当前订阅优选");
        let _ = cfg.activate_source(Some("sub_b")).unwrap();
        let _ = cfg.activate_source(None).unwrap();
        let _ = cfg.activate_source(Some("sub_a")).unwrap();

        // Both user custom preferred groups MUST be 100% intact!
        let hk = cfg.groups.iter().find(|g| g.name == "香港优选").unwrap();
        assert_eq!(hk.source_id.as_deref(), Some("sub_a"));
        assert_eq!(hk.filter.as_deref(), Some("HK|香港"));
        assert!(!hk.include_all);
        assert!(!hk.managed_active_sub);

        let custom_auto = cfg.groups.iter().find(|g| g.name == "⚡ 自动选优").unwrap();
        assert_eq!(custom_auto.proxies, vec!["node-1", "node-2"]);
        assert!(!custom_auto.include_all);
        assert!(!custom_auto.managed_active_sub);

        // Main Select group still contains 香港优选 AND the managed group
        assert!(cfg.groups[0].proxies.contains(&"香港优选".to_string()));
        assert!(cfg.groups[0].proxies.contains(&"⚡ 当前订阅优选".to_string()));

        // Importing another subscription with import_groups=true merges without wiping custom groups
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
