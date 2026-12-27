use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock, RwLock};

/// Compact succinct LOUDS DomainSet matching MetaCubeX MRS v1 binary format.
/// Decodes lazily on demand so unused rule sets consume 0 bytes of RAM.
pub struct DomainSet {
    leaves: Vec<u64>,
    label_bitmap: Vec<u64>,
    labels: Vec<u8>,
    ranks: Vec<u32>,
    selects: Vec<u32>,
    #[allow(dead_code)]
    pub count: usize,
}

impl DomainSet {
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
        if raw.len() < 22 || &raw[0..5] != b"MRS\x01\x00" {
            return Err("invalid MRS header".into());
        }
        let count = u64::from_be_bytes(raw[5..13].try_into().unwrap()) as usize;
        let extra = u64::from_be_bytes(raw[13..21].try_into().unwrap()) as usize;
        if count == 0 || count > 500_000 || 21 + extra >= raw.len() {
            return Err("invalid MRS dimensions".into());
        }
        let payload = &raw[21 + extra..];
        if payload.is_empty() || payload[0] != 1 {
            return Err("unsupported MRS domain set version".into());
        }
        let mut pos = 1usize;

        let read_u64_be = |buf: &[u8], p: &mut usize| -> Result<u64, String> {
            if *p + 8 > buf.len() {
                return Err("MRS truncated".into());
            }
            let v = u64::from_be_bytes(buf[*p..*p + 8].try_into().unwrap());
            *p += 8;
            Ok(v)
        };

        let leaves_len = read_u64_be(payload, &mut pos)? as usize;
        if leaves_len == 0 || pos + leaves_len * 8 > payload.len() {
            return Err("MRS bad leaves length".into());
        }
        let mut leaves = Vec::with_capacity(leaves_len);
        for _ in 0..leaves_len {
            leaves.push(read_u64_be(payload, &mut pos)?);
        }

        let bm_len = read_u64_be(payload, &mut pos)? as usize;
        if bm_len == 0 || pos + bm_len * 8 > payload.len() {
            return Err("MRS bad bitmap length".into());
        }
        let mut label_bitmap = Vec::with_capacity(bm_len);
        for _ in 0..bm_len {
            label_bitmap.push(read_u64_be(payload, &mut pos)?);
        }

        let labels_len = read_u64_be(payload, &mut pos)? as usize;
        if labels_len == 0 || pos + labels_len > payload.len() {
            return Err("MRS bad labels length".into());
        }
        let labels = payload[pos..pos + labels_len].to_vec();

        // Build compact rank (per 64-bit word) and select (every 32nd 1-bit) indexes.
        let mut ranks = Vec::with_capacity(bm_len + 1);
        let mut selects = Vec::new();
        let mut total_ones: u32 = 0;
        for (w_idx, &word) in label_bitmap.iter().enumerate() {
            ranks.push(total_ones);
            let mut w = word;
            while w != 0 {
                let tz = w.trailing_zeros();
                if total_ones & 31 == 0 {
                    selects.push((w_idx as u32) * 64 + tz);
                }
                total_ones += 1;
                w &= w - 1;
            }
        }
        ranks.push(total_ones);

        Ok(Self {
            leaves,
            label_bitmap,
            labels,
            ranks,
            selects,
            count,
        })
    }

    #[inline]
    fn get_bit(bm: &[u64], i: usize) -> bool {
        let w = i >> 6;
        w < bm.len() && (bm[w] & (1u64 << (i & 63))) != 0
    }

    #[inline]
    fn rank1(&self, i: usize) -> usize {
        let w = i >> 6;
        if w >= self.label_bitmap.len() {
            return *self.ranks.last().unwrap_or(&0) as usize;
        }
        let base = self.ranks[w] as usize;
        let bit = i & 63;
        if bit == 0 {
            return base;
        }
        let mask = (1u64 << bit) - 1;
        base + (self.label_bitmap[w] & mask).count_ones() as usize
    }

    #[inline]
    fn count_zeros(&self, i: usize) -> usize {
        i - self.rank1(i)
    }

    #[inline]
    fn select_ith_one(&self, i: usize) -> usize {
        let block = i >> 5;
        let bit_pos = if block < self.selects.len() {
            self.selects[block] as usize
        } else {
            return self.label_bitmap.len() * 64;
        };
        let mut rem = i & 31;
        if rem == 0 {
            return bit_pos;
        }
        let mut w_idx = bit_pos >> 6;
        let mut word = self.label_bitmap[w_idx] & (!0u64 << (bit_pos & 63));
        // Clear the starting bit itself since rem > 0 counts after it
        word &= word - 1;
        loop {
            let ones = word.count_ones() as usize;
            if rem <= ones {
                for _ in 1..rem {
                    word &= word - 1;
                }
                return (w_idx << 6) + word.trailing_zeros() as usize;
            }
            rem -= ones;
            w_idx += 1;
            if w_idx >= self.label_bitmap.len() {
                return self.label_bitmap.len() * 64;
            }
            word = self.label_bitmap[w_idx];
        }
    }

    /// Exact match semantics of Mihomo `DomainSet.Has(domain)`.
    pub fn has(&self, key: &str) -> bool {
        let bytes = key.as_bytes();
        let len = bytes.len();
        if len == 0 {
            return false;
        }
        let rev_lower = |i: usize| -> u8 { bytes[len - 1 - i].to_ascii_lowercase() };

        let mut node_id: usize = 0;
        let mut bm_idx: usize = 0;
        let mut stack: Vec<(usize, usize)> = Vec::new();
        let mut i: usize = 0;

        'outer: while i < len {
            let c = rev_lower(i);
            loop {
                if Self::get_bit(&self.label_bitmap, bm_idx) {
                    let mut restored = false;
                    while let Some((cursor_bm, cursor_idx)) = stack.pop() {
                        let next_node_id = self.count_zeros(cursor_bm + 1);
                        let mut j = cursor_idx;
                        while j < len && rev_lower(j) != b'.' {
                            j += 1;
                        }
                        if j == len {
                            if Self::get_bit(&self.leaves, next_node_id) {
                                return true;
                            }
                            continue;
                        }
                        if next_node_id == 0 {
                            continue;
                        }
                        let mut next_bm = self.select_ith_one(next_node_id - 1) + 1;
                        while !Self::get_bit(&self.label_bitmap, next_bm) {
                            let lbl_idx = next_bm - next_node_id;
                            if lbl_idx < self.labels.len() && self.labels[lbl_idx] == b'.' {
                                bm_idx = next_bm;
                                node_id = next_node_id;
                                i = j;
                                restored = true;
                                break;
                            }
                            next_bm += 1;
                        }
                        if restored {
                            break;
                        }
                    }
                    if restored {
                        continue 'outer;
                    }
                    return false;
                }
                let lbl_idx = bm_idx - node_id;
                if lbl_idx >= self.labels.len() {
                    return false;
                }
                let lbl = self.labels[lbl_idx];
                if lbl == b'+' {
                    return true;
                } else if lbl == b'*' {
                    stack.push((bm_idx, i));
                } else if lbl == c {
                    break;
                }
                bm_idx += 1;
            }
            node_id = bm_idx - node_id + 1;
            if i == len - 1 {
                if Self::get_bit(&self.leaves, node_id) {
                    return true;
                }
                if stack.is_empty() {
                    return false;
                }
                bm_idx = self.select_ith_one(node_id);
                continue 'outer;
            }
            bm_idx = self.select_ith_one(node_id - 1) + 1;
            i += 1;
        }
        Self::get_bit(&self.leaves, node_id)
    }
}

pub struct GeoCatalog {
    cache: RwLock<HashMap<String, Arc<DomainSet>>>,
}

static CATALOG: OnceLock<GeoCatalog> = OnceLock::new();

pub fn catalog() -> &'static GeoCatalog {
    CATALOG.get_or_init(|| GeoCatalog {
        cache: RwLock::new(HashMap::new()),
    })
}

fn embedded_mrs_bytes(name: &str) -> Option<&'static [u8]> {
    match name {
        "cn" => Some(include_bytes!("../geosite/cn.mrs")),
        "private" => Some(include_bytes!("../geosite/private.mrs")),
        "proxy" => Some(include_bytes!("../geosite/proxy.mrs")),
        "ai" => Some(include_bytes!("../geosite/ai.mrs")),
        "copilot" => Some(include_bytes!("../geosite/copilot.mrs")),
        "gemini" => Some(include_bytes!("../geosite/gemini.mrs")),
        "games" => Some(include_bytes!("../geosite/games.mrs")),
        "media" => Some(include_bytes!("../geosite/media.mrs")),
        "youtube" => Some(include_bytes!("../geosite/youtube.mrs")),
        "social" => Some(include_bytes!("../geosite/social.mrs")),
        "chat" => Some(include_bytes!("../geosite/chat.mrs")),
        "dev" => Some(include_bytes!("../geosite/dev.mrs")),
        "google" => Some(include_bytes!("../geosite/google.mrs")),
        _ => None,
    }
}

#[allow(dead_code)]
pub const EMBEDDED_SETS: &[&str] = &[
    "cn", "private", "proxy", "ai", "copilot", "gemini", "games", "media", "youtube", "social",
    "chat", "dev", "google",
];

impl GeoCatalog {
    pub fn get(&self, name: &str) -> Option<Arc<DomainSet>> {
        let key = name.to_ascii_lowercase();
        {
            let r = self.cache.read().unwrap();
            if let Some(ds) = r.get(&key) {
                return Some(ds.clone());
            }
        }
        let raw = embedded_mrs_bytes(&key)?;
        let ds = Arc::new(DomainSet::from_mrs_zstd(raw).ok()?);
        let mut w = self.cache.write().unwrap();
        w.insert(key, ds.clone());
        Some(ds)
    }

    pub fn has(&self, set_name: &str, domain: &str) -> bool {
        let key = set_name.to_ascii_lowercase();
        match key.as_str() {
            "telegram" => is_telegram_domain(domain),
            "geolocation-cn" => self.get("cn").map(|s| s.has(domain)).unwrap_or(false),
            "lan" => self.get("private").map(|s| s.has(domain)).unwrap_or(false),
            "geolocation-!cn" | "gfw" => {
                self.get("proxy").map(|s| s.has(domain)).unwrap_or(false)
            }
            "category-ai-!cn" | "openai" | "anthropic" | "claude" => {
                self.get("ai").map(|s| s.has(domain)).unwrap_or(false)
                    || self.get("gemini").map(|s| s.has(domain)).unwrap_or(false)
                    || self.get("copilot").map(|s| s.has(domain)).unwrap_or(false)
            }
            "google-gemini" => self.get("gemini").map(|s| s.has(domain)).unwrap_or(false),
            "github-copilot" => self.get("copilot").map(|s| s.has(domain)).unwrap_or(false),
            "category-games-!cn" | "steam" => {
                self.get("games").map(|s| s.has(domain)).unwrap_or(false)
            }
            "category-entertainment" | "netflix" | "disney" | "spotify" => {
                self.get("media").map(|s| s.has(domain)).unwrap_or(false)
            }
            "category-dev" | "github" => {
                self.get("dev").map(|s| s.has(domain)).unwrap_or(false)
            }
            "category-social-media-!cn" | "twitter" | "reddit" | "discord" => {
                self.get("social").map(|s| s.has(domain)).unwrap_or(false)
            }
            "category-communication" => {
                self.get("chat").map(|s| s.has(domain)).unwrap_or(false)
            }
            _ => self.get(&key).map(|s| s.has(domain)).unwrap_or(false),
        }
    }

    pub fn loaded_sets(&self) -> Vec<String> {
        self.cache.read().unwrap().keys().cloned().collect()
    }

    pub fn lock_info() -> serde_json::Value {
        serde_json::from_slice(include_bytes!("../geosite/lock.json"))
            .unwrap_or_else(|_| serde_json::json!({}))
    }
}

pub fn is_telegram_domain(domain: &str) -> bool {
    const TG: &[&str] = &[
        "telegram.org",
        "t.me",
        "telegra.ph",
        "telegram.me",
        "telesco.pe",
        "tdesktop.com",
        "cdn-telegram.org",
        "tx.me",
    ];
    let d = domain.trim_end_matches('.').to_ascii_lowercase();
    TG.iter().any(|s| d == *s || d.ends_with(&format!(".{s}")))
}

/// Official Telegram IPv4 ranges (matches manifest redirect_cidrs).
pub const TELEGRAM_CIDRS: &[([u8; 4], u8)] = &[
    ([91, 108, 56, 0], 22),
    ([91, 108, 4, 0], 22),
    ([91, 108, 8, 0], 22),
    ([91, 108, 16, 0], 22),
    ([91, 108, 12, 0], 22),
    ([149, 154, 160, 0], 20),
    ([91, 105, 192, 0], 23),
    ([91, 108, 20, 0], 22),
    ([185, 76, 151, 0], 24),
];

pub fn is_telegram_ip(ip: IpAddr) -> bool {
    let IpAddr::V4(v4) = ip else {
        return false;
    };
    let val = u32::from(v4);
    for &(net, prefix) in TELEGRAM_CIDRS {
        let mask = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        if (val & mask) == (u32::from(Ipv4Addr::from(net)) & mask) {
            return true;
        }
    }
    false
}

/// Sorted inclusive IPv4/IPv6 range set decoded lazily from MetaCubeX MRS v1 IP-CIDR format.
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

fn geoip_cn_set() -> &'static IpCidrSet {
    static CN_IP: OnceLock<IpCidrSet> = OnceLock::new();
    CN_IP.get_or_init(|| {
        IpCidrSet::from_mrs_zstd(include_bytes!("../geosite/geoip-cn.mrs"))
            .unwrap_or(IpCidrSet {
                v4: Vec::new(),
                v6: Vec::new(),
            })
    })
}

pub fn match_geoip(code: &str, ip: IpAddr) -> bool {
    let c = code.to_ascii_uppercase();
    match c.as_str() {
        "PRIVATE" | "LAN" => !crate::netutil::is_public_ip(ip),
        "TELEGRAM" => is_telegram_ip(ip),
        "CN" => geoip_cn_set().contains(ip),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mrs_embedded_sets_decode_and_match() {
        let cat = catalog();
        assert!(cat.has("cn", "www.baidu.com"));
        assert!(cat.has("cn", "qq.com"));
        assert!(cat.has("geolocation-cn", "www.baidu.com"));
        assert!(!cat.has("cn", "www.google.com"));
        assert!(cat.has("google", "www.google.com"));
        assert!(cat.has("proxy", "github.com"));
        assert!(cat.has("private", "router.local"));
        assert!(cat.has("lan", "router.local"));
        assert!(cat.has("ai", "api.openai.com"));
        assert!(cat.has("category-ai-!cn", "gemini.google.com"));
        assert!(cat.has("google-gemini", "gemini.google.com"));
        assert!(cat.has("github-copilot", "api.githubcopilot.com"));
        assert!(cat.has("youtube", "www.youtube.com"));
    }

    #[test]
    fn geoip_cn_mrs_distinguishes_china_from_apnic_neighbors() {
        // Domestic China IPv4 & IPv6
        for cn_ip in ["223.5.5.5", "114.114.114.114", "180.76.76.76", "2400:3200::1"] {
            assert!(
                match_geoip("CN", cn_ip.parse().unwrap()),
                "expected CN match for {cn_ip}"
            );
        }
        // Global & neighboring APNIC IPs (previously false-positived by coarse /9 blocks)
        for foreign_ip in [
            "1.1.1.1",
            "8.8.8.8",
            "111.87.1.1",
            "14.1.1.1",
            "2606:4700:4700::1111",
        ] {
            assert!(
                !match_geoip("CN", foreign_ip.parse().unwrap()),
                "unexpected CN false positive for {foreign_ip}"
            );
        }
    }
}
