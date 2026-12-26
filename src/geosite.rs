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
        if key == "telegram" {
            return is_telegram_domain(domain);
        }
        if key == "geolocation-!cn" || key == "gfw" {
            return self.get("proxy").map(|s| s.has(domain)).unwrap_or(false);
        }
        if key == "category-ai-!cn" || key == "openai" || key == "anthropic" {
            return self.get("ai").map(|s| s.has(domain)).unwrap_or(false)
                || self.get("gemini").map(|s| s.has(domain)).unwrap_or(false)
                || self.get("copilot").map(|s| s.has(domain)).unwrap_or(false);
        }
        self.get(&key).map(|s| s.has(domain)).unwrap_or(false)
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

/// Major Chinese ISP / Cloud IPv4 blocks for lightweight zero-overhead GEOIP,CN matching.
const CN_CORE_CIDRS: &[([u8; 4], u8)] = &[
    ([1, 0, 1, 0], 24),
    ([1, 0, 2, 0], 23),
    ([1, 0, 8, 0], 21),
    ([1, 0, 32, 0], 19),
    ([1, 1, 0, 0], 24),
    ([1, 2, 0, 0], 16),
    ([1, 4, 0, 0], 16),
    ([1, 8, 0, 0], 16),
    ([1, 12, 0, 0], 14),
    ([1, 24, 0, 0], 13),
    ([1, 48, 0, 0], 13),
    ([1, 56, 0, 0], 13),
    ([1, 68, 0, 0], 14),
    ([1, 80, 0, 0], 13),
    ([1, 88, 0, 0], 14),
    ([1, 92, 0, 0], 14),
    ([1, 180, 0, 0], 14),
    ([1, 188, 0, 0], 14),
    ([1, 192, 0, 0], 13),
    ([14, 0, 0, 0], 10),
    ([27, 0, 0, 0], 11),
    ([27, 36, 0, 0], 14),
    ([27, 40, 0, 0], 13),
    ([27, 148, 0, 0], 14),
    ([27, 152, 0, 0], 13),
    ([27, 184, 0, 0], 13),
    ([36, 0, 0, 0], 10),
    ([39, 64, 0, 0], 11),
    ([39, 96, 0, 0], 12),
    ([39, 128, 0, 0], 10),
    ([42, 0, 0, 0], 10),
    ([42, 80, 0, 0], 12),
    ([42, 120, 0, 0], 14),
    ([42, 192, 0, 0], 14),
    ([47, 92, 0, 0], 14),
    ([47, 96, 0, 0], 11),
    ([49, 64, 0, 0], 11),
    ([58, 16, 0, 0], 12),
    ([58, 32, 0, 0], 11),
    ([58, 208, 0, 0], 12),
    ([58, 240, 0, 0], 12),
    ([59, 32, 0, 0], 11),
    ([59, 64, 0, 0], 11),
    ([60, 0, 0, 0], 11),
    ([60, 160, 0, 0], 11),
    ([60, 192, 0, 0], 10),
    ([61, 128, 0, 0], 10),
    ([61, 232, 0, 0], 13),
    ([101, 0, 0, 0], 10),
    ([101, 64, 0, 0], 11),
    ([101, 128, 0, 0], 10),
    ([101, 192, 0, 0], 10),
    ([106, 0, 0, 0], 10),
    ([106, 64, 0, 0], 10),
    ([110, 0, 0, 0], 9),
    ([111, 0, 0, 0], 10),
    ([111, 128, 0, 0], 10),
    ([111, 192, 0, 0], 10),
    ([112, 0, 0, 0], 10),
    ([112, 64, 0, 0], 10),
    ([112, 192, 0, 0], 10),
    ([113, 0, 0, 0], 9),
    ([113, 192, 0, 0], 10),
    ([114, 0, 0, 0], 9),
    ([114, 192, 0, 0], 10),
    ([115, 0, 0, 0], 9),
    ([115, 192, 0, 0], 10),
    ([116, 0, 0, 0], 10),
    ([116, 128, 0, 0], 10),
    ([116, 192, 0, 0], 10),
    ([117, 0, 0, 0], 9),
    ([117, 128, 0, 0], 10),
    ([118, 0, 0, 0], 9),
    ([118, 128, 0, 0], 10),
    ([119, 0, 0, 0], 10),
    ([119, 128, 0, 0], 10),
    ([120, 0, 0, 0], 10),
    ([120, 192, 0, 0], 10),
    ([121, 0, 0, 0], 10),
    ([121, 192, 0, 0], 10),
    ([122, 0, 0, 0], 10),
    ([122, 64, 0, 0], 10),
    ([122, 192, 0, 0], 10),
    ([123, 0, 0, 0], 9),
    ([123, 128, 0, 0], 10),
    ([124, 0, 0, 0], 10),
    ([124, 128, 0, 0], 10),
    ([124, 192, 0, 0], 10),
    ([125, 0, 0, 0], 10),
    ([125, 64, 0, 0], 10),
    ([139, 128, 0, 0], 10),
    ([139, 192, 0, 0], 10),
    ([140, 143, 0, 0], 16),
    ([140, 205, 0, 0], 16),
    ([140, 206, 0, 0], 15),
    ([140, 240, 0, 0], 12),
    ([153, 0, 0, 0], 10),
    ([171, 0, 0, 0], 9),
    ([175, 0, 0, 0], 10),
    ([180, 64, 0, 0], 10),
    ([180, 128, 0, 0], 10),
    ([182, 0, 0, 0], 9),
    ([183, 0, 0, 0], 9),
    ([183, 128, 0, 0], 10),
    ([183, 192, 0, 0], 10),
    ([202, 96, 0, 0], 12),
    ([202, 112, 0, 0], 12),
    ([210, 0, 0, 0], 11),
    ([210, 32, 0, 0], 12),
    ([211, 64, 0, 0], 10),
    ([211, 136, 0, 0], 13),
    ([211, 144, 0, 0], 12),
    ([218, 0, 0, 0], 10),
    ([218, 64, 0, 0], 10),
    ([218, 192, 0, 0], 11),
    ([219, 128, 0, 0], 11),
    ([219, 216, 0, 0], 13),
    ([220, 160, 0, 0], 11),
    ([220, 192, 0, 0], 11),
    ([221, 0, 0, 0], 11),
    ([221, 128, 0, 0], 11),
    ([221, 192, 0, 0], 10),
    ([222, 0, 0, 0], 10),
    ([222, 64, 0, 0], 10),
    ([222, 128, 0, 0], 10),
    ([222, 192, 0, 0], 10),
    ([223, 0, 0, 0], 10),
    ([223, 64, 0, 0], 10),
    ([223, 128, 0, 0], 10),
    ([223, 192, 0, 0], 10),
];

pub fn match_geoip(code: &str, ip: IpAddr) -> bool {
    let c = code.to_ascii_uppercase();
    match c.as_str() {
        "PRIVATE" | "LAN" => !crate::netutil::is_public_ip(ip),
        "TELEGRAM" => is_telegram_ip(ip),
        "CN" => {
            if let IpAddr::V4(v4) = ip {
                let val = u32::from(v4);
                for &(net, prefix) in CN_CORE_CIDRS {
                    let mask = !0u32 << (32 - prefix);
                    if (val & mask) == (u32::from(Ipv4Addr::from(net)) & mask) {
                        return true;
                    }
                }
            }
            false
        }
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
        assert!(!cat.has("cn", "www.google.com"));
        assert!(cat.has("google", "www.google.com"));
        assert!(cat.has("proxy", "github.com"));
        assert!(cat.has("private", "router.local"));
        assert!(cat.has("ai", "api.openai.com"));
        assert!(cat.has("youtube", "www.youtube.com"));
    }
}
