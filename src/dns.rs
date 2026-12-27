use crate::config::{DnsConfig, RunMode};
use crate::netutil::{dial_tcp_resolved, skip_dns_name};
use crate::rules::{is_private_domain, match_wildcard, RuleEngine};
use crate::transport::wrap_tls;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

pub const FAKE_POOL_TARGET: usize = 4096;
pub const FAKE_POOL_LIMIT: usize = 5120;
const FAKE_TTL_SECS: u32 = 15;
const DIRECT_MODE_TTL: u32 = 1;
const DIRECT_RULE_TTL: u32 = 5;
const MAPPING_GRACE: Duration = Duration::from_secs(60);

struct FakeEntry {
    domain: String,
    #[allow(dead_code)]
    ip: Ipv4Addr,
    last_used: Instant,
    pins: usize,
}

pub struct FakeIpPool {
    by_domain: HashMap<String, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, FakeEntry>,
    order: VecDeque<Ipv4Addr>,
    next_cursor: u16,
    pub pool_full_count: u64,
}

impl FakeIpPool {
    pub fn new() -> Self {
        Self {
            by_domain: HashMap::new(),
            by_ip: HashMap::new(),
            order: VecDeque::new(),
            next_cursor: rand::random::<u16>(),
            pool_full_count: 0,
        }
    }

    pub fn assign(&mut self, domain: &str) -> Option<Ipv4Addr> {
        let now = Instant::now();
        if let Some(&ip) = self.by_domain.get(domain) {
            if let Some(entry) = self.by_ip.get_mut(&ip) {
                entry.last_used = now;
            }
            return Some(ip);
        }

        // Reclaim up to 8 idle entries when above target
        for _ in 0..8 {
            if self.by_ip.len() < FAKE_POOL_TARGET {
                break;
            }
            let Some(cand) = self.order.pop_front() else {
                break;
            };
            let evict = self
                .by_ip
                .get(&cand)
                .map(|e| e.pins == 0 && now.duration_since(e.last_used) >= MAPPING_GRACE)
                .unwrap_or(true);
            if evict {
                if let Some(old) = self.by_ip.remove(&cand) {
                    self.by_domain.remove(&old.domain);
                }
            } else {
                self.order.push_back(cand);
                if self.by_ip.len() >= FAKE_POOL_LIMIT {
                    self.pool_full_count += 1;
                    return None;
                }
                break;
            }
        }
        if self.by_ip.len() >= FAKE_POOL_LIMIT {
            self.pool_full_count += 1;
            return None;
        }

        for _ in 0..65536 {
            self.next_cursor = self.next_cursor.wrapping_add(1);
            let hi = (self.next_cursor >> 8) as u8;
            let lo = (self.next_cursor & 0xff) as u8;
            if lo == 0 || lo == 255 {
                continue;
            }
            let ip = Ipv4Addr::new(198, 18, hi, lo);
            if !self.by_ip.contains_key(&ip) {
                self.by_domain.insert(domain.to_string(), ip);
                self.by_ip.insert(
                    ip,
                    FakeEntry {
                        domain: domain.to_string(),
                        ip,
                        last_used: now,
                        pins: 0,
                    },
                );
                self.order.push_back(ip);
                return Some(ip);
            }
        }
        None
    }

    pub fn lookup_and_pin(&mut self, ip: Ipv4Addr) -> Option<String> {
        let entry = self.by_ip.get_mut(&ip)?;
        entry.pins += 1;
        entry.last_used = Instant::now();
        Some(entry.domain.clone())
    }

    pub fn unpin(&mut self, ip: Ipv4Addr) {
        if let Some(entry) = self.by_ip.get_mut(&ip) {
            entry.pins = entry.pins.saturating_sub(1);
            entry.last_used = Instant::now();
        }
    }

    pub fn flush(&mut self) -> usize {
        let before = self.by_ip.len();
        self.by_ip.retain(|_, e| e.pins > 0);
        self.by_domain.retain(|_, ip| self.by_ip.contains_key(ip));
        self.order.retain(|ip| self.by_ip.contains_key(ip));
        before.saturating_sub(self.by_ip.len())
    }

    pub fn len(&self) -> usize {
        self.by_ip.len()
    }
}

struct CachedDns {
    raw_answer: Vec<u8>,
    stored_at: Instant,
    lifetime: Duration,
}

struct DnsPolicy {
    config: DnsConfig,
    rules: Arc<RuleEngine>,
}

pub struct DnsServerState {
    pub upstream_dns: SocketAddr,
    policy: watch::Sender<Arc<DnsPolicy>>,
    pub fake_pool: Mutex<FakeIpPool>,
    cache: Mutex<HashMap<(String, u16), CachedDns>>,
    pub hits_proxy: AtomicU64,
    pub hits_direct: AtomicU64,
    pub cache_hits: AtomicU64,
    pub retries_tcp: AtomicU64,
    pub failures: AtomicU64,
}

// Most specific matching policy wins, independently of HashMap iteration order.
fn nameserver<'a>(cfg: &'a DnsConfig, domain: &str) -> Option<&'a str> {
    cfg.nameserver_policy.iter()
        .filter(|(pattern, _)| match_wildcard(pattern, domain))
        .max_by_key(|(p, _)| (p.as_str() == domain, p.trim_start_matches(['+', '*', '.']).len(), p.as_str()))
        .map(|(_, server)| server.as_str())
}

impl DnsServerState {
    pub fn new(upstream_dns: SocketAddr, dns_cfg: DnsConfig, rules: Arc<RuleEngine>) -> Self {
        Self {
            upstream_dns,
            policy: watch::channel(Arc::new(DnsPolicy { config: dns_cfg, rules })).0,
            fake_pool: Mutex::new(FakeIpPool::new()),
            cache: Mutex::new(HashMap::new()),
            hits_proxy: AtomicU64::new(0),
            hits_direct: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            retries_tcp: AtomicU64::new(0),
            failures: AtomicU64::new(0),
        }
    }

    pub fn update(&self, dns_cfg: DnsConfig, rules: Arc<RuleEngine>) {
        {
            let old = self.policy.borrow();
            let prev = &old.config;
            let same_default = prev.custom_upstreams == dns_cfg.custom_upstreams;
            if !same_default || prev.nameserver_policy != dns_cfg.nameserver_policy
                || prev.fallback_upstreams != dns_cfg.fallback_upstreams || prev.hosts != dns_cfg.hosts
            {
                self.cache.lock().unwrap().retain(|(domain, _), _| {
                    let server = nameserver(&dns_cfg, domain);
                    prev.fallback_upstreams == dns_cfg.fallback_upstreams
                        && prev.hosts.get(domain) == dns_cfg.hosts.get(domain)
                        && (server.is_some() || same_default)
                        && nameserver(prev, domain) == server
                });
            }
        }
        self.policy.send_replace(Arc::new(DnsPolicy { config: dns_cfg, rules }));
    }

    pub fn flush_cache(&self) -> (usize, usize) {
        let c = {
            let mut g = self.cache.lock().unwrap();
            let n = g.len();
            g.clear();
            n
        };
        let f = self.fake_pool.lock().unwrap().flush();
        (c, f)
    }

    pub fn cache_len(&self) -> usize {
        self.cache.lock().unwrap().len()
    }

    pub async fn handle_query(&self, req: &[u8]) -> Option<Vec<u8>> {
        // Cancel an in-flight lookup on a policy change. A paused real lookup
        // must not delay or overwrite a new Fake-IP answer after resume.
        let mut policy = self.policy.subscribe();
        loop {
            let snapshot = policy.borrow_and_update().clone();
            tokio::select! {
                biased;
                _ = policy.changed() => continue,
                answer = self.resolve_question(req, &snapshot) => return answer,
            }
        }
    }

    async fn resolve_question(&self, req: &[u8], policy: &DnsPolicy) -> Option<Vec<u8>> {
        if req.len() < 12 {
            return None;
        }
        let txid = [req[0], req[1]];
        let qdcount = u16::from_be_bytes([req[4], req[5]]);
        if qdcount < 1 {
            return Some(build_empty_resp(req, 1)); // FORMERR
        }
        let (qname, next_pos) = parse_qname(req, 12)?;
        if next_pos + 4 > req.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([req[next_pos], req[next_pos + 1]]);
        let qclass = u16::from_be_bytes([req[next_pos + 2], req[next_pos + 3]]);
        let q_end = next_pos + 4;
        let domain = qname.trim_end_matches('.').to_ascii_lowercase();

        let dns_cfg = &policy.config;
        let rules = &policy.rules;

        // 1. Custom Hosts table (OpenClash Custom Hosts!)
        if qclass == 1 {
            if let Some(ip_str) = dns_cfg.hosts.get(&domain) {
                if let Ok(ip) = ip_str.trim().parse::<IpAddr>() {
                    match (qtype, ip) {
                        (1, IpAddr::V4(v4)) => {
                            return Some(build_a_resp(&req[..q_end], v4, 60));
                        }
                        (28, IpAddr::V6(v6)) => {
                            return Some(build_aaaa_resp(&req[..q_end], v6, 60));
                        }
                        (1 | 28, _) => {
                            return Some(build_empty_resp(&req[..q_end], 0));
                        }
                        _ => {}
                    }
                }
            }
        }

        // 2. Fake-IP routing decision (supports both Blacklist Mode & Whitelist Mode)
        let filter_matched = dns_cfg
            .fake_ip_filter
            .iter()
            .any(|pat| match_wildcard(pat, &domain));
        let allow_fake = if dns_cfg.fake_ip_filter_mode.eq_ignore_ascii_case("whitelist") {
            filter_matched
        } else {
            !filter_matched
        };
        let eligible = dns_cfg.fake_ip && allow_fake && qclass == 1;
        let mapped = eligible && matches!(qtype, 1 | 28 | 64 | 65) && rules.needs_mapping(&domain);
        let paused_proxy = mapped && !rules.enabled;

        if mapped && rules.enabled {
            // Suppress HTTPS(65)/SVCB(64) and AAAA(28) so clients immediately use Fake-IP IPv4 TCP
            if (qtype == 65 || qtype == 64) && dns_cfg.filter_https_svcb {
                self.hits_proxy.fetch_add(1, Ordering::Relaxed);
                return Some(build_empty_resp(&req[..q_end], 0));
            }
            if qtype == 28 && dns_cfg.filter_ipv6 {
                self.hits_proxy.fetch_add(1, Ordering::Relaxed);
                return Some(build_empty_resp(&req[..q_end], 0));
            }
            if qtype == 1 {
                self.hits_proxy.fetch_add(1, Ordering::Relaxed);
                let assigned = self.fake_pool.lock().unwrap().assign(&domain);
                return match assigned {
                    Some(ip) => Some(build_a_resp(&req[..q_end], ip, FAKE_TTL_SECS)),
                    None => Some(build_empty_resp(&req[..q_end], 2)), // SERVFAIL when pool hard-full
                };
            }
        }

        // A real address held by a client bypasses the Fake-IP redirect. Limit
        // its lifetime before a change, including on hits in the router cache.
        let client_limit = if eligible && matches!(qtype, 1 | 28 | 64 | 65)
            && !is_private_domain(&domain)
        {
            if paused_proxy || rules.mode == RunMode::Direct {
                DIRECT_MODE_TTL
            } else {
                DIRECT_RULE_TTL
            }
        } else {
            u32::MAX
        };
        self.hits_direct.fetch_add(1, Ordering::Relaxed);

        // 3. Check in-memory LRU DNS cache (capped at 512 entries to save RAM)
        {
            let mut cache = self.cache.lock().unwrap();
            if let Some(hit) = cache.get(&(domain.clone(), qtype)) {
                let age = hit.stored_at.elapsed();
                if age < hit.lifetime {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    let mut resp = hit.raw_answer.clone();
                    if resp.len() >= 2 {
                        resp[0] = txid[0];
                        resp[1] = txid[1];
                    }
                    adjust_reply_ttls(&mut resp, age.as_secs() as u32, client_limit)?;
                    return Some(resp);
                } else {
                    cache.remove(&(domain.clone(), qtype));
                }
            }
        }

        match self.query_upstreams(dns_cfg, &domain, req).await {
            Ok(ans) => {
                // Keep original TTLs internally. The shortened client TTL must
                // never extend a zero/short upstream TTL or cause a DNS storm.
                let mut reply = ans.clone();
                let Some(ttl) = adjust_reply_ttls(&mut reply, 0, client_limit) else {
                    // A truncated reply can still trigger a TCP retry.
                    return Some(ans);
                };
                if paused_proxy || ttl == 0 || ans[2] & 2 != 0 || ans[3] & 15 != 0 {
                    return Some(reply);
                }
                let mut cache = self.cache.lock().unwrap();
                if cache.len() >= 512 {
                    let now = Instant::now();
                    cache.retain(|_, v| now.duration_since(v.stored_at) < v.lifetime);
                    if cache.len() >= 512 {
                        if let Some(k) = cache.keys().next().cloned() {
                            cache.remove(&k);
                        }
                    }
                }
                cache.insert(
                    (domain, qtype),
                    CachedDns {
                        raw_answer: ans,
                        stored_at: Instant::now(),
                        lifetime: Duration::from_secs(u64::from(ttl.min(60))),
                    },
                );
                Some(reply)
            }
            Err(_) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
                Some(build_empty_resp(&req[..q_end], 2))
            }
        }
    }

    pub async fn diagnose(&self, domain: &str) -> io::Result<Vec<IpAddr>> {
        let cfg = self.policy.borrow().config.clone();
        let req = crate::netutil::dns_question(domain, 1)?;
        let ans = self.query_upstreams(&cfg, domain, &req).await?;
        crate::netutil::dns_answer_ips(&req, &ans)
    }

    async fn query_upstreams(&self, cfg: &DnsConfig, domain: &str, req: &[u8]) -> io::Result<Vec<u8>> {
        let policy = nameserver(cfg, domain);
        // A domain policy never silently falls through to the host resolver.
        let host = self.upstream_dns.to_string();
        let host_first = cfg.custom_upstreams.is_empty() && policy.is_none();
        let primary = cfg.custom_upstreams.iter().map(String::as_str).filter(|_| policy.is_none());
        let fallback = cfg.fallback_upstreams.iter().map(String::as_str);
        let servers = policy.into_iter().chain(host_first.then_some(host.as_str()))
            .chain(primary).chain(fallback)
            .chain((policy.is_none() && !host_first).then_some(host.as_str()));
        let mut last = io::Error::other("no DNS upstream");
        for spec in servers {
            let response = tokio::time::timeout(Duration::from_secs(5), self.forward_spec(spec, req)).await;
            last = match response {
                Ok(Ok(ans)) if ans.len() >= 12 && ans.get(..2) == req.get(..2)
                    && ans[2] & 0x80 != 0 && matches!(ans[3] & 15, 0 | 3) => return Ok(ans),
                Ok(Ok(_)) => io::Error::other("DNS 上游返回错误或无效响应"),
                Ok(Err(e)) => e,
                Err(_) => io::Error::new(io::ErrorKind::TimedOut, "DNS 上游超时"),
            };
        }
        Err(last)
    }

    async fn forward_spec(&self, spec: &str, req: &[u8]) -> io::Result<Vec<u8>> {
        let s = spec.trim();
        if s.starts_with("https://") {
            return self.forward_doh(s, req).await;
        }
        let addr_str = s
            .strip_prefix("udp://")
            .or_else(|| s.strip_prefix("tcp://"))
            .unwrap_or(s);
        let sa: SocketAddr = if addr_str.contains(':') {
            addr_str
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad dns addr"))?
        } else {
            SocketAddr::new(
                addr_str
                    .parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad dns ip"))?,
                53,
            )
        };
        if s.starts_with("tcp://") {
            forward_tcp_dns(sa, req).await
        } else {
            self.forward_udp_tcp(sa, req).await
        }
    }

    async fn forward_doh(&self, url_str: &str, req: &[u8]) -> io::Result<Vec<u8>> {
        let u = url::Url::parse(url_str)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad doh url"))?;
        let host = u
            .host_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no doh host"))?;
        let port = u.port().unwrap_or(443);
        let path = u.path();
        let (tcp, _) = dial_tcp_resolved(host, port, self.upstream_dns, "ipv4_first", true).await?;
        let mut tls = wrap_tls(
            Box::new(tcp),
            host,
            &["http/1.1".to_string()],
            None,
            false,
        )
        .await?;
        let http_req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            req.len()
        );
        tls.write_all(http_req.as_bytes()).await?;
        tls.write_all(req).await?;
        tls.flush().await?;

        let mut buf = Vec::with_capacity(1024);
        tokio::time::timeout(Duration::from_secs(4), tls.read_to_end(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "doh timeout"))??;
        let pos = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad doh resp"))?;
        let hdr = std::str::from_utf8(&buf[..pos]).unwrap_or("");
        if !hdr.starts_with("HTTP/1.1 200") && !hdr.starts_with("HTTP/1.0 200") {
            return Err(io::Error::new(io::ErrorKind::Other, "doh non-200"));
        }
        Ok(buf[pos + 4..].to_vec())
    }

    async fn forward_udp_tcp(&self, server: SocketAddr, req: &[u8]) -> io::Result<Vec<u8>> {
        let bind = if server.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let sock = UdpSocket::bind(bind).await?;
        sock.connect(server).await?;
        sock.send(req).await?;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns udp timeout"))??;
        buf.truncate(n);
        // Check TC (truncated) bit; retry over TCP if set
        if buf.len() >= 12 && (buf[2] & 0x02) != 0 {
            self.retries_tcp.fetch_add(1, Ordering::Relaxed);
            if let Ok(tcp_ans) = forward_tcp_dns(server, req).await {
                return Ok(tcp_ans);
            }
        }
        Ok(buf)
    }
}

async fn forward_tcp_dns(server: SocketAddr, req: &[u8]) -> io::Result<Vec<u8>> {
    let mut s = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(server))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns tcp connect timeout"))??;
    s.write_all(&(req.len() as u16).to_be_bytes()).await?;
    s.write_all(req).await?;
    let mut len_b = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut len_b))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns tcp read timeout"))??;
    let len = u16::from_be_bytes(len_b) as usize;
    if len < 12 || len > 16384 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad dns tcp len"));
    }
    let mut ans = vec![0u8; len];
    s.read_exact(&mut ans).await?;
    Ok(ans)
}

pub async fn run_dns_servers(udp: UdpSocket, tcp: TcpListener, state: Arc<DnsServerState>, mut udp_probe: crate::health::Inbox, tcp_probe: crate::health::Inbox) -> io::Result<()> {
    let udp = Arc::new(udp);
    let sem = Arc::new(tokio::sync::Semaphore::new(64));

    let udp_state = state.clone();
    let udp_sem = sem.clone();
    let udp_sock = udp.clone();
    let serve_udp = async move {
        let mut buf = [0u8; 4096];
        loop {
            let received = tokio::select! {
                Some(ack) = udp_probe.recv() => { let _ = ack.send(()); continue; },
                result = udp_sock.recv_from(&mut buf) => result,
            };
            match received {
                Ok((n, peer)) => {
                    let pkt = buf[..n].to_vec();
                    let st = udp_state.clone();
                    let sock = udp_sock.clone();
                    let Ok(permit) = udp_sem.clone().try_acquire_owned() else {
                        continue;
                    };
                    tokio::spawn(async move {
                        let _p = permit;
                        if let Some(resp) = st.handle_query(&pkt).await {
                            let _ = sock.send_to(&resp, peer).await;
                        }
                    });
                }
                Err(e) => return Err(e),
            }
        }
    };
    tokio::select! {
        result = serve_udp => result,
        result = serve_tcp(tcp, state, sem, tcp_probe) => result,
    }
}

async fn serve_tcp(tcp: TcpListener, state: Arc<DnsServerState>, sem: Arc<tokio::sync::Semaphore>, mut probe: crate::health::Inbox) -> io::Result<()> {
    loop {
        let (mut stream, _) = tokio::select! {
            Some(ack) = probe.recv() => { let _ = ack.send(()); continue; },
            result = tcp.accept() => result?,
        };
        let st = state.clone();
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            continue;
        };
        tokio::spawn(async move {
            let _p = permit;
            let mut len_b = [0u8; 2];
            if tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut len_b))
                .await
                .is_ok_and(|r| r.is_ok())
            {
                let len = u16::from_be_bytes(len_b) as usize;
                if (12..=8192).contains(&len) {
                    let mut pkt = vec![0u8; len];
                    if stream.read_exact(&mut pkt).await.is_ok() {
                        if let Some(resp) = st.handle_query(&pkt).await {
                            let _ = stream.write_all(&(resp.len() as u16).to_be_bytes()).await;
                            let _ = stream.write_all(&resp).await;
                        }
                    }
                }
            }
        });
    }
}

// Return the upstream lifetime for the router cache, independently of the
// client cap. Age alias chains and related records, never EDNS flags.
fn adjust_reply_ttls(packet: &mut [u8], age: u32, limit: u32) -> Option<u32> {
    let read16 = |p: &[u8], i| Some(u16::from_be_bytes(p.get(i..i + 2)?.try_into().ok()?));
    let questions = read16(packet, 4)?;
    let answers = read16(packet, 6)?;
    let records = usize::from(answers) + usize::from(read16(packet, 8)?)
        + usize::from(read16(packet, 10)?);
    let mut lifetime = None;
    let mut pos = 12;
    for _ in 0..questions {
        pos = skip_dns_name(packet, pos).ok()? + 4;
    }
    for _ in 0..records {
        pos = skip_dns_name(packet, pos).ok()?;
        let kind = read16(packet, pos)?;
        let class = read16(packet, pos + 2)?;
        let end = pos + 10 + usize::from(read16(packet, pos + 8)?);
        if end > packet.len() {
            return None;
        }
        if class == 1 && kind != 41 {
            let ttl = u32::from_be_bytes(packet[pos + 4..pos + 8].try_into().ok()?);
            lifetime = Some(ttl.min(lifetime.unwrap_or(ttl)));
            let remaining = ttl.saturating_sub(age).min(limit);
            packet[pos + 4..pos + 8].copy_from_slice(&remaining.to_be_bytes());
        }
        pos = end;
    }
    Some(if answers == 0 { 0 } else { lifetime.unwrap_or(0) })
}

fn parse_qname(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::with_capacity(64);
    let mut hops = 0;
    loop {
        if pos >= buf.len() || hops > 64 {
            return None;
        }
        let len = buf[pos] as usize;
        if len == 0 {
            return Some((name, pos + 1));
        }
        if (len & 0xc0) != 0 {
            let next = skip_dns_name(buf, pos).ok()?;
            return Some((name, next));
        }
        pos += 1;
        if pos + len > buf.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(&buf[pos..pos + len]).ok()?);
        pos += len;
        hops += 1;
    }
}

fn build_empty_resp(req_q: &[u8], rcode: u8) -> Vec<u8> {
    let mut out = req_q.to_vec();
    if out.len() < 12 {
        return out;
    }
    let rd = out[2] & 0x01;
    out[2] = 0x80 | rd; // QR=1, RD preserved
    out[3] = 0x80 | (rcode & 0x0f); // RA=1, rcode
    out[6..12].fill(0); // AN/NS/AR = 0
    out
}

fn build_a_resp(req_q: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let mut out = build_empty_resp(req_q, 0);
    out[6] = 0;
    out[7] = 1; // ANCOUNT = 1
    out.extend_from_slice(&[0xc0, 0x0c]); // pointer to offset 12
    out.extend_from_slice(&1u16.to_be_bytes()); // A
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}

fn build_aaaa_resp(req_q: &[u8], ip: Ipv6Addr, ttl: u32) -> Vec<u8> {
    let mut out = build_empty_resp(req_q, 0);
    out[6] = 0;
    out[7] = 1;
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&28u16.to_be_bytes()); // AAAA
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;

    #[tokio::test(flavor = "current_thread")]
    async fn pause_uses_real_dns_and_preserves_previous_mappings() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = AppConfig::default();
        cfg.mode = RunMode::Global;
        cfg.enabled = true;
        let compile = |c: &AppConfig| Arc::new(RuleEngine::compile(c, HashMap::new()));
        let dns = DnsServerState::new(upstream.local_addr().unwrap(), cfg.dns.clone(), compile(&cfg));
        let q = b"\x01\x23\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
        let fake = dns.handle_query(q).await.unwrap();
        let addr = Ipv4Addr::from(<[u8; 4]>::try_from(&fake[fake.len()-4..]).unwrap());
        assert_eq!(&addr.octets()[..2], &[198, 18]);
        cfg.enabled = false;
        dns.update(cfg.dns.clone(), compile(&cfg));
        let real = build_a_resp(q, Ipv4Addr::new(192, 0, 2, 7), 30);
        let answer = async {
            let mut buf = [0; 512];
            let (n, peer) = upstream.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], q);
            upstream.send_to(&real, peer).await.unwrap();
        };
        let (result, _) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(dns.handle_query(q), answer)
        }).await.unwrap();
        assert_eq!(result.unwrap(), build_a_resp(q, Ipv4Addr::new(192, 0, 2, 7), 1));
        assert_eq!(dns.cache_len(), 0);
        assert_eq!(dns.fake_pool.lock().unwrap().lookup_and_pin(addr).as_deref(), Some("example.com"));
        cfg.enabled = true;
        cfg.mode = RunMode::Direct;
        assert!(!compile(&cfg).should_fake_ip("example.com"));
        cfg.mode = RunMode::Global;
        dns.update(cfg.dns.clone(), compile(&cfg));
        assert_eq!(dns.handle_query(q).await.unwrap(), fake);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn direct_cold_start_pins_play_across_mode_changes_and_respects_filters() {
        let mut cfg = AppConfig::default();
        cfg.mode = RunMode::Direct;
        cfg.enabled = true;
        let compile = |c: &AppConfig| Arc::new(RuleEngine::compile(c, HashMap::new()));
        let dns = DnsServerState::new("127.0.0.1:1".parse().unwrap(), cfg.dns.clone(), compile(&cfg));
        let q = b"\x01\x23\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04play\x0agoogleapis\x03com\x00\x00\x01\x00\x01";
        let fake = dns.handle_query(q).await.unwrap();
        assert_eq!(&fake[fake.len()-4..fake.len()-2], &[198, 18]);
        for mode in [RunMode::Rule, RunMode::Global, RunMode::Direct, RunMode::Rule, RunMode::Direct] {
            cfg.mode = mode;
            dns.update(cfg.dns.clone(), compile(&cfg));
            assert_eq!(dns.handle_query(q).await.unwrap(), fake);
            for qt in [28, 64, 65] {
                let mut query = *q;
                query[q.len()-3] = qt;
                assert_eq!(dns.handle_query(&query).await.unwrap(), build_empty_resp(&query, 0));
            }
        }
        let real = Ipv4Addr::new(192, 0, 2, 1);
        dns.cache.lock().unwrap().insert(("play.googleapis.com".into(), 1), CachedDns {
            raw_answer: build_a_resp(q, real, 300),
            stored_at: Instant::now(),
            lifetime: Duration::from_secs(60),
        });
        cfg.dns.fake_ip_filter.push("play.googleapis.com".into());
        dns.update(cfg.dns.clone(), compile(&cfg));
        assert_eq!(&dns.handle_query(q).await.unwrap()[q.len()+12..], &real.octets());
        cfg.dns.fake_ip_filter_mode = "whitelist".into();
        dns.update(cfg.dns.clone(), compile(&cfg));
        assert_eq!(dns.handle_query(q).await.unwrap(), fake);
        cfg.dns.hosts.insert("play.googleapis.com".into(), real.to_string());
        dns.update(cfg.dns.clone(), compile(&cfg));
        assert_eq!(dns.handle_query(q).await.unwrap(), build_a_resp(q, real, 60));
        assert_eq!(dns.fake_pool.lock().unwrap().len(), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn resume_does_not_wait_for_a_stalled_play_lookup() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = AppConfig::default();
        let compile = |c: &AppConfig| Arc::new(RuleEngine::compile(c, HashMap::new()));
        let dns = DnsServerState::new(upstream.local_addr().unwrap(), cfg.dns.clone(), compile(&cfg));
        let q = b"\x01\x23\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04play\x0agoogleapis\x03com\x00\x00\x01\x00\x01";
        let resume_without_reply = async {
            let mut buf = [0; 512];
            let _ = upstream.recv_from(&mut buf).await.unwrap();
            cfg.enabled = true;
            dns.update(cfg.dns.clone(), compile(&cfg));
            // The paused request receives no response from the test resolver.
        };
        let (result, _) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(dns.handle_query(q), resume_without_reply)
        }).await.unwrap();
        let answer = result.unwrap();
        assert_eq!(&answer[answer.len() - 4..answer.len() - 2], &[198, 18]);
        assert_eq!(dns.cache_len(), 0);
        assert_eq!(dns.handle_query(q).await.unwrap(), answer);
    }

    #[test]
    fn pause_ttl_preserves_aliases_ipv6_zero_ttl_and_edns() {
        let q = b"\x01\x23\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04play\x0agoogleapis\x03com\x00\x00\x1c\x00\x01";
        let mut packet = build_empty_resp(q, 0);
        packet[7] = 2;
        packet[11] = 1;
        packet.extend_from_slice(b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x01\x2c\x00\x05\x02v6\xc0\x11");
        let mut ipv6 = build_aaaa_resp(q, "2001:db8::1".parse().unwrap(), 0);
        ipv6[q.len() + 1] = (q.len() + 12) as u8;
        packet.extend_from_slice(&ipv6[q.len()..]);
        packet.extend_from_slice(b"\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00");
        let mut expected = packet.clone();
        expected[q.len() + 6..q.len() + 10].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(adjust_reply_ttls(&mut packet, 0, 1), Some(0));
        assert_eq!(packet, expected);
        assert!(adjust_reply_ttls(&mut packet[..q.len() + 4], 0, 1).is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn real_cache_hit_respects_mode_then_yields_to_fake_ip() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = AppConfig::default();
        cfg.enabled = true;
        let compile = |c: &AppConfig| Arc::new(RuleEngine::compile(c, HashMap::new()));
        let dns = DnsServerState::new(upstream.local_addr().unwrap(), cfg.dns.clone(), compile(&cfg));
        let q = b"\x01\x23\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0dunlisted-demo\x07example\x03org\x00\x00\x01\x00\x01";
        let ip = Ipv4Addr::new(192, 0, 2, 7);
        let serve_once = async {
            let mut buf = [0; 512];
            let (_, peer) = upstream.recv_from(&mut buf).await.unwrap();
            upstream.send_to(&build_a_resp(q, ip, 300), peer).await.unwrap();
        };
        let (answer, _) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(dns.handle_query(q), serve_once)
        }).await.unwrap();
        assert_eq!(answer.unwrap(), build_a_resp(q, ip, 5));
        assert_eq!(dns.cache_len(), 1);

        cfg.mode = RunMode::Direct;
        dns.update(cfg.dns.clone(), compile(&cfg));
        assert_eq!(dns.handle_query(q).await.unwrap(), build_a_resp(q, ip, 1));
        cfg.mode = RunMode::Rule;
        dns.update(cfg.dns.clone(), compile(&cfg));
        assert_eq!(dns.handle_query(q).await.unwrap(), build_a_resp(q, ip, 5));

        cfg.rules.preset = crate::config::RulePreset::BypassCn;
        dns.update(cfg.dns.clone(), compile(&cfg));
        let fake = dns.handle_query(q).await.unwrap();
        assert_eq!(&fake[fake.len() - 4..fake.len() - 2], &[198, 18]);
        assert_eq!(dns.cache_hits.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn client_cap_never_extends_upstream_lifetime() {
        let q = b"\x01\x23\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x1c\x00\x01";
        for (ttl, age, cap, expected) in [
            (300, 0, 5, 5), (3, 2, 5, 1), (7, 8, 5, 0), (0, 0, 1, 0), (300, 3, u32::MAX, 297),
        ] {
            let ip = "2001:db8::1".parse().unwrap();
            let mut packet = build_aaaa_resp(q, ip, ttl);
            assert_eq!(adjust_reply_ttls(&mut packet, age, cap), Some(ttl));
            assert_eq!(packet, build_aaaa_resp(q, ip, expected));
        }
    }
}

#[cfg(test)]
mod upstream_tests {
    use super::*;
    use crate::config::AppConfig;
    const Q: &[u8] =
        b"\x01\x23\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    async fn server(n: u8) -> SocketAddr {
        let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = u.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0; 512];
            let (_, peer) = u.recv_from(&mut b).await.unwrap();
            u.send_to(
                &build_a_resp(&b[..Q.len()], Ipv4Addr::new(192, 0, 2, n), 120),
                peer,
            )
            .await
            .unwrap();
        });
        addr
    }
    #[tokio::test]
    async fn changing_upstreams_invalidates_cached_answers() {
        let mut c = AppConfig::default();
        c.dns.fake_ip = false;
        let a = server(1).await;
        let b = server(2).await;
        let rules = Arc::new(RuleEngine::compile(&c, HashMap::new()));
        c.dns.custom_upstreams = vec![a.to_string()];
        let d = DnsServerState::new(a, c.dns.clone(), rules.clone());
        assert_eq!(d.handle_query(Q).await.unwrap().last(), Some(&1));
        c.dns.custom_upstreams = vec![b.to_string()];
        d.update(c.dns.clone(), rules);
        assert_eq!(d.handle_query(Q).await.unwrap().last(), Some(&2));
    }
    #[tokio::test]
    async fn explicit_tcp_never_sends_udp() {
        let c = AppConfig::default();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(addr).await.unwrap();
        let d = DnsServerState::new(
            addr,
            c.dns.clone(),
            Arc::new(RuleEngine::compile(&c, HashMap::new())),
        );
        let spec = format!("tcp://{addr}");
        let mut buf = [0; 512];
        let serve = async {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let len = stream.read_u16().await.unwrap();
            let mut req = vec![0; usize::from(len)];
            stream.read_exact(&mut req).await.unwrap();
            assert_eq!(req, Q);
            let reply = build_a_resp(Q, Ipv4Addr::new(192, 0, 2, 3), 20);
            stream.write_u16(reply.len() as u16).await.unwrap();
            stream.write_all(&reply).await.unwrap();
        };
        tokio::select! {
            _ = udp.recv_from(&mut buf) => panic!("tcp:// sent UDP"),
            _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("DNS timeout"),
            (result, _) = async { tokio::join!(d.forward_spec(&spec, Q), serve) } =>
                assert_eq!(result.unwrap().last(), Some(&3)),
        }
    }

    #[tokio::test]
    async fn diagnostics_follow_policy_and_fallback_and_keep_fake_mappings() {
        let mut c = AppConfig::default();
        c.dns.fake_ip = false;
        let rules = Arc::new(RuleEngine::compile(&c, HashMap::new()));
        let a = server(10).await;
        c.dns.custom_upstreams = vec!["invalid".into(), a.to_string()];
        let d = DnsServerState::new(server(90).await, c.dns.clone(), rules.clone());
        assert_eq!(d.handle_query(Q).await.unwrap().last(), Some(&10));
        let ip = d
            .fake_pool
            .lock()
            .unwrap()
            .assign("play.google.com")
            .unwrap();
        c.dns
            .nameserver_policy
            .insert("+.com".into(), server(11).await.to_string());
        c.dns
            .nameserver_policy
            .insert("example.com".into(), server(12).await.to_string());
        d.update(c.dns.clone(), rules.clone());
        assert_eq!(d.cache_len(), 0);
        assert_eq!(
            d.diagnose("example.com").await.unwrap()[0].to_string(),
            "192.0.2.12"
        );
        c.dns
            .nameserver_policy
            .insert("example.com".into(), "bad".into());
        c.dns.fallback_upstreams = vec![server(13).await.to_string()];
        d.update(c.dns.clone(), rules.clone());
        assert_eq!(d.handle_query(Q).await.unwrap().last(), Some(&13));
        c.dns.nameserver_policy.clear();
        c.dns.custom_upstreams = vec!["bad".into()];
        c.dns.fallback_upstreams = vec![server(14).await.to_string()];
        d.update(c.dns, rules);
        assert_eq!(
            d.diagnose("example.com").await.unwrap()[0].to_string(),
            "192.0.2.14"
        );
        assert_eq!(
            d.fake_pool.lock().unwrap().assign("play.google.com"),
            Some(ip)
        );
    }
}
