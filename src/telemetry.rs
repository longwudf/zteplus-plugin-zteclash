use crate::netutil::read_process_memory;
use crate::inbound::FlowRoute;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

const MAX_EVENTS: usize = 500;
const MAX_HISTORY: usize = 150;
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Serialize)]
pub struct SpeedPoint {
    pub up: u64,
    pub down: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowSnapshot {
    pub id: u64,
    pub client: String,
    pub host: String,
    pub port: u16,
    pub node: String,
    pub rule: String,
    pub via: String,
    pub up: u64,
    pub down: u64,
    pub age: u64,
}

struct ActiveFlow {
    id: u64,
    route: FlowRoute,
    chain: Vec<String>,
    connected: bool,
    node: String,
    rule: String,
    via: String,
    started: Instant,
    last_active: Instant,
    last_bytes: u64,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
    close_tx: Option<oneshot::Sender<()>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogEvent {
    pub id: u64,
    pub ts: i64,
    pub level: String, // 信息 | 警告 | 错误 | 切换
    pub stage: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct HostDevice {
    pub ip: String,
    pub mac: String,
    pub name: String,
    pub online: bool,
}

pub struct Telemetry {
    pub started: Instant,
    enabled_since: Mutex<Option<Instant>>,
    pub up_total: AtomicU64,
    pub down_total: AtomicU64,
    pub opened: AtomicU64,
    pub failed: AtomicU64,
    pub active: AtomicI64,
    pub refused: AtomicU64,
    pub idle_closed: AtomicU64,
    next_flow_id: AtomicU64,
    next_event_id: AtomicU64,
    history: Mutex<(Instant, u64, u64, VecDeque<SpeedPoint>)>,
    flows: Mutex<HashMap<u64, ActiveFlow>>,
    events: Mutex<VecDeque<LogEvent>>,
    detail_until: Mutex<Option<Instant>>,
}

impl Telemetry {
    pub fn new(enabled: bool) -> Self {
        Self {
            started: Instant::now(),
            enabled_since: Mutex::new(enabled.then(Instant::now)),
            up_total: AtomicU64::new(0),
            down_total: AtomicU64::new(0),
            opened: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            active: AtomicI64::new(0),
            refused: AtomicU64::new(0),
            idle_closed: AtomicU64::new(0),
            next_flow_id: AtomicU64::new(1),
            next_event_id: AtomicU64::new(1),
            history: Mutex::new((Instant::now(), 0, 0, VecDeque::with_capacity(MAX_HISTORY))),
            flows: Mutex::new(HashMap::new()),
            events: Mutex::new(VecDeque::with_capacity(MAX_EVENTS)),
            detail_until: Mutex::new(None),
        }
    }

    // The admin service remains alive while transparent routing is paused.
    pub fn set_enabled(&self, enabled: bool) {
        let mut since = self.enabled_since.lock().unwrap();
        if enabled {
            since.get_or_insert_with(Instant::now);
        } else {
            *since = None;
        }
    }

    pub fn core_uptime(&self) -> u64 {
        self.enabled_since.lock().unwrap().map_or(0, |t| t.elapsed().as_secs())
    }

    pub fn register_flow(
        &self,
        route: FlowRoute,
        chain: Vec<String>,
        node: String,
        rule: String,
        via: String,
    ) -> (u64, Arc<AtomicU64>, Arc<AtomicU64>, oneshot::Receiver<()>) {
        let id = self.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let up = Arc::new(AtomicU64::new(0));
        let down = Arc::new(AtomicU64::new(0));
        let (tx, rx) = oneshot::channel();
        let now = Instant::now();
        self.flows.lock().unwrap().insert(
            id,
            ActiveFlow {
                id,
                route,
                chain,
                connected: false,
                node,
                rule,
                via,
                started: now,
                last_active: now,
                last_bytes: 0,
                up: up.clone(),
                down: down.clone(),
                close_tx: Some(tx),
            },
        );
        (id, up, down, rx)
    }

    // Pending dials are cancellable but are not established connections.
    pub fn mark_connected(&self, id: u64) {
        if let Some(flow) = self.flows.lock().unwrap().get_mut(&id) {
            flow.connected = true;
            flow.started = Instant::now();
            self.opened.fetch_add(1, Ordering::Relaxed);
            self.active.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn finish_flow(&self, id: u64) {
        if self.flows.lock().unwrap().remove(&id).is_some_and(|f| f.connected) {
            self.active.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub fn disconnect_flow(&self, id: u64) -> bool {
        let mut g = self.flows.lock().unwrap();
        if let Some(f) = g.get_mut(&id) {
            if let Some(tx) = f.close_tx.take() {
                let _ = tx.send(());
                return true;
            }
        }
        false
    }

    pub fn recheck_routes(
        &self,
        rules: &crate::rules::RuleEngine,
        proxies: &crate::groups::ProxyManager,
        previous: Option<&crate::groups::ProxyManager>,
        mixed: &crate::config::MixedConfig,
    ) -> usize {
        let mut count = 0;
        for flow in self.flows.lock().unwrap().values_mut() {
            if flow.close_tx.is_none() {
                continue;
            }
            let (outbound, chain, rule) = flow.route.resolve(rules, proxies, mixed, Some(&flow.chain));
            if outbound.name() == flow.node
                && previous.is_none_or(|old| proxies.same_endpoint(old, &flow.node))
            {
                // A different rule or group can still reach the same real exit.
                flow.chain = chain;
                flow.rule = rule;
            } else if let Some(tx) = flow.close_tx.take() {
                count += usize::from(tx.send(()).is_ok());
            }
        }
        count
    }

    pub fn disconnect_all(&self) -> usize {
        let mut g = self.flows.lock().unwrap();
        let mut count = 0;
        for f in g.values_mut() {
            if let Some(tx) = f.close_tx.take() {
                let _ = tx.send(());
                count += 1;
            }
        }
        count
    }

    pub fn snapshot_flows(&self) -> Vec<FlowSnapshot> {
        let g = self.flows.lock().unwrap();
        let mut rows: Vec<FlowSnapshot> = g
            .values()
            .filter(|f| f.connected)
            .map(|f| FlowSnapshot {
                id: f.id,
                client: f.route.client.to_string(),
                host: f.route.target.host_string(),
                port: f.route.target.port(),
                node: f.node.clone(),
                rule: f.rule.clone(),
                via: f.via.clone(),
                up: f.up.load(Ordering::Relaxed),
                down: f.down.load(Ordering::Relaxed),
                age: f.started.elapsed().as_secs(),
            })
            .collect();
        rows.sort_by(|a, b| b.id.cmp(&a.id));
        rows
    }

    pub fn sample_tick(&self) {
        let now = Instant::now();
        let up = self.up_total.load(Ordering::Relaxed);
        let down = self.down_total.load(Ordering::Relaxed);
        {
            let mut h = self.history.lock().unwrap();
            let secs = now.duration_since(h.0).as_secs_f64();
            if secs >= 0.5 {
                let du = ((up.saturating_sub(h.1)) as f64 / secs) as u64;
                let dd = ((down.saturating_sub(h.2)) as f64 / secs) as u64;
                if h.3.len() >= MAX_HISTORY {
                    h.3.pop_front();
                }
                h.3.push_back(SpeedPoint { up: du, down: dd });
                h.0 = now;
                h.1 = up;
                h.2 = down;
            }
        }
        // Reap connections idle >= 10 minutes
        let mut expired = Vec::new();
        {
            let mut g = self.flows.lock().unwrap();
            for f in g.values_mut() {
                let total = f.up.load(Ordering::Relaxed) + f.down.load(Ordering::Relaxed);
                if total != f.last_bytes {
                    f.last_bytes = total;
                    f.last_active = now;
                } else if now.duration_since(f.last_active) >= IDLE_TIMEOUT {
                    if let Some(tx) = f.close_tx.take() {
                        expired.push(tx);
                    }
                }
            }
        }
        for tx in expired {
            let _ = tx.send(());
            self.idle_closed.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn speed_history(&self) -> Vec<SpeedPoint> {
        self.history.lock().unwrap().3.iter().cloned().collect()
    }

    pub fn set_detail_mode(&self, enable: bool) {
        let mut g = self.detail_until.lock().unwrap();
        *g = if enable {
            Some(Instant::now() + Duration::from_secs(600))
        } else {
            None
        };
    }

    pub fn detail_remaining_secs(&self) -> u64 {
        let g = self.detail_until.lock().unwrap();
        g.and_then(|t| t.checked_duration_since(Instant::now()))
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn log(&self, level: &str, stage: &str, msg: &str) {
        if level == "信息" && self.detail_remaining_secs() == 0 {
            return;
        }
        let id = self.next_event_id.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mut g = self.events.lock().unwrap();
        if g.len() >= MAX_EVENTS {
            g.pop_front();
        }
        g.push_back(LogEvent {
            id,
            ts,
            level: level.to_string(),
            stage: stage.to_string(),
            message: msg.to_string(),
        });
    }

    pub fn get_events(&self, since: u64) -> Vec<LogEvent> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.id > since)
            .cloned()
            .collect()
    }

    pub fn clear_events(&self) {
        self.events.lock().unwrap().clear();
    }

    pub fn memory_bytes(&self) -> (u64, u64) {
        read_process_memory()
    }
}

/// Push concise live status summary to ZTEPlus host API (`$RPKG_HOST_API/v1/summary`).
pub async fn report_host_summary(summary_text: String, metrics: Vec<(&str, String)>) {
    let Ok(base) = std::env::var("RPKG_HOST_API") else {
        return;
    };
    let Ok(token) = std::env::var("RPKG_HOST_TOKEN") else {
        return;
    };
    if base.is_empty() || token.is_empty() {
        return;
    }
    let mut map = serde_json::Map::new();
    for (k, v) in metrics.into_iter().take(6) {
        map.insert(k.to_string(), serde_json::Value::String(v));
    }
    let body = serde_json::json!({
        "summary": summary_text.chars().take(240).collect::<String>(),
        "metrics": map,
    })
    .to_string();
    let _ = host_api_request("POST", &format!("{}/v1/summary", base.trim_end_matches('/')), &token, Some(&body)).await;
}

/// Fetch LAN device list from ZTEPlus host API (`$RPKG_HOST_API/v1/devices`).
pub async fn fetch_host_devices() -> Vec<HostDevice> {
    let Ok(base) = std::env::var("RPKG_HOST_API") else {
        return Vec::new();
    };
    let Ok(token) = std::env::var("RPKG_HOST_TOKEN") else {
        return Vec::new();
    };
    if base.is_empty() || token.is_empty() {
        return Vec::new();
    }
    let Ok(resp) = host_api_request("GET", &format!("{}/v1/devices", base.trim_end_matches('/')), &token, None).await else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&resp) else {
        return Vec::new();
    };
    let arr = v
        .get("devices")
        .and_then(|d| d.as_array())
        .or_else(|| v.as_array());
    let mut out = Vec::new();
    if let Some(items) = arr {
        for item in items {
            let ip = item.get("ip").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let mac = item
                .get("mac")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let name = item
                .get("name")
                .or_else(|| item.get("hostname"))
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let online = item.get("online").and_then(|x| x.as_bool()).unwrap_or(true);
            if !ip.is_empty() || !mac.is_empty() {
                out.push(HostDevice { ip, mac, name, online });
            }
        }
    }
    out
}

async fn host_api_request(method: &str, full_url: &str, token: &str, body: Option<&str>) -> Result<String, ()> {
    let u = url::Url::parse(full_url).map_err(|_| ())?;
    let host = u.host_str().ok_or(())?;
    if host != "127.0.0.1" && host != "localhost" {
        return Err(());
    }
    let port = u.port().unwrap_or(80);
    let path = u.path();
    let mut s = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect((host, port)))
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n"
    );
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body_bytes.len()
        ));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.map_err(|_| ())?;
    if !body_bytes.is_empty() {
        s.write_all(body_bytes).await.map_err(|_| ())?;
    }
    let mut raw = Vec::with_capacity(2048);
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw)).await;
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or(())?;
    String::from_utf8(raw[pos + 4..].to_vec()).map_err(|_| ())
}

#[cfg(test)]
mod timer_tests {
    use super::*;

    #[test]
    fn routing_uptime_survives_edits_but_not_a_pause() {
        let metrics = Telemetry::new(false);
        assert_eq!(metrics.core_uptime(), 0);
        metrics.set_enabled(true);
        let earlier = Instant::now() - Duration::from_secs(90);
        *metrics.enabled_since.lock().unwrap() = Some(earlier);
        metrics.set_enabled(true);
        assert!(metrics.core_uptime() >= 90);
        metrics.set_enabled(false);
        assert_eq!(metrics.core_uptime(), 0);
        metrics.set_enabled(true);
        assert!(metrics.enabled_since.lock().unwrap().unwrap() > earlier);
        assert!(Telemetry::new(true).enabled_since.lock().unwrap().is_some());
    }
}
