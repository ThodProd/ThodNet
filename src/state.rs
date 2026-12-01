use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub const SUSPICIOUS_PORTS: [u16; 7] = [4444, 1337, 2323, 31337, 6667, 23, 3389];

#[derive(Clone, Serialize)]
pub struct ProcStat {
    pub bytes: u64,
    pub pid: u32,
}

#[derive(Clone, Serialize)]
pub struct Node {
    pub id: String,
    pub ip: String,
    pub port: u16,
    pub proto: String,
    pub sni: String,
    pub processes: HashMap<String, ProcStat>,
    pub out_bytes: u64,
    pub in_bytes: u64,
    pub packets: u64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub country: String,
    pub cc: String,
    pub city: String,
    pub org: String,
    pub lat: f64,
    pub lon: f64,
    pub category: String,
    pub alerted: bool,
    pub blocked: bool,
}

#[derive(Clone, Serialize)]
pub struct Alert {
    pub id: String,
    pub ts: u64,
    pub severity: String,
    pub kind: String,
    pub message: String,
    pub ip: String,
}

#[derive(Clone, Default, Serialize)]
pub struct CaptureStatus {
    pub running: bool,
    pub iface: String,
    pub error: String,
    pub packets: u64,
    pub bytes: u64,
    pub started_at: u64,
    pub npcap: bool,
}

#[derive(Clone, Serialize)]
pub struct SetupProgress {
    pub label: String,
    pub done: u64,
    pub total: u64,
    pub percent: u32,
    pub speed: u64,
    pub eta: u64,
}

#[derive(Clone, Serialize)]
pub struct Iface {
    pub name: String,
    pub description: String,
    pub ip: String,
}

#[derive(Serialize)]
pub struct Totals {
    pub packets: u64,
    pub bytes: u64,
    pub nodes: usize,
}

#[derive(Serialize)]
pub struct Snapshot {
    pub host_name: String,
    pub host_ip: String,
    pub nodes: Vec<Node>,
    pub alerts: Vec<Alert>,
    pub totals: Totals,
    pub capture: CaptureStatus,
    pub geo_ready: bool,
    pub setup_busy: String,
    pub setup_progress: Option<SetupProgress>,
    pub setup_log: Vec<String>,
    pub selfgeo: Option<(f64, f64)>,
    pub ifaces: Vec<Iface>,
    pub version: String,
    pub blocked: Vec<String>,
}

pub struct AppState {
    pub nodes: HashMap<String, Node>,
    pub alerts: VecDeque<Alert>,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub capture: CaptureStatus,
    pub geo_ready: bool,
    pub setup_busy: String,
    pub setup_progress: Option<SetupProgress>,
    pub setup_log: Vec<String>,
    pub selfgeo: Option<(f64, f64)>,
    pub ifaces: Vec<Iface>,
    pub host_ip: String,
    pub host_name: String,
    pub selected_iface: String,
    pub blocked: HashSet<String>,
    alert_seq: u64,
}

fn categorize(sni: &str) -> &'static str {
    let s = sni.to_ascii_lowercase();
    if s.contains("analytics")
        || s.contains("doubleclick")
        || s.contains("adservice")
        || s.contains("ads.")
        || s.contains("facebook")
        || s.contains("scorecardresearch")
        || s.contains("googlesyndication")
    {
        "tracking"
    } else if s.contains("cloudflare")
        || s.contains("cloudfront")
        || s.contains("fastly")
        || s.contains("akamai")
    {
        "cdn"
    } else {
        "safe"
    }
}

impl AppState {
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            alerts: VecDeque::new(),
            total_packets: 0,
            total_bytes: 0,
            capture: CaptureStatus::default(),
            geo_ready: false,
            setup_busy: String::new(),
            setup_progress: None,
            setup_log: Vec::new(),
            selfgeo: None,
            ifaces: Vec::new(),
            host_ip: String::new(),
            host_name: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "this-pc".to_string()),
            selected_iface: String::new(),
            blocked: HashSet::new(),
            alert_seq: 0,
        }
    }

    pub fn log(&mut self, line: impl Into<String>) {
        let line = line.into();
        self.setup_log.push(line);
        if self.setup_log.len() > 200 {
            self.setup_log.remove(0);
        }
    }

    fn alert(&mut self, severity: &str, kind: &str, message: String, ip: &str) {
        self.alert_seq += 1;
        self.alerts.push_front(Alert {
            id: format!("{}-{}", now(), self.alert_seq),
            ts: now(),
            severity: severity.to_string(),
            kind: kind.to_string(),
            message,
            ip: ip.to_string(),
        });
        while self.alerts.len() > 200 {
            self.alerts.pop_back();
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn ingest(
        &mut self,
        ip: &str,
        port: u16,
        proto: &str,
        sni: &str,
        process: &str,
        pid: u32,
        outbound: bool,
        bytes: u64,
    ) {
        let geo = crate::geo::lookup(ip);
        let key = ip.to_string();
        let ts = now();
        let is_new = !self.nodes.contains_key(&key);
        let blocked_here = self.blocked.contains(ip);

        let node = self.nodes.entry(key.clone()).or_insert_with(|| Node {
            id: ip.to_string(),
            ip: ip.to_string(),
            port,
            proto: proto.to_string(),
            sni: sni.to_string(),
            processes: HashMap::new(),
            out_bytes: 0,
            in_bytes: 0,
            packets: 0,
            first_seen: ts,
            last_seen: ts,
            country: geo.country.clone(),
            cc: geo.cc.clone(),
            city: geo.city.clone(),
            org: geo.org.clone(),
            lat: geo.lat,
            lon: geo.lon,
            category: categorize(sni).to_string(),
            alerted: false,
            blocked: blocked_here,
        });

        node.last_seen = ts;
        node.blocked = blocked_here;
        if blocked_here {
            return;
        }
        node.packets += 1;
        if outbound {
            node.out_bytes += bytes;
        } else {
            node.in_bytes += bytes;
        }
        if !sni.is_empty() && node.sni.is_empty() {
            node.sni = sni.to_string();
            node.category = categorize(sni).to_string();
        }
        if !process.is_empty() && process != "unknown" {
            let e = node.processes.entry(process.to_string()).or_insert(ProcStat { bytes: 0, pid });
            e.bytes += bytes;
            if pid != 0 {
                e.pid = pid;
            }
        }

        if is_new {
            let label = if sni.is_empty() { ip.to_string() } else { sni.to_string() };
            let sev = if SUSPICIOUS_PORTS.contains(&port) { "critical" } else { "info" };
            self.alert(sev, "NEW_HOST", format!("Новое соединение: {} ({})", label, ip), ip);
        }

        if SUSPICIOUS_PORTS.contains(&port) && is_new {
            let node = self.nodes.get_mut(&key).unwrap();
            node.alerted = true;
            self.alert(
                "critical",
                "SUSPICIOUS_PORT",
                format!("Подозрительный порт {} на {}", port, ip),
                ip,
            );
        }

        self.total_packets += 1;
        self.total_bytes += bytes;
        self.capture.packets += 1;
        self.capture.bytes += bytes;
    }

    pub fn set_blocked(&mut self, ip: &str, on: bool) {
        if on {
            self.blocked.insert(ip.to_string());
        } else {
            self.blocked.remove(ip);
        }
        if let Some(node) = self.nodes.get_mut(ip) {
            node.blocked = on;
        }
        self.log(format!(
            "{} {}",
            if on { "Заблокирован адрес" } else { "Разблокирован адрес" },
            ip
        ));
        self.alert(
            if on { "warning" } else { "info" },
            if on { "BLOCK" } else { "UNBLOCK" },
            format!(
                "{} {}",
                if on { "Заблокирован адрес" } else { "Разблокирован адрес" },
                ip
            ),
            ip,
        );
    }

    pub fn snapshot(&self, version: &str) -> Snapshot {
        let mut nodes: Vec<Node> = self.nodes.values().cloned().collect();
        nodes.sort_by_key(|n| std::cmp::Reverse(n.out_bytes + n.in_bytes));
        let mut blocked: Vec<String> = self.blocked.iter().cloned().collect();
        blocked.sort();
        Snapshot {
            host_name: self.host_name.clone(),
            host_ip: self.host_ip.clone(),
            nodes,
            alerts: self.alerts.iter().cloned().collect(),
            totals: Totals {
                packets: self.total_packets,
                bytes: self.total_bytes,
                nodes: self.nodes.len(),
            },
            capture: self.capture.clone(),
            geo_ready: self.geo_ready,
            setup_busy: self.setup_busy.clone(),
            setup_progress: self.setup_progress.clone(),
            setup_log: self.setup_log.clone(),
            selfgeo: self.selfgeo,
            ifaces: self.ifaces.clone(),
            version: version.to_string(),
            blocked,
        }
    }
}
