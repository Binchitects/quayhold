//! Samples the machine and the services every ten seconds, and keeps the history:
//! ten-second points for an hour, five-minute averages for thirty days.
use crate::quota::write_json;
use crate::Shared;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const FINE: usize = 360;
const COARSE: usize = 30 * 24 * 12;

macro_rules! sample {
    ($($field:ident),*) => {
        #[derive(Serialize, Deserialize, Clone, Copy, Default)]
        #[serde(default)]
        pub struct Sample {
            pub t: i64,
            $(pub $field: f64),*
        }
        fn average(list: &[Sample]) -> Sample {
            let n = list.len().max(1) as f64;
            Sample { t: list.last().map_or(0, |s| s.t), $($field: list.iter().map(|s| s.$field).sum::<f64>() / n),* }
        }
    };
}
// cpu and memory are percentages; the rest are per second except the gauges at the end.
sample!(cpu, memory, load, disk_read, disk_write, disk_iops, disk_busy, smb_in, smb_out, web_in, web_out, web_requests, dns_in, dns_out, dns_queries, disk_used, smb_sessions, web_sessions);

#[derive(Serialize, Deserialize, Default)]
pub struct History {
    pub fine: VecDeque<Sample>,
    pub coarse: VecDeque<Sample>,
    #[serde(skip)]
    pending: Vec<Sample>,
}

/// Running totals read from the kernel and the services; rates come from the difference.
#[derive(Default, Clone, Copy)]
struct Counters {
    cpu_busy: f64,
    cpu_total: f64,
    disk: Option<[f64; 4]>,
    smb: Option<[f64; 2]>,
    web: Option<[f64; 3]>,
    dns: Option<[f64; 3]>,
}

fn read(path: impl AsRef<std::path::Path>) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn json(path: impl AsRef<std::path::Path>) -> Value {
    serde_json::from_str(&read(path)).unwrap_or_default()
}

fn number(v: &Value, key: &str) -> f64 {
    v.get(key).and_then(Value::as_f64).unwrap_or(0.0)
}

/// Busy and total CPU time of the whole machine.
fn cpu() -> (f64, f64) {
    let line = read("/proc/stat");
    let f: Vec<f64> = line.lines().next().unwrap_or("").split_whitespace().skip(1).filter_map(|v| v.parse().ok()).collect();
    let total: f64 = f.iter().take(8).sum();
    let idle = f.get(3).copied().unwrap_or(0.0) + f.get(4).copied().unwrap_or(0.0);
    (total - idle, total)
}

/// (used, total) bytes of the machine's memory.
pub fn memory() -> (u64, u64) {
    let mem = read("/proc/meminfo");
    let kb = |k: &str| mem.lines().find_map(|l| l.strip_prefix(k)?.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0) * 1024;
    (kb("MemTotal:").saturating_sub(kb("MemAvailable:")), kb("MemTotal:"))
}

/// Bytes read and written, operations and busy milliseconds of the device that holds the data.
fn disk(data: &std::path::Path) -> Option<[f64; 4]> {
    let dev = std::fs::metadata(data).ok()?.dev();
    let (major, minor) = (libc::major(dev).to_string(), libc::minor(dev).to_string());
    read("/proc/diskstats").lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 14 || f[0] != major || f[1] != minor {
            return None;
        }
        let n = |i: usize| f[i].parse::<f64>().unwrap_or(0.0);
        Some([n(5) * 512.0, n(9) * 512.0, n(3) + n(7), n(12)])
    })
}

/// Traffic through the web entry point, from Traefik's own counters.
async fn traefik() -> Option<[f64; 3]> {
    let fetch = async {
        let mut s = tokio::net::TcpStream::connect("traefik:8082").await.ok()?;
        s.write_all(b"GET /metrics HTTP/1.0\r\nHost: traefik\r\n\r\n").await.ok()?;
        let mut text = String::new();
        s.take(4 << 20).read_to_string(&mut text).await.ok()?;
        Some(text)
    };
    let text = tokio::time::timeout(Duration::from_secs(3), fetch).await.ok()??;
    let sum = |name: &str| {
        text.lines()
            .filter(|l| l.starts_with(name) && l.contains("entrypoint=\"https\"") && l.as_bytes().get(name.len()) == Some(&b'{'))
            .filter_map(|l| l.rsplit(' ').next()?.parse::<f64>().ok())
            .sum()
    };
    Some([sum("traefik_entrypoint_requests_bytes_total"), sum("traefik_entrypoint_responses_bytes_total"), sum("traefik_entrypoint_requests_total")])
}

/// Per-second rates; a counter that went backwards means its service restarted.
fn rate<const N: usize>(now: Option<[f64; N]>, before: Option<[f64; N]>, seconds: f64) -> [f64; N] {
    match (now, before) {
        (Some(n), Some(b)) => std::array::from_fn(|i| ((n[i] - b[i]) / seconds).max(0.0)),
        _ => [0.0; N],
    }
}

pub async fn run(app: Shared) {
    let file = app.state.join("metrics.json");
    if let Ok(h) = serde_json::from_str::<History>(&read(&file)) {
        *app.history.lock().unwrap_or_else(|e| e.into_inner()) = h;
    }
    let mut last = Counters::default();
    let mut at = Instant::now();
    let mut ticks = 0u32;
    loop {
        let (busy, total) = cpu();
        let net = json(app.state.join("net-smb.json"));
        let dns = json(app.dns.join("stats.json"));
        let now = Counters {
            cpu_busy: busy,
            cpu_total: total,
            disk: disk(&app.data),
            smb: net.get("rx").map(|_| [number(&net, "rx"), number(&net, "tx")]),
            web: traefik().await,
            dns: dns.get("queries").map(|_| [number(&dns, "net_rx"), number(&dns, "net_tx"), number(&dns, "queries")]),
        };
        let seconds = at.elapsed().as_secs_f64();
        at = Instant::now();
        // The first round only takes the starting values.
        if last.cpu_total > 0.0 && seconds > 0.0 {
            let d = rate(now.disk, last.disk, seconds);
            let smb = rate(now.smb, last.smb, seconds);
            let web = rate(now.web, last.web, seconds);
            let q = rate(now.dns, last.dns, seconds);
            let (used, mem_total) = memory();
            let status = json(app.state.join("smb-status.json"));
            let s = Sample {
                t: chrono::Utc::now().timestamp(),
                cpu: 100.0 * (now.cpu_busy - last.cpu_busy) / (now.cpu_total - last.cpu_total).max(1.0),
                memory: 100.0 * used as f64 / mem_total.max(1) as f64,
                load: read("/proc/loadavg").split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0.0),
                disk_read: d[0],
                disk_write: d[1],
                disk_iops: d[2],
                disk_busy: (d[3] / 10.0).min(100.0),
                smb_in: smb[0],
                smb_out: smb[1],
                web_in: web[0],
                web_out: web[1],
                web_requests: web[2],
                dns_in: q[0],
                dns_out: q[1],
                dns_queries: q[2],
                disk_used: rustix::fs::statvfs(&app.data).map_or(0.0, |v| ((v.f_blocks - v.f_bavail) * v.f_frsize) as f64),
                smb_sessions: status.get("sessions").and_then(Value::as_object).map_or(0, |m| m.len()) as f64,
                web_sessions: app.sessions.count() as f64,
            };
            let mut h = app.history.lock().unwrap_or_else(|e| e.into_inner());
            h.fine.push_back(s);
            h.pending.push(s);
            if h.pending.first().is_some_and(|f| s.t - f.t >= 290) {
                let a = average(&h.pending);
                h.coarse.push_back(a);
                h.pending.clear();
            }
            while h.fine.len() > FINE {
                h.fine.pop_front();
            }
            while h.coarse.len() > COARSE {
                h.coarse.pop_front();
            }
        }
        last = now;
        ticks += 1;
        if ticks % 6 == 0 {
            let h = app.history.lock().unwrap_or_else(|e| e.into_inner());
            let _ = write_json(&file, &*h);
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// The points for a time range, thinned to at most about 360.
pub fn series(app: &crate::App, range: &str) -> Vec<Sample> {
    let h = app.history.lock().unwrap_or_else(|e| e.into_inner());
    let now = chrono::Utc::now().timestamp();
    let (list, seconds) = match range {
        "24h" => (&h.coarse, 86400),
        "7d" => (&h.coarse, 7 * 86400),
        "30d" => (&h.coarse, 30 * 86400),
        _ => (&h.fine, 3600),
    };
    let points: Vec<Sample> = list.iter().filter(|s| s.t >= now - seconds).copied().collect();
    points.chunks(points.len().div_ceil(360).max(1)).map(average).collect()
}
