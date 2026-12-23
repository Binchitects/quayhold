//! Small authoritative DNS server for the local zone, with optional forwarding.
//! Records come from a JSON file maintained by the admin panel.
use anyhow::Result;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, PTR, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

#[derive(Deserialize, Clone)]
struct Entry {
    name: String,
    kind: String,
    value: String,
}

#[derive(Deserialize, Default)]
struct Zone {
    domain: String,
    records: Vec<Entry>,
}

#[derive(Default, Serialize)]
struct Stats {
    queries: u64,
    answered: u64,
    nxdomain: u64,
    forwarded: u64,
    refused: u64,
    net_rx: u64,
    net_tx: u64,
    /// The busiest names and clients since the service started.
    top_names: Vec<(String, u64)>,
    top_clients: Vec<(String, u64)>,
}

/// Counts per key. When it is full, the rarely seen half is forgotten.
#[derive(Default)]
struct Tally(std::sync::Mutex<std::collections::HashMap<String, u64>>);

impl Tally {
    fn add(&self, key: String) {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= 4000 && !m.contains_key(&key) {
            let mut counts: Vec<u64> = m.values().copied().collect();
            counts.sort_unstable();
            let median = counts[counts.len() / 2];
            m.retain(|_, n| *n > median);
        }
        *m.entry(key).or_default() += 1;
    }

    fn top(&self) -> Vec<(String, u64)> {
        let mut v: Vec<(String, u64)> = self.0.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(k, n)| (k.clone(), *n)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v.truncate(10);
        v
    }
}

#[derive(Default)]
struct Counters {
    queries: AtomicU64,
    answered: AtomicU64,
    nxdomain: AtomicU64,
    forwarded: AtomicU64,
    refused: AtomicU64,
    net_rx: AtomicU64,
    net_tx: AtomicU64,
    names: Tally,
    clients: Tally,
}

struct Server {
    zone: RwLock<Zone>,
    forwarder: Option<SocketAddr>,
    counters: Counters,
}

fn fqdn(s: &str) -> Result<Name> {
    let mut n = Name::from_str(&s.to_ascii_lowercase())?;
    n.set_fqdn(true);
    Ok(n)
}

fn rdata(kind: &str, value: &str) -> Option<RData> {
    Some(match kind {
        "A" => RData::A(A(value.parse().ok()?)),
        "AAAA" => RData::AAAA(AAAA(value.parse().ok()?)),
        "CNAME" => RData::CNAME(CNAME(fqdn(value).ok()?)),
        "PTR" => RData::PTR(PTR(fqdn(value).ok()?)),
        "TXT" => RData::TXT(TXT::new(vec![value.to_string()])),
        "MX" => {
            let (pref, host) = value.split_once(' ').unwrap_or(("10", value));
            RData::MX(MX::new(pref.parse().ok()?, fqdn(host.trim()).ok()?))
        }
        _ => return None,
    })
}

impl Server {
    /// Returns None when the query should be forwarded upstream.
    fn answer(&self, req: &Message) -> Option<Message> {
        let mut res = Message::new();
        res.set_id(req.id())
            .set_message_type(MessageType::Response)
            .set_op_code(req.op_code())
            .set_recursion_desired(req.recursion_desired())
            .set_recursion_available(self.forwarder.is_some());
        res.add_queries(req.queries().to_vec());
        let (OpCode::Query, Some(q)) = (req.op_code(), req.queries().first()) else {
            res.set_response_code(ResponseCode::NotImp);
            return Some(res);
        };
        let zone = self.zone.read().unwrap_or_else(|e| e.into_inner());
        let mut wanted = q.name().to_lowercase();
        wanted.set_fqdn(true);
        let local = fqdn(&zone.domain).is_ok_and(|d| d.zone_of(&wanted));
        let mut found_name = false;

        // Follow CNAME chains inside our own data.
        for _ in 0..8 {
            let matches: Vec<&Entry> = zone
                .records
                .iter()
                .filter(|e| fqdn(&e.name).is_ok_and(|n| n == wanted))
                .collect();
            if matches.is_empty() {
                break;
            }
            found_name = true;
            let mut next = None;
            for e in matches {
                let Some(data) = rdata(&e.kind, &e.value) else { continue };
                let t = data.record_type();
                if t == q.query_type() || q.query_type() == RecordType::ANY || t == RecordType::CNAME {
                    if let RData::CNAME(c) = &data {
                        if q.query_type() != RecordType::CNAME {
                            next = Some(c.0.clone());
                        }
                    }
                    res.add_answer(Record::from_rdata(wanted.clone(), 60, data));
                }
            }
            match next {
                Some(n) => wanted = n,
                None => break,
            }
        }

        if found_name {
            res.set_authoritative(true);
            self.counters.answered.fetch_add(1, Ordering::Relaxed);
        } else if local {
            res.set_authoritative(true).set_response_code(ResponseCode::NXDomain);
            self.counters.nxdomain.fetch_add(1, Ordering::Relaxed);
        } else if self.forwarder.is_some() {
            return None;
        } else {
            res.set_response_code(ResponseCode::Refused);
            self.counters.refused.fetch_add(1, Ordering::Relaxed);
        }
        Some(res)
    }

    async fn handle(&self, packet: &[u8], udp: bool) -> Option<Vec<u8>> {
        let req = Message::from_vec(packet).ok()?;
        if req.message_type() != MessageType::Query {
            return None;
        }
        self.counters.queries.fetch_add(1, Ordering::Relaxed);
        self.counters.net_rx.fetch_add(packet.len() as u64, Ordering::Relaxed);
        if let Some(q) = req.queries().first() {
            self.counters.names.add(q.name().to_lowercase().to_string().trim_end_matches('.').chars().take(100).collect());
        }
        let reply = match self.answer(&req) {
            Some(mut res) => {
                let mut bytes = res.to_vec().ok()?;
                if udp && bytes.len() > 512 {
                    res.take_answers();
                    res.set_truncated(true);
                    bytes = res.to_vec().ok()?;
                }
                Some(bytes)
            }
            None => {
                self.counters.forwarded.fetch_add(1, Ordering::Relaxed);
                forward(self.forwarder?, packet).await
            }
        };
        if let Some(r) = &reply {
            self.counters.net_tx.fetch_add(r.len() as u64, Ordering::Relaxed);
        }
        reply
    }
}

async fn forward(upstream: SocketAddr, packet: &[u8]) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind(if upstream.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await.ok()?;
    sock.connect(upstream).await.ok()?;
    sock.send(packet).await.ok()?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf)).await.ok()?.ok()?;
    buf.truncate(n);
    Some(buf)
}

async fn tcp_client(server: Arc<Server>, mut stream: TcpStream) -> Result<()> {
    loop {
        let len = tokio::time::timeout(Duration::from_secs(10), stream.read_u16()).await??;
        let mut packet = vec![0u8; len as usize];
        tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut packet)).await??;
        let Some(res) = server.handle(&packet, false).await else { return Ok(()) };
        stream.write_u16(res.len().try_into()?).await?;
        stream.write_all(&res).await?;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let zone_file = std::env::var("ZONE_FILE").unwrap_or_else(|_| "/dns/zone.json".into());
    let stats_file = std::env::var("STATS_FILE").unwrap_or_else(|_| "/dns/stats.json".into());
    let forwarder = match std::env::var("DNS_FORWARDER").ok().filter(|v| !v.is_empty()) {
        Some(v) => Some(v.parse::<SocketAddr>().or_else(|_| v.parse().map(|ip| SocketAddr::new(ip, 53)))?),
        None => None,
    };
    let server = Arc::new(Server { zone: Default::default(), forwarder, counters: Default::default() });

    let s = server.clone();
    tokio::spawn(async move {
        let mut last = String::new();
        loop {
            if let Ok(text) = std::fs::read_to_string(&zone_file) {
                if text != last {
                    match serde_json::from_str::<Zone>(&text) {
                        Ok(z) => {
                            println!("loaded {} records for {}", z.records.len(), z.domain);
                            *s.zone.write().unwrap_or_else(|e| e.into_inner()) = z;
                        }
                        Err(e) => eprintln!("invalid zone file: {e}"),
                    }
                    last = text;
                }
            }
            let c = &s.counters;
            let stats = Stats {
                queries: c.queries.load(Ordering::Relaxed),
                answered: c.answered.load(Ordering::Relaxed),
                nxdomain: c.nxdomain.load(Ordering::Relaxed),
                forwarded: c.forwarded.load(Ordering::Relaxed),
                refused: c.refused.load(Ordering::Relaxed),
                net_rx: c.net_rx.load(Ordering::Relaxed),
                net_tx: c.net_tx.load(Ordering::Relaxed),
                top_names: c.names.top(),
                top_clients: c.clients.top(),
            };
            if let Ok(json) = serde_json::to_string(&stats) {
                let _ = std::fs::write(&stats_file, json);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    let udp = Arc::new(UdpSocket::bind("0.0.0.0:53").await?);
    let tcp = TcpListener::bind("0.0.0.0:53").await?;
    let (s, limit) = (server.clone(), Arc::new(Semaphore::new(256)));
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = tcp.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
            s.counters.clients.add(peer.ip().to_string());
            let s = s.clone();
            tokio::spawn(async move {
                let _ = tcp_client(s, stream).await;
                drop(permit);
            });
        }
    });

    let limit = Arc::new(Semaphore::new(512));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut buf = [0u8; 4096];
    loop {
        tokio::select! {
            _ = term.recv() => return Ok(()),
            got = udp.recv_from(&mut buf) => {
                let Ok((n, peer)) = got else { continue };
                let Ok(permit) = limit.clone().try_acquire_owned() else { continue };
                server.counters.clients.add(peer.ip().to_string());
                let (s, udp, packet) = (server.clone(), udp.clone(), buf[..n].to_vec());
                tokio::spawn(async move {
                    if let Some(res) = s.handle(&packet, true).await {
                        let _ = udp.send_to(&res, peer).await;
                    }
                    drop(permit);
                });
            }
        }
    }
}
