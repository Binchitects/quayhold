//! Audit trail: web and admin events (JSON lines) plus the SMB file audit, shown together.
use crate::auth::Auth;
use crate::{App, Res, Shared};
use axum::Json;
use axum::extract::{Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const PAGE: usize = 100;
const MAX_READ: u64 = 24 << 20;

#[derive(Clone, serde::Serialize)]
pub struct Entry {
    /// ISO time, UTC, second precision.
    pub ts: String,
    pub source: &'static str,
    pub actor: String,
    pub ip: String,
    pub action: String,
    pub detail: String,
    pub ok: bool,
}

impl App {
    pub fn audit(&self, actor: &str, action: &str, detail: &str) {
        self.record(actor, "", action, detail, true);
    }

    pub fn audit_as(&self, auth: &Auth, action: &str, detail: &str) {
        self.record(&auth.user.uid, &auth.ip, action, detail, true);
    }

    pub fn record(&self, actor: &str, ip: &str, action: &str, detail: &str, ok: bool) {
        use std::io::Write;
        let _guard = self.audit_lock.lock().unwrap_or_else(|e| e.into_inner());
        let line = serde_json::json!({
            "ts": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "actor": actor, "ip": ip, "action": action, "detail": detail, "ok": ok,
        });
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(self.state.join("audit.jsonl")) {
            let _ = writeln!(f, "{line}");
        }
    }
}

fn tail_text(path: &Path) -> String {
    let mut buf = Vec::new();
    if let Ok(mut f) = std::fs::File::open(path) {
        let len = f.metadata().map_or(0, |m| m.len());
        let _ = f.seek(SeekFrom::Start(len.saturating_sub(MAX_READ)));
        let _ = f.read_to_end(&mut buf);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn web_entries(app: &App) -> Vec<Entry> {
    tail_text(&app.state.join("audit.jsonl"))
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .map(|v| {
            let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
            Entry {
                ts: s("ts"),
                source: "web",
                actor: s("actor"),
                ip: s("ip"),
                action: s("action"),
                detail: s("detail"),
                ok: v.get("ok").and_then(|x| x.as_bool()).unwrap_or(true),
            }
        })
        .collect()
}

/// `stamp|user|client|share|operation|result|arguments`, as written by the Samba container.
pub fn parse_smb(line: &str) -> Option<Entry> {
    let mut f = line.splitn(7, '|');
    let (stamp, user, ip, share, op, result) = (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
    let raw = f.next().unwrap_or("");
    // create_file arguments are "access|kind|disposition|path"; show them in reading order.
    let args = match (op, raw.splitn(4, '|').collect::<Vec<_>>().as_slice()) {
        ("create_file", [_, kind, how, path]) => format!("{how} {kind} {path}"),
        _ => raw.to_string(),
    };
    let ts: String = stamp.chars().take(19).map(|c| match c { '/' => '-', ' ' => 'T', c => c }).collect::<String>() + "Z";
    Some(Entry {
        ts,
        source: "smb",
        actor: user.into(),
        ip: ip.into(),
        action: op.into(),
        detail: format!("{share}: {args}").trim_end_matches(": ").to_string(),
        ok: result.starts_with("ok"),
    })
}

fn smb_entries(app: &App) -> Vec<Entry> {
    let mut all = Vec::new();
    for name in ["smb-audit.log.1", "smb-audit.log"] {
        all.extend(tail_text(&app.state.join(name)).lines().filter_map(parse_smb));
    }
    all
}

/// Moves the old pipe-separated web log into the JSON lines file, once.
pub fn migrate(app: &App) {
    let (old, new) = (app.state.join("web-audit.log"), app.state.join("audit.jsonl"));
    if new.exists() || !old.exists() {
        return;
    }
    let mut out = String::new();
    for name in ["web-audit.log.1", "web-audit.log"] {
        for l in std::fs::read_to_string(app.state.join(name)).unwrap_or_default().lines() {
            let mut f = l.splitn(4, '|');
            if let (Some(t), Some(u), Some(a), Some(d)) = (f.next(), f.next(), f.next(), f.next()) {
                let ts = t.replace('/', "-").replacen(' ', "T", 1) + "Z";
                out.push_str(&serde_json::json!({"ts": ts, "actor": u, "ip": "", "action": a, "detail": d, "ok": !a.ends_with("failed")}).to_string());
                out.push('\n');
            }
        }
    }
    let _ = std::fs::write(&new, out);
}

/// Drops web audit entries older than the retention period and old SMB logs.
pub fn prune(app: &App, days: u32) {
    let _guard = app.audit_lock.lock().unwrap_or_else(|e| e.into_inner());
    let cutoff = (chrono::Utc::now() - chrono::Duration::days(days as i64)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let path = app.state.join("audit.jsonl");
    if let Ok(text) = std::fs::read_to_string(&path) {
        let keep: Vec<&str> = text
            .lines()
            .filter(|l| serde_json::from_str::<serde_json::Value>(l).ok().and_then(|v| v.get("ts")?.as_str().map(|t| t >= cutoff.as_str())).unwrap_or(true))
            .collect();
        if keep.len() != text.lines().count() {
            let tmp = app.state.join("audit.tmp");
            if std::fs::write(&tmp, keep.join("\n") + if keep.is_empty() { "" } else { "\n" }).is_ok() {
                let _ = std::fs::rename(tmp, path);
            }
        }
    }
    for i in 1..=10 {
        let p = app.state.join(format!("smb-audit.log.{i}"));
        let old = std::fs::metadata(&p).and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|e| e.as_secs() > days as u64 * 86400));
        if old {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub struct Query_ {
    source: String,
    actor: String,
    action: String,
    q: String,
    result: String,
    from: String,
    to: String,
    page: usize,
}

impl Query_ {
    fn matches(&self, e: &Entry) -> bool {
        (self.source.is_empty() || self.source == e.source)
            && (self.actor.is_empty() || e.actor.to_lowercase().contains(&self.actor.to_lowercase()))
            && (self.action.is_empty() || e.action.to_lowercase().contains(&self.action.to_lowercase()))
            && (self.q.is_empty() || e.detail.to_lowercase().contains(&self.q.to_lowercase()) || e.ip.contains(&self.q))
            && (self.result.is_empty() || (self.result == "failed") == !e.ok)
            && (self.from.is_empty() || e.ts.as_str() >= self.from.as_str())
            && (self.to.is_empty() || e.ts[..e.ts.len().min(10)] <= *self.to.as_str())
    }
}

fn select(app: &App, q: &Query_) -> Vec<Entry> {
    let mut all: Vec<Entry> = match q.source.as_str() {
        "web" => web_entries(app),
        "smb" => smb_entries(app),
        _ => web_entries(app).into_iter().chain(smb_entries(app)).collect(),
    };
    all.retain(|e| q.matches(e));
    all.sort_by(|a, b| b.ts.cmp(&a.ts));
    all
}

pub async fn events(State(app): State<Shared>, auth: Auth, Query(q): Query<Query_>) -> Res<Json<serde_json::Value>> {
    auth.require_admin()?;
    let all = select(&app, &q);
    let pages = all.len().div_ceil(PAGE).max(1);
    let cur = q.page.clamp(1, pages);
    let events: Vec<&Entry> = all.iter().skip((cur - 1) * PAGE).take(PAGE).collect();
    Ok(Json(serde_json::json!({ "total": all.len(), "pages": pages, "page": cur, "events": events })))
}

pub fn csv_cell(s: &str) -> String {
    let guard = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) { "'" } else { "" };
    format!("\"{guard}{}\"", s.replace('"', "\"\""))
}

pub async fn csv(State(app): State<Shared>, auth: Auth, Query(q): Query<Query_>) -> Res<Response> {
    auth.require_admin()?;
    app.audit_as(&auth, "audit-export", &format!("{} events", select(&app, &q).len().min(50_000)));
    let mut out = String::from("time_utc,source,user,address,action,result,detail\n");
    for e in select(&app, &q).iter().take(50_000) {
        let cells = [e.ts.as_str(), e.source, &e.actor, &e.ip, &e.action, if e.ok { "ok" } else { "failed" }, &e.detail];
        out.push_str(&cells.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    Ok(([(header::CONTENT_TYPE, "text/csv; charset=utf-8"), (header::CONTENT_DISPOSITION, "attachment; filename=\"quayhold-audit.csv\"")], out).into_response())
}

/// Failed web sign-ins in the last day, for the monitor page.
pub fn failed_logins_24h(app: &App) -> usize {
    let cutoff = (chrono::Utc::now() - chrono::Duration::hours(24)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
    web_entries(app).iter().filter(|e| e.action == "login-failed" && e.ts >= cutoff).count()
}
