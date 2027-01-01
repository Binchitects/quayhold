//! Server administration: overview, shared folders, sessions, security policy and DNS.
use crate::auth::Auth;
use crate::directory::ADMIN_GROUP;
use crate::settings::Settings;
use crate::shares::{self, ShareDef};
use crate::{App, Error, Res, Shared};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

#[derive(Default, Deserialize)]
struct SmbStatus {
    #[serde(default)]
    sessions: std::collections::BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    tcons: std::collections::BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    open_files: std::collections::BTreeMap<String, serde_json::Value>,
}

async fn up(addr: &str) -> bool {
    tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(addr)).await.is_ok_and(|r| r.is_ok())
}

fn text<'a>(v: &'a serde_json::Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

fn smb_status(app: &App) -> (bool, SmbStatus) {
    let file = app.state.join("smb-status.json");
    let fresh = std::fs::metadata(&file).and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|e| e < Duration::from_secs(30)));
    (fresh, std::fs::read_to_string(file).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default())
}

fn health(app: &App) -> Option<shares::Report> {
    app.last_reconcile.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub async fn overview(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    auth.require_admin()?;
    let (ldap, smb, dns) = tokio::join!(up("ldap:389"), up("samba:445"), up("dns:53"));
    let users = app.dir.users().await?;
    let groups = app.dir.groups().await?;
    let (fresh, _) = smb_status(&app);
    let dns_stats: Value = std::fs::read_to_string(app.dns.join("stats.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let disk = rustix::fs::statvfs(&app.data).map_err(std::io::Error::from)?;
    let (total, free) = (disk.f_blocks * disk.f_frsize, disk.f_bavail * disk.f_frsize);
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let (mem_used, mem_total) = crate::metrics::memory();
    let mut usage: Vec<(u64, String)> = crate::quota::usage(&app)
        .folders
        .iter()
        .filter_map(|f| Some((f.used, f.path.strip_prefix("homes/")?.to_string())))
        .collect();
    usage.sort_by(|a, b| b.cmp(a));
    Ok(Json(json!({
        "services": [
            { "name": "Directory (LDAP)", "up": ldap }, { "name": "File server (SMB)", "up": smb && fresh },
            { "name": "DNS", "up": dns }, { "name": "Web", "up": true },
        ],
        "disk": { "used": total - free, "total": total },
        "memory": { "used": mem_used, "total": mem_total },
        "load": load.split_whitespace().take(3).collect::<Vec<_>>(),
        "users": users.len(), "groups": groups.len(), "sessions": app.sessions.count(),
        "failedLogins": crate::audit::failed_logins_24h(&app),
        "attention": crate::api::directory::needing_attention(&users, &app.settings()),
        "health": health(&app),
        "dns": dns_stats,
        "usage": usage.iter().take(10).map(|(bytes, name)| json!({ "name": name, "bytes": bytes })).collect::<Vec<_>>(),
    })))
}

// ---------- shared folders ----------

pub async fn shares_page(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    auth.require_admin()?;
    let (_, status) = smb_status(&app);
    let connections = |name: &str| status.tcons.values().filter(|t| text(t, "service") == name).count();
    let builtin = |name: &str, path: &str, comment: &str| {
        json!({ "name": name, "path": path, "comment": comment, "enabled": true, "hidden": false, "readOnly": false,
                "hostsAllow": "", "maxConnections": 0, "connections": connections(name), "missing": false, "builtin": true })
    };
    let mut list = vec![
        builtin("home", "", "Each user's personal folder"),
        builtin("users", "homes", "Folders people have shared"),
        builtin("groups", "groups", "Group folders"),
    ];
    if app.settings().smb_admin_share {
        list.push(builtin("files$", "", "Everything, for administrators only"));
    }
    for d in shares::defs(&app)? {
        list.push(json!({
            "name": d.name, "path": d.folder(), "comment": d.comment, "enabled": d.enabled, "hidden": d.hidden,
            "readOnly": d.read_only, "hostsAllow": d.hosts_allow, "maxConnections": d.max_connections,
            "connections": connections(&d.name), "missing": !app.data.join(d.folder()).is_dir(), "builtin": false,
        }));
    }
    let mut rules = shares::load(&app)?;
    rules.sort_by(|a, b| (&a.path, &a.name).cmp(&(&b.path, &b.name)));
    let rules: Vec<Value> = rules
        .iter()
        .map(|s| json!({ "path": s.path, "kind": s.kind, "name": s.name, "level": s.level().name(), "by": s.by, "expires": s.expires }))
        .collect();
    Ok(Json(json!({ "server": app.smb_host, "shares": list, "rules": rules, "health": health(&app) })))
}

fn comment_ok(c: &str) -> Res<String> {
    let c = c.trim();
    if c.len() > 80 || c.chars().any(|c| c.is_control() || "[]%".contains(c)) {
        return Err(Error::bad("The description is too long or has invalid characters."));
    }
    Ok(c.to_string())
}

fn valid_share_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_".contains(c))
        && !["home", "users", "groups", "global", "printers", "homes", "shares", "ipc", "files"].contains(&name)
}

#[derive(Deserialize)]
pub struct NewShare {
    name: String,
    #[serde(default)]
    comment: String,
    /// An existing folder to share; empty creates a new one.
    #[serde(default)]
    path: String,
}

pub async fn share_create(State(app): State<Shared>, auth: Auth, Json(f): Json<NewShare>) -> Res<StatusCode> {
    auth.require_admin()?;
    let comment = comment_ok(&f.comment)?;
    if !valid_share_name(&f.name) {
        return Err(Error::bad("Share names use a–z, 0–9, dash and underscore, start with a letter, and cannot be a built-in name."));
    }
    let _guard = app.write_lock.lock().await;
    let mut defs = shares::defs(&app)?;
    if defs.iter().any(|d| d.name == f.name) {
        return Err(Error::bad("That share name is already used."));
    }
    let path = if f.path.trim_matches('/').is_empty() {
        let admins = app.dir.group(ADMIN_GROUP).await?.map_or(10001, |g| g.gid);
        let dir = app.data.join("shares").join(&f.name);
        std::fs::create_dir_all(&dir)?;
        std::os::unix::fs::chown(&dir, Some(0), Some(admins))?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o2770))?;
        let acl = format!("g:{admins}:rwx,d:u::rwx,d:g::---,d:g:{admins}:rwx,d:o::---,d:m::rwx");
        crate::api::directory::run("setfacl", &["-m", &acl, "--", &dir.to_string_lossy()]).await?;
        String::new()
    } else {
        let parts = crate::fsops::parts(&f.path)?;
        let path = parts.join("/");
        // The path is written into smb.conf, where % starts a substitution.
        if parts.len() < 2 || path.chars().any(|c| c.is_control() || c == '%') {
            return Err(Error::bad("That folder cannot be shared (its name has a % or it is a top-level area)."));
        }
        let real = std::fs::canonicalize(app.data.join(&path))?;
        if !real.is_dir() || real != std::fs::canonicalize(&app.data)?.join(&path) {
            return Err(Error::bad("Only real folders can be shared."));
        }
        path
    };
    defs.push(ShareDef { name: f.name.clone(), comment, enabled: true, hidden: false, read_only: false, hosts_allow: String::new(), max_connections: 0, path });
    shares::save_defs(&app, &defs)?;
    app.audit_as(&auth, "share-create", &format!("{} {}", f.name, f.path));
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareChange {
    comment: String,
    enabled: bool,
    hidden: bool,
    read_only: bool,
    hosts_allow: String,
    max_connections: u32,
}

pub async fn share_update(State(app): State<Shared>, auth: Auth, Path(name): Path<String>, Json(f): Json<ShareChange>) -> Res<StatusCode> {
    auth.require_admin()?;
    let comment = comment_ok(&f.comment)?;
    let hosts = f.hosts_allow.trim().to_string();
    if hosts.len() > 200 || !hosts.chars().all(|c| c.is_ascii_hexdigit() || ".:/, ".contains(c)) {
        return Err(Error::bad("Allowed client addresses use digits, dots, colons, slashes, commas and spaces."));
    }
    let _guard = app.write_lock.lock().await;
    let mut defs = shares::defs(&app)?;
    let d = defs.iter_mut().find(|d| d.name == name).ok_or_else(|| Error::not_found("No such share."))?;
    d.comment = comment;
    d.hosts_allow = hosts;
    d.max_connections = f.max_connections.min(10_000);
    d.enabled = f.enabled;
    d.hidden = f.hidden;
    d.read_only = f.read_only;
    shares::save_defs(&app, &defs)?;
    app.audit_as(&auth, "share-change", &name);
    Ok(StatusCode::NO_CONTENT)
}

/// Stops sharing. A folder that was created for the share is archived; any other stays put.
pub async fn share_delete(State(app): State<Shared>, auth: Auth, Path(name): Path<String>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let mut defs = shares::defs(&app)?;
    let def = defs.iter().find(|d| d.name == name).cloned().ok_or_else(|| Error::not_found("No such share."))?;
    defs.retain(|d| d.name != name);
    if def.path.is_empty() {
        let folder = def.folder();
        crate::api::directory::remove_shares(&app, |s| shares::within(&s.path, &folder)).await?;
        crate::api::directory::archive(&app, &folder)?;
    }
    shares::save_defs(&app, &defs)?;
    shares::kick(&app, &["*".to_string()]);
    app.audit_as(&auth, "share-delete", &name);
    Ok(StatusCode::NO_CONTENT)
}

pub async fn reconcile(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    auth.require_admin()?;
    let report = shares::reconcile(&app).await?;
    app.audit_as(&auth, "acl-reconcile", &format!("{} folders, {} corrected, {} grants dropped", report.folders, report.fixed.len(), report.pruned.len()));
    *app.last_reconcile.lock().unwrap_or_else(|e| e.into_inner()) = Some(report.clone());
    Ok(Json(json!(report)))
}

// ---------- sessions ----------

pub async fn sessions(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    auth.require_admin()?;
    let web: Vec<Value> = app
        .sessions
        .list()
        .iter()
        .map(|s| json!({ "id": s.public, "uid": s.uid, "ip": s.ip, "started": s.started, "seen": s.seen }))
        .collect();
    let (_, status) = smb_status(&app);
    let smb: Vec<Value> = status
        .sessions
        .iter()
        .map(|(id, s)| {
            let used: Vec<&str> = status.tcons.values().filter(|t| text(t, "session_id") == id).map(|t| text(t, "service")).collect();
            json!({ "user": text(s, "username"), "client": text(s, "remote_machine"), "dialect": text(s, "session_dialect"),
                    "encryption": s.get("encryption").map(|e| text(e, "cipher")).unwrap_or(""), "shares": used })
        })
        .collect();
    let files: Vec<Value> = status.open_files.values().take(200).map(|f| json!({ "folder": text(f, "service_path"), "name": text(f, "filename") })).collect();
    Ok(Json(json!({ "web": web, "smb": smb, "files": files })))
}

#[derive(Deserialize)]
pub struct SessionAction {
    action: String,
    id: String,
}

pub async fn session_action(State(app): State<Shared>, auth: Auth, Json(f): Json<SessionAction>) -> Res<StatusCode> {
    auth.require_admin()?;
    match f.action.as_str() {
        "revoke" => {
            app.sessions.revoke(&f.id);
        }
        "kick" | "kick-smb" => {
            if !crate::directory::valid_name(&f.id) {
                return Err(Error::bad("Unknown user."));
            }
            if f.action == "kick" && f.id != auth.user.uid {
                app.sessions.drop_user(&f.id);
            }
            shares::kick(&app, std::slice::from_ref(&f.id));
        }
        _ => return Err(Error::bad("Unknown action.")),
    }
    app.audit_as(&auth, &format!("session-{}", f.action), &f.id);
    Ok(StatusCode::NO_CONTENT)
}

// ---------- security policy ----------

pub async fn policy(State(app): State<Shared>, auth: Auth) -> Res<Json<Settings>> {
    auth.require_admin()?;
    Ok(Json(app.settings()))
}

pub async fn set_policy(State(app): State<Shared>, auth: Auth, Json(mut new): Json<Settings>) -> Res<StatusCode> {
    auth.require_admin()?;
    new.smb_hosts_allow = new.smb_hosts_allow.trim().to_string();
    new.validate()?;
    let _guard = app.write_lock.lock().await;
    let old = app.settings();
    if new != old {
        new.save(&app.state)?;
        *app.settings.write().unwrap_or_else(|e| e.into_inner()) = new.clone();
        app.dir.apply_policy(&new).await?;
        let (a, b) = (serde_json::to_value(&old).unwrap_or_default(), serde_json::to_value(&new).unwrap_or_default());
        let changed: Vec<String> = b
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, v)| a.get(k.as_str()) != Some(*v))
            .map(|(k, v)| format!("{k}={}", v.to_string().trim_matches('"')))
            .collect();
        app.audit_as(&auth, "settings-change", &changed.join(", "));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------- DNS ----------

#[derive(Serialize, Deserialize, Clone)]
pub struct Record {
    pub name: String,
    pub kind: String,
    pub value: String,
    /// Seconds other computers may remember the record; the server's default when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct Zone {
    domain: String,
    pub records: Vec<Record>,
    /// Further zones this server is authoritative for.
    #[serde(default)]
    zones: Vec<String>,
}

pub fn load_zone(app: &App) -> Zone {
    std::fs::read_to_string(app.dns.join("zone.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn save_zone(app: &App, zone: &Zone) -> Res<()> {
    let tmp = app.dns.join("zone.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(zone).map_err(anyhow::Error::from)?)?;
    std::fs::rename(tmp, app.dns.join("zone.json"))?;
    Ok(())
}

pub fn seed_dns(app: &App) -> anyhow::Result<()> {
    if app.dns.join("zone.json").exists() {
        return Ok(());
    }
    let records = ["", "files.", "ldap.", "smb.", "ns."]
        .iter()
        .map(|p| Record { name: format!("{p}{}", app.domain), kind: "A".into(), value: app.smb_host.clone(), ttl: None })
        .collect();
    save_zone(app, &Zone { domain: app.domain.clone(), records, zones: vec![] }).map_err(|e| anyhow::anyhow!(e.1))
}

fn valid_dns_name(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
}

fn valid_value(kind: &str, v: &str) -> bool {
    match kind {
        "A" => v.parse::<std::net::Ipv4Addr>().is_ok(),
        "AAAA" => v.parse::<std::net::Ipv6Addr>().is_ok(),
        "CNAME" | "PTR" | "NS" => valid_dns_name(v),
        "TXT" => !v.is_empty() && v.len() <= 2048 && !v.chars().any(char::is_control),
        "SRV" => {
            let f: Vec<&str> = v.split_whitespace().collect();
            f.len() == 4 && f[..3].iter().all(|n| n.parse::<u16>().is_ok()) && valid_dns_name(f[3])
        }
        "MX" => {
            let (pref, host) = v.split_once(' ').unwrap_or(("10", v));
            pref.parse::<u16>().is_ok() && valid_dns_name(host)
        }
        _ => false,
    }
}

pub async fn dns(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    auth.require_admin()?;
    let mut zone = load_zone(&app);
    zone.records.sort_by(|a, b| (&a.name, &a.kind).cmp(&(&b.name, &b.kind)));
    Ok(Json(json!(zone)))
}

/// A record's name may start with "*", answering for every name below that has nothing of its own.
fn valid_record_name(s: &str) -> bool {
    valid_dns_name(s.strip_prefix("*.").unwrap_or(s))
}

fn under(name: &str, zone: &str) -> bool {
    name == zone || name.strip_suffix(zone).is_some_and(|r| r.ends_with('.'))
}

#[derive(Deserialize)]
pub struct NewRecord {
    /// When given, the name is relative to this zone and "@" or nothing means the zone itself.
    #[serde(default)]
    zone: String,
    name: String,
    kind: String,
    value: String,
    #[serde(default)]
    ttl: Option<u32>,
}

pub async fn dns_add(State(app): State<Shared>, auth: Auth, Json(f): Json<NewRecord>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let mut zone = load_zone(&app);
    let mut name = f.name.trim().trim_end_matches('.').to_lowercase();
    if !f.zone.is_empty() {
        if f.zone != zone.domain && !zone.zones.contains(&f.zone) {
            return Err(Error::not_found("No such zone."));
        }
        if name.is_empty() || name == "@" {
            name = f.zone.clone();
        } else if !under(&name, &f.zone) {
            name = format!("{name}.{}", f.zone);
        }
    } else if !name.contains('.') && name != zone.domain {
        // Single labels aside, a dotted name is taken as fully qualified.
        name = format!("{name}.{}", zone.domain);
    }
    let value = f.value.trim().to_string();
    if !valid_record_name(&name) || !valid_value(&f.kind, &value) || f.ttl.is_some_and(|t| !(1..=604_800).contains(&t)) {
        return Err(Error::bad("That is not a valid DNS record."));
    }
    zone.records.retain(|r| !(r.name == name && r.kind == f.kind && r.value == value));
    if zone.records.iter().any(|r| r.name == name && (f.kind == "CNAME" || r.kind == "CNAME")) {
        return Err(Error::bad(format!("{name} cannot have a CNAME record together with other records.")));
    }
    app.audit_as(&auth, "dns-add", &format!("{name} {} {value}", f.kind));
    zone.records.push(Record { name, kind: f.kind, value, ttl: f.ttl });
    save_zone(&app, &zone)?;
    Ok(StatusCode::CREATED)
}

pub async fn dns_delete(State(app): State<Shared>, auth: Auth, Query(f): Query<Record>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let mut zone = load_zone(&app);
    zone.records.retain(|r| !(r.name == f.name && r.kind == f.kind && r.value == f.value));
    save_zone(&app, &zone)?;
    app.audit_as(&auth, "dns-delete", &format!("{} {} {}", f.name, f.kind, f.value));
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct NewZone {
    name: String,
}

pub async fn zone_add(State(app): State<Shared>, auth: Auth, Json(f): Json<NewZone>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let mut zone = load_zone(&app);
    let name = f.name.trim().trim_end_matches('.').to_lowercase();
    if !valid_dns_name(&name) {
        return Err(Error::bad("That is not a valid domain name."));
    }
    if under(&name, &zone.domain) {
        return Err(Error::bad(format!("{name} is part of {}. Add records for it there.", zone.domain)));
    }
    if zone.zones.contains(&name) {
        return Err(Error::bad("That domain is already here."));
    }
    zone.zones.push(name.clone());
    zone.zones.sort();
    save_zone(&app, &zone)?;
    app.audit_as(&auth, "dns-zone-add", &name);
    Ok(StatusCode::CREATED)
}

pub async fn zone_delete(State(app): State<Shared>, auth: Auth, Path(name): Path<String>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let mut zone = load_zone(&app);
    if !zone.zones.contains(&name) {
        return Err(Error::not_found("No such zone."));
    }
    zone.zones.retain(|z| *z != name);
    // Records of another zone inside or around this one stay.
    let kept: Vec<String> = zone.zones.iter().chain([&zone.domain]).filter(|z| under(z, &name)).cloned().collect();
    zone.records.retain(|r| !under(&r.name, &name) || kept.iter().any(|z| under(&r.name, z)));
    save_zone(&app, &zone)?;
    app.audit_as(&auth, "dns-zone-delete", &name);
    Ok(StatusCode::NO_CONTENT)
}

/// A name after the server's domain has changed from `old` to `new`.
fn moved(name: &str, old: &str, new: &str) -> String {
    // A new domain inside the old one ("a.b" from "b"): what is already under it stays.
    if under(new, old) && under(name, new) {
        return name.to_string();
    }
    match name.strip_suffix(old) {
        Some(rest) if rest.is_empty() || rest.ends_with('.') => format!("{rest}{new}"),
        _ => name.to_string(),
    }
}

/// The records as they are after the server's domain changes. The new name may already be one of
/// the further domains: then the server's own records take the place of those they collide with,
/// or the server's name could lead somewhere else.
fn renamed(records: Vec<Record>, old: &str, new: &str) -> Vec<Record> {
    let (mut ours, mut others) = (Vec::new(), Vec::new());
    for mut r in records {
        let name = moved(&r.name, old, new);
        let was_moved = name != r.name;
        r.name = name;
        // The host a record points at is the last word of its value.
        if ["CNAME", "PTR", "NS", "MX", "SRV"].contains(&r.kind.as_str()) {
            let (before, host) = r.value.rsplit_once(' ').map_or(("", r.value.as_str()), |(b, h)| (b, h));
            let host = moved(host.trim_end_matches('.'), old, new);
            r.value = if before.is_empty() { host } else { format!("{before} {host}") };
        }
        if was_moved { &mut ours } else { &mut others }.push(r);
    }
    let address = |k: &str| k == "A" || k == "AAAA";
    others.retain(|o: &Record| {
        !ours.iter().any(|m: &Record| m.name == o.name && (m.kind == "CNAME" || o.kind == "CNAME" || (address(&m.kind) && address(&o.kind)) || (m.kind == o.kind && m.value == o.value)))
    });
    others.extend(ours);
    others
}

/// When the server's domain has been changed (`qhctl config set DOMAIN=…`), or a backup from
/// before the change was restored, the records and app addresses under the old name follow.
pub fn adopt_domain(app: &App) -> anyhow::Result<()> {
    let mut zone = load_zone(app);
    if zone.domain.is_empty() || zone.domain == app.domain {
        return Ok(());
    }
    let (old, new) = (std::mem::replace(&mut zone.domain, app.domain.clone()), app.domain.clone());
    zone.records = renamed(zone.records, &old, &new);
    zone.zones.retain(|z| !under(z, &new));
    // The app list first: if this stops half way, the next start does both again.
    crate::apps::domain_changed(app, &old, &new)?;
    save_zone(app, &zone).map_err(|e| anyhow::anyhow!(e.1))?;
    app.record("system", "", "domain-change", &format!("{old} to {new}"), true);
    Ok(())
}

// ---------- monitoring ----------

#[derive(Deserialize)]
pub struct Range {
    #[serde(default)]
    range: String,
}

pub async fn metrics(State(app): State<Shared>, auth: Auth, Query(q): Query<Range>) -> Res<Json<Value>> {
    auth.require_admin()?;
    let disk = rustix::fs::statvfs(&app.data).map_err(std::io::Error::from)?;
    let (used, total) = crate::metrics::memory();
    let dns: Value = std::fs::read_to_string(app.dns.join("stats.json")).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let mut files: Vec<(String, crate::activity::Use)> = crate::activity::load(&app).into_iter().filter(|(p, _)| app.data.join(p).is_file()).collect();
    files.sort_by_key(|(_, u)| std::cmp::Reverse((u.network + u.web, u.last)));
    let files: Vec<Value> = files.into_iter().take(20).map(|(p, u)| json!({ "path": p, "network": u.network, "web": u.web, "last": u.last })).collect();
    Ok(Json(json!({
        "series": crate::metrics::series(&app, &q.range),
        "cpus": std::thread::available_parallelism().map_or(1, |n| n.get()),
        "memory": { "used": used, "total": total },
        "disk": { "used": (disk.f_blocks - disk.f_bavail) * disk.f_frsize, "total": disk.f_blocks * disk.f_frsize },
        "dns": dns,
        "files": files,
    })))
}

// ---------- storage limits ----------

pub async fn storage(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    auth.require_admin()?;
    let config = crate::quota::config(&app)?;
    let usage = crate::quota::usage(&app);
    let settings = app.settings();
    let folders: Vec<Value> = usage
        .folders
        .iter()
        .map(|f| {
            json!({ "path": f.path, "used": f.used, "files": f.files, "limit": f.limit, "warn": f.warn,
                    "state": f.state(), "own": config.folders.contains_key(&f.path) })
        })
        .collect();
    Ok(Json(json!({
        "enforce": config.enforce, "defaultUser": config.default_user, "defaultGroup": config.default_group,
        "usersMayShare": settings.users_may_share, "maxSharesPerUser": settings.max_shares_per_user,
        "publicLinks": settings.public_links, "linkMaxDays": settings.link_max_days,
        "at": usage.at, "folders": folders,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Storage {
    enforce: bool,
    default_user: crate::quota::Limit,
    default_group: crate::quota::Limit,
    users_may_share: bool,
    max_shares_per_user: u32,
    public_links: bool,
    link_max_days: u32,
}

fn check_limit(l: crate::quota::Limit) -> Res<()> {
    if l.limit > 0 && l.warn > l.limit {
        return Err(Error::bad("The warning level cannot be above the limit."));
    }
    Ok(())
}

pub async fn set_storage(State(app): State<Shared>, auth: Auth, Json(f): Json<Storage>) -> Res<StatusCode> {
    auth.require_admin()?;
    check_limit(f.default_user)?;
    check_limit(f.default_group)?;
    let _guard = app.write_lock.lock().await;
    let mut settings = app.settings();
    settings.users_may_share = f.users_may_share;
    settings.max_shares_per_user = f.max_shares_per_user;
    settings.public_links = f.public_links;
    settings.link_max_days = f.link_max_days;
    settings.validate()?;
    settings.save(&app.state)?;
    *app.settings.write().unwrap_or_else(|e| e.into_inner()) = settings;
    let mut config = crate::quota::config(&app)?;
    config.enforce = f.enforce;
    config.default_user = f.default_user;
    config.default_group = f.default_group;
    crate::quota::save(&app, &config)?;
    // Measuring a large disk takes a while; other changes need not wait for it.
    drop(_guard);
    crate::quota::scan(&app).await?;
    app.rescan.notify_one();
    app.audit_as(&auth, "storage-settings", &format!(
        "enforce={}, user default={}, group default={}, users may share={}, max shares={}, links={}, link days={}",
        f.enforce, f.default_user.limit, f.default_group.limit, f.users_may_share, f.max_shares_per_user, f.public_links, f.link_max_days
    ));
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct FolderLimit {
    path: String,
    /// Absent: go back to the default.
    limit: Option<crate::quota::Limit>,
}

pub async fn set_folder_limit(State(app): State<Shared>, auth: Auth, Json(f): Json<FolderLimit>) -> Res<StatusCode> {
    auth.require_admin()?;
    let parts = crate::fsops::parts(&f.path)?;
    let path = parts.join("/");
    if parts.len() < 2 || (f.limit.is_some() && !app.data.join(&path).is_dir()) {
        return Err(Error::bad("Limits are set on folders inside Personal folders, Group folders or Server shares."));
    }
    let _guard = app.write_lock.lock().await;
    let mut config = crate::quota::config(&app)?;
    match f.limit {
        Some(l) => {
            check_limit(l)?;
            config.folders.insert(path.clone(), l);
        }
        None => {
            config.folders.remove(&path);
        }
    }
    crate::quota::save(&app, &config)?;
    // Measuring a large disk takes a while; other changes need not wait for it.
    drop(_guard);
    crate::quota::scan(&app).await?;
    app.rescan.notify_one();
    app.audit_as(&auth, "storage-limit", &format!("{path} {}", f.limit.map_or("default".into(), |l| format!("{} bytes, warning {}", l.limit, l.warn))));
    Ok(StatusCode::NO_CONTENT)
}

pub async fn antivirus(auth: Auth) -> Res<Json<Value>> {
    auth.require_admin()?;
    let enabled = crate::scan::enabled();
    let version = if enabled { crate::scan::version().await } else { None };
    // "ClamAV 1.4.6/28221/Thu Dec 24 09:25:00 2026"; the daemon only answers once signatures are loaded.
    let mut parts = version.as_deref().unwrap_or("").split('/');
    let (engine, signatures, date) = (parts.next().unwrap_or(""), parts.next(), parts.next());
    Ok(Json(json!({ "enabled": enabled, "ready": version.is_some(), "engine": engine, "signatures": signatures, "date": date, "limit": crate::scan::LIMIT })))
}

#[cfg(test)]
mod tests {
    use super::{moved, renamed, Record};

    #[test]
    fn a_taken_over_domain_gives_way() {
        let r = |name: &str, kind: &str, value: &str| Record { name: name.into(), kind: kind.into(), value: value.into(), ttl: None };
        let out = renamed(vec![
            r("files.old.lan", "A", "10.0.0.1"), r("old.lan", "A", "10.0.0.1"),
            r("company.lan", "A", "10.9.9.9"), r("files.company.lan", "CNAME", "x.company.lan"),
            r("company.lan", "MX", "10 mail.company.lan"), r("web.company.lan", "A", "10.9.9.8"),
        ], "old.lan", "company.lan");
        let mut got: Vec<String> = out.iter().map(|r| format!("{} {} {}", r.name, r.kind, r.value)).collect();
        got.sort();
        assert_eq!(got, ["company.lan A 10.0.0.1", "company.lan MX 10 mail.company.lan", "files.company.lan A 10.0.0.1", "web.company.lan A 10.9.9.8"]);
    }

    #[test]
    fn names_follow_the_domain() {
        assert_eq!(moved("files.old.test", "old.test", "new.test"), "files.new.test");
        assert_eq!(moved("old.test", "old.test", "new.test"), "new.test");
        assert_eq!(moved("bold.test", "old.test", "new.test"), "bold.test");
        assert_eq!(moved("files.a.b", "a.b", "x.a.b"), "files.x.a.b");
        assert_eq!(moved("files.x.a.b", "a.b", "x.a.b"), "files.x.a.b");
        assert_eq!(moved("files.x.a.b", "x.a.b", "a.b"), "files.a.b");
    }
}
