//! Folder sharing: a registry of grants, applied to the filesystem as POSIX ACLs.
use crate::{App, Error, Res};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Serialize, Deserialize)]
pub struct Share {
    pub path: String,
    /// "u" for a user, "g" for a group.
    pub kind: String,
    pub name: String,
    pub id: u32,
    pub write: bool,
    /// Full control: may also change who has access here (implies write).
    #[serde(default)]
    pub full: bool,
    /// No access, overriding what would be inherited from a folder above.
    #[serde(default)]
    pub deny: bool,
    /// Who granted it.
    #[serde(default)]
    pub by: String,
    /// Unix time after which the grant is removed.
    #[serde(default)]
    pub expires: Option<i64>,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Level {
    None,
    Read,
    Modify,
    Full,
}

impl Level {
    pub fn parse(s: &str) -> Option<Level> {
        match s {
            "none" => Some(Level::None),
            "read" => Some(Level::Read),
            "modify" => Some(Level::Modify),
            "full" => Some(Level::Full),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Level::None => "none",
            Level::Read => "read",
            Level::Modify => "modify",
            Level::Full => "full",
        }
    }
}

impl Share {
    pub fn level(&self) -> Level {
        if self.deny {
            Level::None
        } else if self.full {
            Level::Full
        } else if self.write {
            Level::Modify
        } else {
            Level::Read
        }
    }
    pub fn set_level(&mut self, level: Level) {
        self.deny = level == Level::None;
        self.full = level == Level::Full;
        self.write = matches!(level, Level::Modify | Level::Full);
    }
}

/// The grant that decides a principal's access at `path`: the one set closest to it.
pub fn nearest<'a>(list: impl IntoIterator<Item = &'a Share>, principal: (char, u32), path: &str) -> Option<&'a Share> {
    list.into_iter().filter(|s| principal_of(s) == principal && within(path, &s.path)).max_by_key(|s| s.path.len())
}

/// The access list. A file that exists but cannot be read is an error, never an empty list:
/// the next save would otherwise wipe every grant.
pub fn load(app: &App) -> Res<Vec<Share>> {
    let path = app.state.join("shares.json");
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| {
            eprintln!("shares.json is damaged: {e}");
            Error(axum::http::StatusCode::INTERNAL_SERVER_ERROR, "The access list is unreadable. Nothing was changed; see the server log.".into())
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

fn save(app: &App, shares: &[Share]) -> Res<()> {
    let tmp = app.state.join("shares.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(shares).map_err(anyhow::Error::from)?)?;
    std::fs::rename(tmp, app.state.join("shares.json"))?;
    Ok(())
}

/// Keeps grants attached to a folder that was renamed; its ACL entries move with it.
/// The caller must hold `write_lock`.
pub fn renamed(app: &App, from: &str, to: &str) -> Res<()> {
    // Editors save by moving the old file aside and putting a new one under the same name. What was
    // shared stays with the name, not with the discarded copy.
    if app.data.join(from).is_file() {
        return Ok(());
    }
    crate::versions::renamed(app, from, to)?;
    crate::links::update(app, |list| {
        for l in list.iter_mut().filter(|l| within(&l.path, from)) {
            l.path = format!("{to}{}", &l.path[from.len()..]);
        }
    })?;
    let mut shares = load(app)?;
    let mut changed = false;
    for s in &mut shares {
        if within(&s.path, from) {
            s.path = format!("{to}{}", &s.path[from.len()..]);
            changed = true;
        }
    }
    if changed {
        save(app, &shares)?;
    }
    let mut quota = crate::quota::config(app)?;
    if quota.folders.keys().any(|p| within(p, from)) {
        quota.folders = std::mem::take(&mut quota.folders)
            .into_iter()
            .map(|(p, l)| if within(&p, from) { (format!("{to}{}", &p[from.len()..]), l) } else { (p, l) })
            .collect();
        crate::quota::save(app, &quota)?;
    }
    let mut defs = defs(app)?;
    let mut moved = false;
    for d in &mut defs {
        if !d.path.is_empty() && within(&d.path, from) {
            d.path = format!("{to}{}", &d.path[from.len()..]);
            moved = true;
        }
    }
    if moved {
        save_defs(app, &defs)?;
    }
    Ok(())
}

/// Drops the rules of a file or folder that was deleted. The caller must hold `write_lock`.
pub fn forget(app: &App, path: &str) -> Res<()> {
    let mut list = load(app)?;
    let before = list.len();
    list.retain(|s| !within(&s.path, path));
    if list.len() != before {
        save(app, &list)?;
    }
    Ok(())
}

pub fn within(path: &str, parent: &str) -> bool {
    path == parent || path.strip_prefix(parent).is_some_and(|r| r.starts_with('/'))
}

/// Adds, changes (`Some(level)`) or removes (`None`) the rule for one principal on one folder,
/// then rebuilds the permissions of the top-level folder it is in.
/// The caller must hold `write_lock` and must have authorised the request.
pub async fn set(app: &App, mut share: Share, level: Option<Level>) -> Res<()> {
    let mut shares = load(app)?;
    // Automatic groups change without ending anyone's session while they give no access. Their
    // members' open sessions may therefore not know of them yet when they are first used.
    let first_for_group = share.kind == "g" && level.is_some() && !shares.iter().any(|s| s.kind == "g" && s.id == share.id);
    let gid = share.id;
    shares.retain(|s| !(s.path == share.path && s.kind == share.kind && s.id == share.id));
    let top: String = share.path.split('/').take(2).collect::<Vec<_>>().join("/");
    if let Some(level) = level {
        share.set_level(level);
        shares.push(share);
    }
    save(app, &shares)?;
    apply(app, &top).await?;
    if first_for_group {
        let auto = crate::autogroups::load(app)?;
        if let Some(g) = app.dir.groups().await?.into_iter().find(|g| g.gid == gid && auto.contains_key(&g.cn)) {
            kick(app, &g.members);
        }
    }
    Ok(())
}

/// Rebuilds one top-level folder from the access list. The caller must hold `write_lock`.
pub async fn apply(app: &App, top: &str) -> Res<()> {
    if !app.data.join(top).is_dir() {
        return Ok(());
    }
    let users = app.dir.users().await?;
    let groups = app.dir.groups().await?;
    let admins_gid = groups.iter().find(|g| g.cn == crate::directory::ADMIN_GROUP).map_or(10001, |g| g.gid);
    let list = load(app)?;
    let data_root = app.data.to_string_lossy().into_owned();
    reconcile_top(app, top, &list, &users, &groups, admins_gid, &data_root, &Default::default()).await?;
    Ok(())
}

// ---------- keeping the disk equal to the access list ----------

#[derive(Clone, Default, Serialize)]
pub struct Report {
    pub at: i64,
    pub folders: usize,
    /// Top-level folders whose permissions did not match the list and were corrected.
    pub fixed: Vec<String>,
    /// Grants dropped because the folder or principal is gone, or the grant expired.
    pub pruned: Vec<String>,
    pub error: Option<String>,
    pub errors: Vec<String>,
}

async fn capture(program: &str, args: &[&str]) -> Res<String> {
    let out = tokio::process::Command::new(program).args(args).output().await?;
    if !out.status.success() {
        eprintln!("{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        return Err(Error::bad("Could not read or change folder permissions."));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// One file's ACL as printed by `getfacl -n`: the named user and group entries, with their
/// read and write bits, for the access ACL and the default ACL.
struct Acl {
    path: String,
    access: std::collections::BTreeMap<(char, u32), (bool, bool)>,
    default: std::collections::BTreeMap<(char, u32), (bool, bool)>,
}

/// getfacl escapes unusual characters in the file name as \ooo.
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() + 0 && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push(u8::from_str_radix(&s[i + 1..i + 4], 8).unwrap_or(b'?'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_acls(scan: &str) -> Vec<Acl> {
    let mut all: Vec<Acl> = Vec::new();
    for line in scan.lines() {
        if let Some(p) = line.strip_prefix("# file: ") {
            all.push(Acl { path: unescape(p.trim_matches('"')), access: Default::default(), default: Default::default() });
            continue;
        }
        let Some(cur) = all.last_mut() else { continue };
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let entry = line.split_whitespace().next().unwrap_or("");
        let (is_default, entry) = match entry.strip_prefix("default:") {
            Some(e) => (true, e),
            None => (false, entry),
        };
        let mut f = entry.split(':');
        let kind = match f.next() { Some("user") => 'u', Some("group") => 'g', _ => continue };
        let Some(id) = f.next().and_then(|q| q.parse::<u32>().ok()) else { continue };
        let perms = f.next().unwrap_or("");
        let bits = (perms.contains('r'), perms.contains('w'));
        if is_default { cur.default.insert((kind, id), bits) } else { cur.access.insert((kind, id), bits) };
    }
    all
}

fn principal_of(s: &Share) -> (char, u32) {
    (if s.kind == "g" { 'g' } else { 'u' }, s.id)
}

fn spec((kind, id): (char, u32)) -> String {
    format!("{kind}:{id}")
}

/// Ends SMB sessions of the people a grant applies to, so a revoked folder closes immediately.
pub async fn kick_grant(app: &App, s: &Share) {
    let users: Vec<String> = if s.kind == "u" {
        vec![s.name.clone()]
    } else {
        app.dir.group(&s.name).await.ok().flatten().map(|g| g.members).unwrap_or_default()
    };
    kick(app, &users);
}

pub fn kick(app: &App, users: &[String]) {
    use std::io::Write;
    if users.is_empty() {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(app.state.join("smb-kick.req")) {
        for u in users {
            let _ = writeln!(f, "{u}");
        }
    }
}

/// Makes the permissions on disk equal to the access list, for every top-level folder:
/// grants are applied, and any other user or group entry (left by an SMB-side move or a manual
/// change) is removed. Run on demand, on a timer and after renames seen over SMB.
pub async fn reconcile(app: &App) -> Res<Report> {
    let _guard = app.write_lock.lock().await;
    let mut report = Report { at: chrono::Utc::now().timestamp(), ..Default::default() };
    let users = app.dir.users().await?;
    let groups = app.dir.groups().await?;
    let admins_gid = groups.iter().find(|g| g.cn == crate::directory::ADMIN_GROUP).map_or(10001, |g| g.gid);
    let now = chrono::Utc::now().timestamp();

    // Drop grants that can no longer apply.
    let all = load(app)?;
    let mut list = Vec::new();
    for s in all {
        let principal_ok = if s.kind == "g" { groups.iter().any(|g| g.gid == s.id) } else { users.iter().any(|u| u.uid_number == s.id) };
        let reason = if s.expires.is_some_and(|t| t <= now) {
            Some("expired")
        } else if !principal_ok {
            Some("user or group removed")
        } else if app.data.join(&s.path).symlink_metadata().is_err() {
            Some("file or folder missing")
        } else {
            None
        };
        match reason {
            Some(r) => {
                report.pruned.push(format!("{} → {} {} ({r})", s.path, if s.kind == "g" { "group" } else { "user" }, s.name));
                if r == "expired" {
                    kick_grant(app, &s).await;
                }
            }
            None => list.push(s),
        }
    }
    if !report.pruned.is_empty() {
        save(app, &list)?;
    }

    let mut tops: Vec<String> = Vec::new();
    for t in ["homes", "groups", "shares"] {
        if let Ok(rd) = std::fs::read_dir(app.data.join(t)) {
            for e in rd.flatten() {
                if e.file_type().is_ok_and(|ft| ft.is_dir()) {
                    tops.push(format!("{t}/{}", e.file_name().to_string_lossy()));
                }
            }
        }
    }
    tops.sort();
    let names: std::collections::HashMap<(char, u32), String> = users
        .iter()
        .map(|u| (('u', u.uid_number), u.uid.clone()))
        .chain(groups.iter().map(|g| (('g', g.gid), format!("group {}", g.cn))))
        .collect();
    let data_root = app.data.to_string_lossy().into_owned();
    for top in tops {
        report.folders += 1;
        // A failure in one folder never stops the others, and never leaves access half-removed:
        // grants are written before anything is taken away.
        match reconcile_top(app, &top, &list, &users, &groups, admins_gid, &data_root, &names).await {
            Ok(Some(what)) => report.fixed.push(what),
            Ok(None) => {}
            Err(e) => report.errors.push(format!("{top}: {}", e.1)),
        }
    }
    if !report.errors.is_empty() {
        report.error = Some(report.errors.join("; "));
    }
    Ok(report)
}

/// Checks one top-level folder against the access list and corrects only what differs.
/// Returns a description of the correction, or None if the folder was already right.
#[allow(clippy::too_many_arguments)]
async fn reconcile_top(
    app: &App,
    top: &str,
    list: &[Share],
    users: &[crate::directory::User],
    groups: &[crate::directory::Group],
    admins_gid: u32,
    data_root: &str,
    names: &std::collections::HashMap<(char, u32), String>,
) -> Res<Option<String>> {
    let (area, name) = top.split_once('/').unwrap_or((top, ""));
    let base: Option<(char, u32)> = match area {
        "homes" => users.iter().find(|u| u.uid == name).map(|u| ('u', u.uid_number)),
        "groups" => groups.iter().find(|g| g.cn == name).map(|g| ('g', g.gid)),
        _ => Some(('g', admins_gid)),
    };
    let grants: Vec<&Share> = list.iter().filter(|s| within(&s.path, top)).collect();
    let abs = app.data.join(top).to_string_lossy().into_owned();
    let before = capture("getfacl", &["-R", "-P", "-n", "-p", "--", &abs]).await?;
    let acls = parse_acls(&before);

    let wanted: std::collections::BTreeSet<(char, u32)> = grants.iter().map(|s| principal_of(s)).collect();
    let mut seen: std::collections::BTreeSet<(char, u32)> = std::collections::BTreeSet::new();
    for a in &acls {
        seen.extend(a.access.keys().chain(a.default.keys()).copied());
    }
    seen.extend(wanted.iter().copied());
    if let Some(b) = base {
        seen.remove(&b);
    }

    // What each principal should have at each path.
    enum Want { Grant(bool, bool), Traverse, Nothing }
    let want = |rel: &str, p: (char, u32)| -> Want {
        let best = nearest(grants.iter().copied(), p, rel);
        if let Some(s) = best.filter(|s| !s.deny) {
            return Want::Grant(true, s.write);
        }
        if grants.iter().any(|s| principal_of(s) == p && !s.deny && s.path != rel && within(&s.path, rel)) {
            return Want::Traverse;
        }
        match best {
            Some(_) => Want::Grant(false, false),
            None => Want::Nothing,
        }
    };

    let mut bad: std::collections::BTreeSet<(char, u32)> = Default::default();
    let mut stale: Vec<(String, (char, u32))> = Vec::new();
    for a in &acls {
        let rel = a.path.strip_prefix(data_root).unwrap_or(&a.path).trim_start_matches('/').to_string();
        let is_dir = std::fs::symlink_metadata(&a.path).is_ok_and(|m| m.is_dir());
        for p in &seen {
            let (have, have_default) = (a.access.get(p), a.default.get(p));
            match want(&rel, *p) {
                Want::Grant(read, write) => {
                    let ok = have.is_some_and(|(r, w)| *r == read && *w == write) && (!is_dir || have_default.is_some_and(|(r, w)| *r == read && *w == write));
                    if !ok {
                        bad.insert(*p);
                    }
                }
                Want::Traverse => {
                    if !have.is_some_and(|(r, w)| *r && !*w) {
                        bad.insert(*p);
                    }
                }
                Want::Nothing => {
                    if have.is_some() || have_default.is_some() {
                        bad.insert(*p);
                        stale.push((a.path.clone(), *p));
                    }
                }
            }
        }
    }
    if bad.is_empty() {
        return Ok(None);
    }

    // 1. Principals the access list does not know at all lose their entries everywhere.
    let rogue: Vec<String> = bad.iter().filter(|p| !wanted.contains(p)).flat_map(|p| [spec(*p), format!("d:{}", spec(*p))]).collect();
    if !rogue.is_empty() {
        capture("setfacl", &["-R", "-P", "-x", &rogue.join(","), "--", &abs]).await?;
    }
    // 2. Grants are (re)written first, parents before children, so nobody loses access meanwhile.
    let fix: std::collections::BTreeSet<(char, u32)> = bad.iter().copied().filter(|p| wanted.contains(p)).collect();
    let mut by_path: std::collections::BTreeMap<(usize, &str), Vec<String>> = Default::default();
    for s in grants.iter().filter(|s| fix.contains(&principal_of(s))) {
        let p = if s.deny { "---" } else if s.write { "rwX" } else { "r-X" };
        let sp = spec(principal_of(s));
        let entry = if app.data.join(&s.path).is_dir() { format!("{sp}:{p},d:{sp}:{p}") } else { format!("{sp}:{p}") };
        by_path.entry((s.path.len(), s.path.as_str())).or_default().push(entry);
    }
    for ((_, path), entries) in &by_path {
        capture("setfacl", &["-R", "-P", "-m", &entries.join(","), "--", &app.data.join(path).to_string_lossy()]).await?;
    }
    // 3. Folders above a deeper grant need list access, or the grantee could not reach it.
    let mut traverse: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> = Default::default();
    for s in grants.iter().filter(|s| !s.deny && fix.contains(&principal_of(s))) {
        let mut a = Path::new(&s.path).parent();
        while let Some(p) = a.filter(|p| p.components().count() >= 2) {
            let ps = p.to_string_lossy().into_owned();
            if within(&ps, top) && nearest(grants.iter().copied(), principal_of(s), &ps).is_none_or(|o| o.deny) {
                traverse.entry(ps).or_default().insert(format!("{}:r-x", spec(principal_of(s))));
            }
            a = p.parent();
        }
    }
    for (path, entries) in &traverse {
        capture("setfacl", &["-m", &entries.iter().cloned().collect::<Vec<_>>().join(","), "--", &app.data.join(path).to_string_lossy()]).await?;
    }
    // 4. Only now remove entries that should not exist on specific paths (a file moved out of a shared folder).
    for (path, p) in stale.iter().filter(|(_, p)| wanted.contains(p)) {
        let entries = if Path::new(path).is_dir() { format!("{},d:{}", spec(*p), spec(*p)) } else { spec(*p) };
        capture("setfacl", &["-x", &entries, "--", path]).await?;
    }
    let who: Vec<&str> = bad.iter().map(|p| names.get(p).map_or("?", |n| n.as_str())).collect();
    Ok(Some(format!("{top} ({})", who.join(", "))))
}

// ---------- effective access ----------

/// What the kernel would let this user do in a folder: the same check SMB access ends up in.
pub async fn effective(app: &App, creds: crate::fsops::Creds, path: &str) -> Res<(bool, bool)> {
    use std::os::unix::ffi::OsStrExt;
    let full = app.data.join(crate::fsops::parts(path)?.join("/"));
    crate::fsops::run_as(creds, move || {
        if full.is_file() {
            let read = std::fs::File::open(&full).is_ok();
            let write = std::fs::OpenOptions::new().append(true).open(&full).is_ok();
            return Ok((read, write));
        }
        let read = std::fs::read_dir(&full).is_ok();
        let c = std::ffi::CString::new(full.as_os_str().as_bytes()).map_err(|_| Error::bad("Invalid path."))?;
        // An unnamed temporary file is created only if writing here is allowed, and vanishes at once.
        // SAFETY: c is a valid NUL-terminated string.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_TMPFILE | libc::O_WRONLY | libc::O_CLOEXEC, 0o600) };
        let write = fd >= 0;
        if write {
            // SAFETY: fd was just opened by us.
            unsafe { libc::close(fd) };
        }
        Ok((read, write))
    })
    .await
}

// ---------- SMB share definitions ----------

fn yes() -> bool {
    true
}

/// A network share, `\\server\name`: a folder under /data, by default /data/shares/name.
#[derive(Clone, Serialize, Deserialize)]
pub struct ShareDef {
    pub name: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub hosts_allow: String,
    #[serde(default)]
    pub max_connections: u32,
    /// Relative to the data directory; empty means shares/<name>.
    #[serde(default)]
    pub path: String,
}

impl ShareDef {
    pub fn folder(&self) -> String {
        if self.path.is_empty() {
            format!("shares/{}", self.name)
        } else {
            self.path.clone()
        }
    }
}

pub fn defs(app: &App) -> Res<Vec<ShareDef>> {
    match std::fs::read_to_string(app.state.join("smb-shares.json")) {
        Ok(text) => serde_json::from_str(&text).map_err(|_| Error::bad("The share definitions are unreadable. Nothing was changed.")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

pub fn save_defs(app: &App, defs: &[ShareDef]) -> Res<()> {
    let tmp = app.state.join("smb-shares.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(defs).map_err(anyhow::Error::from)?)?;
    std::fs::rename(tmp, app.state.join("smb-shares.json"))?;
    Ok(())
}
