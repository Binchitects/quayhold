//! Files and folders, and who may use them. Users act with their own kernel credentials;
//! system administrators may see and manage everything under the data directory.
use crate::auth::Auth;
use crate::directory::{Group, User, ADMIN_GROUP, USERS_GID};
use crate::fsops::{self, Creds, Node};
use crate::shares::{self, Level, Share};
use crate::{App, Error, Res, Shared};
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use http_body_util::BodyExt;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use tokio::io::AsyncWriteExt;

const AREAS: [&str; 3] = ["homes", "groups", "shares"];

#[derive(Deserialize)]
pub struct PathQuery {
    #[serde(default)]
    path: String,
}

/// Runs a file operation as the signed-in user, or with full rights for a system administrator.
pub(crate) async fn act<T: Send + 'static>(auth: &Auth, f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    if auth.admin {
        tokio::task::spawn_blocking(f).await.map_err(anyhow::Error::from)?
    } else {
        fsops::run_as(auth.creds.clone(), f).await
    }
}

/// Records an administrator looking into someone else's personal folder.
pub(crate) fn note_admin_access(app: &App, auth: &Auth, what: &str, path: &str) {
    if auth.admin && path.strip_prefix("homes/").is_some_and(|rest| rest.split('/').next() != Some(auth.user.uid.as_str())) {
        app.audit_as(auth, what, path);
    }
}

fn top_of(path: &str) -> String {
    path.split('/').take(2).collect::<Vec<_>>().join("/")
}

/// Who may change permissions here: administrators, the owner of the personal folder, and
/// anyone holding Full control on this folder or one above it.
pub fn may_manage(auth_admin: bool, uid: &str, creds: &Creds, path: &str, rules: &[Share]) -> bool {
    let Ok(p) = fsops::parts(path) else { return false };
    if p.len() < 2 {
        return false;
    }
    if auth_admin || (p[0] == "homes" && p[1] == uid) {
        return true;
    }
    let mine = std::iter::once(('u', creds.uid)).chain(creds.groups.iter().map(|g| ('g', *g)));
    let mut any = false;
    for principal in mine {
        if let Some(s) = shares::nearest(rules, principal, path) {
            if s.deny && principal.0 == 'u' {
                return false;
            }
            any |= s.full;
        }
    }
    any
}

fn owners(users: &[User]) -> HashMap<u32, String> {
    users.iter().map(|u| (u.uid_number, u.uid.clone())).chain([(0, "System".to_string())]).collect()
}

/// The network path at which this folder is reachable over SMB.
fn smb_path(app: &App, auth: &Auth, path: &str) -> Option<String> {
    let parts: Vec<&str> = path.split('/').collect();
    let defs = shares::defs(app).unwrap_or_default();
    let named = defs.iter().filter(|d| d.enabled && shares::within(path, &d.folder())).max_by_key(|d| d.folder().len());
    let (share, rest): (&str, Vec<&str>) = if let Some(d) = named {
        (d.name.as_str(), path[d.folder().len()..].split('/').filter(|s| !s.is_empty()).collect())
    } else {
        match parts.as_slice() {
            ["homes", u, rest @ ..] if *u == auth.user.uid => ("home", rest.to_vec()),
            ["homes", rest @ ..] => ("users", rest.to_vec()),
            ["groups", rest @ ..] => ("groups", rest.to_vec()),
            _ => return None,
        }
    };
    Some(std::iter::once(share).chain(rest).fold(format!("\\\\{}", app.smb_host), |a, p| format!("{a}\\{p}")))
}

pub async fn list(State(app): State<Shared>, auth: Auth, Query(q): Query<PathQuery>) -> Res<Json<Value>> {
    let path = q.path.trim_matches('/').to_string();
    let users = app.dir.users().await?;
    let names = owners(&users);
    let rules = shares::load(&app)?;
    let defs = shares::defs(&app)?;
    let items = if path.is_empty() {
        auth.require_admin()?;
        AREAS.iter().filter_map(|a| std::fs::metadata(app.data.join(a)).ok().map(|m| (a, m))).map(|(a, m)| {
            use std::os::unix::fs::MetadataExt;
            fsops::Item { name: a.to_string(), is_dir: true, size: 0, modified: m.mtime(), uid: m.uid() }
        }).collect()
    } else {
        let (data, p) = (app.data.clone(), path.clone());
        match act(&auth, move || fsops::open(&data, &p)).await? {
            Node::Dir(items) => items,
            Node::File(..) => return Err(Error::bad("That is a file, not a folder.")),
        }
    };
    note_admin_access(&app, &auth, "admin-browse", &path);
    let inside = path.split('/').count() >= 2 && !path.is_empty();
    let can_write = inside
        && (auth.admin || shares::effective(&app, auth.creds.clone(), &path).await.is_ok_and(|(_, w)| w));
    let entries: Vec<Value> = items
        .iter()
        .map(|i| {
            let child = if path.is_empty() { i.name.clone() } else { format!("{path}/{}", i.name) };
            json!({
                "name": i.name, "dir": i.is_dir, "size": i.size, "modified": i.modified,
                "owner": names.get(&i.uid).cloned().unwrap_or_else(|| i.uid.to_string()),
                "shared": rules.iter().any(|s| s.path == child && !s.deny),
                "share": defs.iter().find(|d| d.folder() == child).map(|d| d.name.clone()),
            })
        })
        .collect();
    Ok(Json(json!({
        "path": path, "entries": entries, "canWrite": can_write,
        "canManage": may_manage(auth.admin, &auth.user.uid, &auth.creds, &path, &rules),
        "smb": if path.is_empty() { None } else { smb_path(&app, &auth, &path) },
    })))
}

pub async fn download(State(app): State<Shared>, auth: Auth, Query(q): Query<PathQuery>) -> Res<Response> {
    let (data, path) = (app.data.clone(), q.path.clone());
    let Node::File(file, len) = act(&auth, move || fsops::open(&data, &path)).await? else {
        return Err(Error::bad("Only files can be downloaded."));
    };
    note_admin_access(&app, &auth, "admin-download", &q.path);
    app.audit_as(&auth, "download", &q.path);
    crate::activity::record(&app, &[(q.path.trim_matches('/').to_string(), true)]);
    let name = q.path.rsplit('/').next().unwrap_or("file");
    let stream = tokio_util::io::ReaderStream::new(tokio::fs::File::from_std(file));
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename*=UTF-8''{}", utf8_percent_encode(name, NON_ALPHANUMERIC))),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct UploadQuery {
    path: String,
    name: String,
}

pub async fn upload(State(app): State<Shared>, auth: Auth, Query(q): Query<UploadQuery>, headers: HeaderMap, mut body: Body) -> Res<StatusCode> {
    // The size is checked against the limits before the file is touched, so it must be declared.
    let size: u64 = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse().ok())
        .ok_or(Error(StatusCode::LENGTH_REQUIRED, "The size of the upload is missing.".into()))?;
    let (data, p, n) = (app.data.clone(), q.path.clone(), q.name.clone());
    // Permission comes first: someone who may not write here must not get space booked, a version
    // kept or a file scanned in their name.
    let allowed = act(&auth, move || {
        fsops::may_create(&data, &p, &n)?;
        fsops::size_of(&data, &p, &n)
    })
    .await;
    let booked = allowed.and_then(|old| crate::quota::reserve(&app, &format!("{}/{}", q.path.trim_matches('/'), q.name), old, size).map(|()| old));
    let old = match booked {
        Ok(old) => old,
        Err(refused) => {
            // Answering while the file is still on its way reaches the browser as a gateway error.
            while body.frame().await.is_some_and(|f| f.is_ok()) {}
            return Err(refused);
        }
    };
    // With a scanner, nothing reaches the folder before it has been looked at.
    let staged = if crate::scan::enabled() { Some(screen(&app, &auth, &q, size, &mut body).await?) } else { None };
    if old > 0 {
        // The user may overwrite it, as checked above.
        crate::versions::keep_current(&app, &format!("{}/{}", q.path.trim_matches('/'), q.name)).await;
    }
    let (data, p, n) = (app.data.clone(), q.path.clone(), q.name.clone());
    let (file, owner, new) = act(&auth, move || fsops::create(&data, &p, &n)).await?;
    if new {
        fsops::give_to(&file, owner)?;
    }
    match staged {
        Some(staged) => {
            let mut to = file;
            tokio::task::spawn_blocking(move || std::io::copy(&mut std::fs::File::open(&staged.0)?, &mut to))
                .await
                .map_err(anyhow::Error::from)??;
        }
        None => receive(&mut body, file).await?,
    }
    app.rescan.notify_one();
    note_admin_access(&app, &auth, "admin-upload", &q.path);
    app.audit_as(&auth, "upload", &format!("{}/{}", q.path, q.name));
    Ok(StatusCode::NO_CONTENT)
}

async fn receive(body: &mut Body, file: std::fs::File) -> Res<()> {
    let mut file = tokio::fs::File::from_std(file);
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| Error::bad("The upload was interrupted."))?;
        if let Ok(chunk) = frame.into_data() {
            file.write_all(&chunk).await?;
        }
    }
    file.flush().await?;
    Ok(())
}

/// Takes the upload into staging and scans it there.
async fn screen(app: &Shared, auth: &Auth, q: &UploadQuery, size: u64, body: &mut Body) -> Res<crate::scan::Staged> {
    let (staged, file) = crate::scan::stage(&app.data)?;
    receive(body, file).await?;
    // Half a file must not replace a whole one.
    if std::fs::metadata(&staged.0)?.len() != size {
        return Err(Error::bad("The upload was interrupted."));
    }
    let at = format!("{}/{}", q.path.trim_matches('/'), q.name);
    if size > crate::scan::LIMIT {
        app.audit_as(auth, "upload-unscanned", &at);
        return Ok(staged);
    }
    if let crate::scan::Verdict::Infected(virus) = crate::scan::file(&staged.0).await? {
        app.record(&auth.user.uid, &auth.ip, "virus-found", &format!("{at}: {virus}"), false);
        let folder = q.path.trim_matches('/');
        let text = |_| format!("“{}” was not saved: a virus was found in it.", q.name);
        crate::scan::found(app, Some(&auth.user.uid), &format!("virus:{at}"), &format!("/files/{folder}"), text).await;
        return Err(Error(StatusCode::UNPROCESSABLE_ENTITY, format!("This file was not saved: it contains a virus ({virus}).")));
    }
    Ok(staged)
}

#[derive(Deserialize)]
pub struct Named {
    path: String,
    name: String,
}

pub async fn mkdir(State(app): State<Shared>, auth: Auth, Json(f): Json<Named>) -> Res<StatusCode> {
    let (data, path, name) = (app.data.clone(), f.path.clone(), f.name.clone());
    let (dir, owner) = act(&auth, move || fsops::mkdir(&data, &path, &name)).await?;
    fsops::give_to(&dir, owner)?;
    note_admin_access(&app, &auth, "admin-change", &f.path);
    app.audit_as(&auth, "mkdir", &format!("{}/{}", f.path, f.name));
    Ok(StatusCode::NO_CONTENT)
}

pub async fn rename(State(app): State<Shared>, auth: Auth, Json(f): Json<Named>) -> Res<StatusCode> {
    let (data, path, name) = (app.data.clone(), f.path.clone(), f.name.clone());
    let _guard = app.write_lock.lock().await;
    act(&auth, move || fsops::rename(&data, &path, &name)).await?;
    let from = fsops::parts(&f.path)?.join("/");
    let parent = from.rsplit_once('/').map_or("", |(p, _)| p);
    shares::renamed(&app, &from, &format!("{parent}/{}", f.name))?;
    note_admin_access(&app, &auth, "admin-change", &f.path);
    app.audit_as(&auth, "rename", &format!("{} -> {}", f.path, f.name));
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct Paths {
    paths: Vec<String>,
}

pub async fn delete(State(app): State<Shared>, auth: Auth, Json(f): Json<Paths>) -> Res<StatusCode> {
    for path in &f.paths {
        // Only for those who may delete it: reading a whole folder is not free.
        let parts = fsops::parts(path)?;
        if parts.len() >= 3 && (auth.admin || shares::effective(&app, auth.creds.clone(), &parts[..parts.len() - 1].join("/")).await?.1) {
            crate::versions::keep_current(&app, &parts.join("/")).await;
        }
        let (data, p) = (app.data.clone(), path.clone());
        act(&auth, move || fsops::delete(&data, &p)).await?;
        // A new file with the same name must not inherit who this one was shared with.
        let gone = fsops::parts(path)?.join("/");
        {
            let _guard = app.write_lock.lock().await;
            shares::forget(&app, &gone)?;
        }
        crate::links::remove_under(&app, &gone)?;
        note_admin_access(&app, &auth, "admin-change", path);
        app.audit_as(&auth, "delete", path);
    }
    app.rescan.notify_one();
    Ok(StatusCode::NO_CONTENT)
}

/// Files and folders other people have shared with the signed-in user.
pub async fn shared_with_me(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    let own = format!("homes/{}", auth.user.uid);
    let list: Vec<Value> = shares::load(&app)?
        .into_iter()
        .filter(|s| (s.kind == "u" && s.id == auth.creds.uid) || (s.kind == "g" && auth.creds.groups.contains(&s.id)))
        .filter(|s| !s.deny && !shares::within(&s.path, &own))
        .map(|s| json!({ "path": s.path, "dir": app.data.join(&s.path).is_dir(), "via": if s.kind == "g" { Some(&s.name) } else { None }, "level": s.level().name(), "expires": s.expires, "by": s.by }))
        .collect();
    Ok(Json(json!(list)))
}

/// The principal that owns a top-level folder by construction, whose access cannot be edited.
fn base_principal(path: &str, users: &[User], groups: &[Group]) -> Option<(char, u32)> {
    let mut p = path.split('/');
    match (p.next()?, p.next()?) {
        ("homes", u) => users.iter().find(|x| x.uid == u).map(|x| ('u', x.uid_number)),
        ("groups", g) => groups.iter().find(|x| x.cn == g).map(|x| ('g', x.gid)),
        _ => groups.iter().find(|x| x.cn == ADMIN_GROUP).map(|x| ('g', x.gid)),
    }
}

/// The permissions that apply to a path: built-in ones, then the nearest rule for each principal.
pub async fn security(State(app): State<Shared>, auth: Auth, Query(q): Query<PathQuery>) -> Res<Json<Value>> {
    let path = fsops::parts(&q.path)?.join("/");
    if path.split('/').count() < 2 {
        return Err(Error::bad("Open one of the folders inside to see its permissions."));
    }
    let rules = shares::load(&app)?;
    if !may_manage(auth.admin, &auth.user.uid, &auth.creds, &path, &rules) {
        return Err(Error(StatusCode::FORBIDDEN, "Only the owner or someone with Full control can see and change these permissions.".into()));
    }
    let meta = std::fs::symlink_metadata(app.data.join(&path))?;
    let users = app.dir.users().await?;
    let groups = app.dir.groups().await?;
    let display = |kind: &str, name: &str| {
        if kind == "u" { users.iter().find(|u| u.uid == name).map(|u| u.name.clone()) } else { None }.unwrap_or_else(|| name.to_string())
    };
    let top = top_of(&path);
    let name = top.split('/').nth(1).unwrap_or("");
    let ace = |kind: &str, name: &str, display: &str, level: &str, source: &str, from: &str| {
        json!({ "kind": kind, "name": name, "display": display, "level": level, "source": source, "from": from, "expires": null, "by": "" })
    };
    let mut entries = Vec::new();
    if top.starts_with("homes/") {
        entries.push(ace("u", name, &display("u", name), "full", "owner", &top));
    } else if top.starts_with("groups/") {
        entries.push(ace("g", name, name, "modify", "group", &top));
    }
    entries.push(ace("g", ADMIN_GROUP, "System administrators", "full", "admins", &top));
    let base = base_principal(&path, &users, &groups);
    let mut seen = std::collections::BTreeSet::new();
    for s in &rules {
        let principal = (if s.kind == "g" { 'g' } else { 'u' }, s.id);
        if Some(principal) == base || !seen.insert(principal) {
            continue;
        }
        if let Some(n) = shares::nearest(&rules, principal, &path) {
            entries.push(json!({
                "kind": n.kind, "name": n.name, "display": display(&n.kind, &n.name), "level": n.level().name(),
                "source": "grant", "from": n.path, "expires": n.expires, "by": n.by,
            }));
        }
    }
    let owner = { use std::os::unix::fs::MetadataExt; owners(&users).get(&meta.uid()).cloned().unwrap_or_default() };
    Ok(Json(json!({ "path": path, "isDir": meta.is_dir(), "canManage": true, "owner": owner, "entries": entries })))
}

#[derive(Deserialize)]
pub struct Rule {
    path: String,
    kind: String,
    name: String,
    /// full, modify, read, none, or remove to delete the rule.
    level: String,
    days: Option<i64>,
}

pub async fn set_security(State(app): State<Shared>, auth: Auth, Json(f): Json<Rule>) -> Res<StatusCode> {
    let path = fsops::parts(&f.path)?.join("/");
    let level = match f.level.as_str() {
        "remove" => None,
        l => Some(Level::parse(l).ok_or_else(|| Error::bad("Unknown access level."))?),
    };
    let _guard = app.write_lock.lock().await;
    let rules = shares::load(&app)?;
    if !may_manage(auth.admin, &auth.user.uid, &auth.creds, &path, &rules) {
        return Err(Error::forbidden());
    }
    let users = app.dir.users().await?;
    let groups = app.dir.groups().await?;
    let id = match f.kind.as_str() {
        "u" => users.iter().find(|u| u.uid == f.name).map(|u| u.uid_number),
        "g" => groups.iter().find(|g| g.cn == f.name).map(|g| g.gid),
        _ => None,
    }
    .ok_or_else(|| Error::bad("No such user or group."))?;
    let principal = (if f.kind == "g" { 'g' } else { 'u' }, id);
    if base_principal(&path, &users, &groups) == Some(principal) || (f.kind == "g" && f.name == ADMIN_GROUP) {
        return Err(Error::bad("Those permissions are built in and cannot be changed."));
    }
    // Administrators are not bound by the sharing limits; taking access away is always allowed.
    if !auth.admin && !matches!(level, None | Some(Level::None)) {
        crate::links::check_limit(&app, &auth.user.uid, &path, &rules)?;
    }
    // A folder reached through a link could point anywhere.
    let real = std::fs::canonicalize(app.data.join(&path))?;
    if !(real.is_dir() || real.is_file()) || real != std::fs::canonicalize(&app.data)?.join(&path) {
        return Err(Error::bad("Only files and folders can be shared."));
    }
    // A single file can be read or changed; there is nothing in it to manage.
    if real.is_file() && level == Some(Level::Full) {
        return Err(Error::bad("Full control applies to folders only."));
    }
    let expires = match f.days {
        None => None,
        Some(d) if (1..=3650).contains(&d) => Some(chrono::Utc::now().timestamp() + d * 86400),
        Some(_) => return Err(Error::bad("Enter a number of days between 1 and 3650.")),
    };
    // Keep an existing end date when only the level changes.
    let kept = rules.iter().find(|s| s.path == path && s.kind == f.kind && s.id == id).and_then(|s| s.expires);
    let share = Share {
        path: path.clone(), kind: f.kind.clone(), name: f.name.clone(), id, write: false, full: false, deny: false,
        by: auth.user.uid.clone(), expires: expires.or(kept),
    };
    // Open network sessions are only ended when access is being taken away.
    let could_write = shares::nearest(&rules, principal, &path).is_some_and(|s| matches!(s.level(), Level::Modify | Level::Full));
    let reduced = match level {
        None | Some(Level::None) => true,
        Some(Level::Read) => could_write,
        Some(Level::Modify | Level::Full) => false,
    };
    let new_access = !matches!(level, None | Some(Level::None)) && shares::nearest(&rules, principal, &path).is_none_or(|s| matches!(s.level(), Level::None));
    shares::set(&app, share.clone(), level).await?;
    if new_access {
        crate::notices::shared(&app, &auth.user.uid, &path, &f.kind, &f.name).await;
    }
    if reduced {
        shares::kick_grant(&app, &share).await;
    }
    app.audit_as(&auth, "permission-change", &format!("{path} {}:{} {}{}", f.kind, f.name, f.level, share.expires.map(|t| format!(" until {t}")).unwrap_or_default()));
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct Check {
    path: String,
    user: String,
}

/// "Effective access": what the kernel would let this user do, which is what SMB applies too.
pub async fn effective(State(app): State<Shared>, auth: Auth, Query(q): Query<Check>) -> Res<Json<Value>> {
    let path = fsops::parts(&q.path)?.join("/");
    let rules = shares::load(&app)?;
    if !may_manage(auth.admin, &auth.user.uid, &auth.creds, &path, &rules) {
        return Err(Error::forbidden());
    }
    let u = app.dir.user(&q.user).await?.ok_or_else(|| Error::bad("No such user."))?;
    let mine: Vec<Group> = app.dir.groups().await?.into_iter().filter(|g| g.members.contains(&u.uid)).collect();
    let creds = Creds { uid: u.uid_number, gid: USERS_GID, groups: mine.iter().map(|g| g.gid).chain([USERS_GID]).collect() };
    let admin = mine.iter().any(|g| g.cn == ADMIN_GROUP);
    let full = may_manage(admin, &u.uid, &creds, &path, &rules);
    let (read, write) = shares::effective(&app, creds, &path).await?;
    let mut via = Vec::new();
    if path.starts_with(&format!("homes/{}", u.uid)) && top_of(&path) == format!("homes/{}", u.uid) {
        via.push("Owner".to_string());
    }
    for g in &mine {
        if top_of(&path) == format!("groups/{}", g.cn) {
            via.push(format!("Member of {}", g.cn));
        }
    }
    if admin {
        via.push("System administrator (web console)".to_string());
    }
    for principal in std::iter::once(('u', u.uid_number)).chain(mine.iter().map(|g| ('g', g.gid))) {
        if let Some(s) = shares::nearest(&rules, principal, &path) {
            via.push(format!("{}: {}", s.name, match s.level() { Level::None => "No access", Level::Read => "Read", Level::Modify => "Modify", Level::Full => "Full control" }));
        }
    }
    Ok(Json(json!({ "read": read, "write": write, "full": full, "via": via })))
}
