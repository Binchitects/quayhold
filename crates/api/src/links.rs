//! Links that open one file or folder without signing in, read-only. The holder sees exactly what
//! the person who made the link can see at that moment; when they can no longer share it, the
//! link stops working.
use crate::auth::{client_ip, Auth};
use crate::directory::{ADMIN_GROUP, USERS_GID};
use crate::fsops::{self, Creds};
use crate::{api::files::may_manage, shares, App, Error, Res, Shared};
use axum::body::Body;
use axum::extract::{Path as UrlPath, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use cap_std::fs::Dir;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Clone, Serialize, Deserialize)]
pub struct Link {
    /// Names the link in lists and the audit log; knowing it gives no access.
    pub id: String,
    token: String,
    pub path: String,
    /// Who made it, by name and number: a new account with an old name inherits nothing.
    pub by: String,
    by_id: u32,
    pub created: i64,
    pub expires: Option<i64>,
    #[serde(default)]
    pub downloads: u64,
    /// Argon2 hash of the password that opens the link, if it has one.
    #[serde(default)]
    password: Option<String>,
}

/// Who has given a link's password, and how often it was got wrong.
#[derive(Default)]
pub struct Gate {
    open: std::sync::Mutex<HashMap<String, (String, Instant)>>,
    failures: std::sync::Mutex<HashMap<String, (u32, Instant)>>,
}

const PASS_COOKIE: &str = "__Secure-qhl";
const PASS_LASTS: Duration = Duration::from_secs(3600);
const GUESSES: u32 = 10;
const GUESS_WINDOW: Duration = Duration::from_secs(900);

fn hash_password(password: &str) -> Res<String> {
    use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
    let salt = SaltString::generate(&mut OsRng);
    let hash = argon2::Argon2::default().hash_password(password.as_bytes(), &salt).map_err(|e| anyhow::anyhow!("hash a link password: {e}"))?;
    Ok(hash.to_string())
}

fn password_matches(hash: &str, password: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    PasswordHash::new(hash).is_ok_and(|h| argon2::Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
}

/// Refuses a protected link to anyone who has not given its password.
fn passed(app: &App, link: &Link, headers: &HeaderMap) -> Res<()> {
    if link.password.is_none() {
        return Ok(());
    }
    let open = app.link_gate.open.lock().unwrap_or_else(|e| e.into_inner());
    let given = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().strip_prefix(PASS_COOKIE)?.strip_prefix('='))
        .any(|v| open.get(v).is_some_and(|(id, at)| *id == link.id && at.elapsed() < PASS_LASTS));
    if given {
        Ok(())
    } else {
        Err(Error(StatusCode::UNAUTHORIZED, "This link needs a password.".into()))
    }
}

#[derive(Deserialize)]
pub struct Unlock {
    password: String,
}

pub async fn unlock(State(app): State<Shared>, UrlPath(token): UrlPath<String>, headers: HeaderMap, Json(f): Json<Unlock>) -> Res<Response> {
    let (link, _, _) = resolve(&app, &token).await?;
    let Some(hash) = link.password.clone() else { return Ok(StatusCode::NO_CONTENT.into_response()) };
    {
        // Counted before the password is checked, so guesses made at once are counted too.
        let mut failures = app.link_gate.failures.lock().unwrap_or_else(|e| e.into_inner());
        failures.retain(|_, (_, at)| at.elapsed() < GUESS_WINDOW);
        let entry = failures.entry(link.id.clone()).or_insert((0, Instant::now()));
        if entry.0 >= GUESSES {
            return Err(Error(StatusCode::TOO_MANY_REQUESTS, "Too many wrong passwords. Try again in a quarter of an hour.".into()));
        }
        *entry = (entry.0 + 1, Instant::now());
    }
    let password = f.password;
    if !tokio::task::spawn_blocking(move || password_matches(&hash, &password)).await.map_err(anyhow::Error::from)? {
        app.record("anonymous", &client_ip(&headers), "link-password-failed", &format!("{} (link {})", link.path, link.id), false);
        return Err(Error(StatusCode::FORBIDDEN, "That password is not right.".into()));
    }
    app.link_gate.failures.lock().unwrap_or_else(|e| e.into_inner()).remove(&link.id);
    let value = random(32);
    {
        let mut open = app.link_gate.open.lock().unwrap_or_else(|e| e.into_inner());
        open.retain(|_, (_, at)| at.elapsed() < PASS_LASTS);
        open.insert(value.clone(), (link.id.clone(), Instant::now()));
    }
    let cookie = format!("{PASS_COOKIE}={value}; Path=/api/public/{}; HttpOnly; Secure; SameSite=Strict", link.token);
    Ok(([(header::SET_COOKIE, cookie)], StatusCode::NO_CONTENT).into_response())
}

impl Link {
    fn expired(&self) -> bool {
        self.expires.is_some_and(|t| t <= chrono::Utc::now().timestamp())
    }
}

pub fn load(app: &App) -> Res<Vec<Link>> {
    match std::fs::read(app.state.join("links.json")) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| anyhow::anyhow!("links.json is damaged: {e}").into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Every change goes through here, one at a time.
pub fn update<T>(app: &App, change: impl FnOnce(&mut Vec<Link>) -> T) -> Res<T> {
    let _guard = app.links_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = load(app)?;
    let before = serde_json::to_vec(&list).map_err(anyhow::Error::from)?;
    let out = change(&mut list);
    if serde_json::to_vec(&list).map_err(anyhow::Error::from)? != before {
        crate::quota::write_json(&app.state.join("links.json"), &list)?;
    }
    Ok(out)
}

/// Drops links that have run out or whose file or folder is gone.
pub fn prune(app: &App) -> Res<()> {
    update(app, |list| list.retain(|l| !l.expired() && app.data.join(&l.path).symlink_metadata().is_ok()))
}

/// Drops every link into a file or folder that is being removed.
pub fn remove_under(app: &App, path: &str) -> Res<()> {
    update(app, |list| list.retain(|l| !shares::within(&l.path, path)))
}

fn random(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(p, _)| p)
}

/// Sharing is decided on folders, so a file follows the folder it is in.
fn allowed(app: &App, admin: bool, uid: &str, creds: &Creds, path: &str, rules: &[shares::Share]) -> bool {
    let is_file = app.data.join(path).is_file();
    may_manage(admin, uid, creds, if is_file { parent(path) } else { path }, rules)
}

fn view(l: &Link, app: &App) -> Value {
    json!({ "id": l.id, "path": l.path, "by": l.by, "created": l.created, "expires": l.expires, "downloads": l.downloads, "protected": l.password.is_some(),
            "dir": app.data.join(&l.path).is_dir(), "url": format!("/s/{}", l.token) })
}

#[derive(Deserialize)]
pub struct Of {
    #[serde(default)]
    path: String,
}

/// The links to one file or folder that the caller may manage.
pub async fn list(State(app): State<Shared>, auth: Auth, Query(q): Query<Of>) -> Res<Json<Value>> {
    let path = fsops::parts(&q.path)?.join("/");
    if !allowed(&app, auth.admin, &auth.user.uid, &auth.creds, &path, &shares::load(&app)?) {
        return Err(Error::forbidden());
    }
    let settings = app.settings();
    let links: Vec<Value> = load(&app)?.iter().filter(|l| l.path == path && !l.expired()).map(|l| view(l, &app)).collect();
    Ok(Json(json!({ "enabled": settings.public_links, "maxDays": settings.link_max_days, "links": links })))
}

pub async fn all(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    auth.require_admin()?;
    Ok(Json(json!(load(&app)?.iter().filter(|l| !l.expired()).map(|l| view(l, &app)).collect::<Vec<_>>())))
}

#[derive(Deserialize)]
pub struct New {
    path: String,
    days: Option<i64>,
    #[serde(default)]
    password: String,
}

pub async fn create(State(app): State<Shared>, auth: Auth, Json(f): Json<New>) -> Res<Json<Value>> {
    let path = fsops::parts(&f.path)?.join("/");
    let settings = app.settings();
    if !settings.public_links {
        return Err(Error::bad("Links have been turned off by the administrator."));
    }
    let _guard = app.write_lock.lock().await;
    let rules = shares::load(&app)?;
    if path.split('/').count() < 2 || !allowed(&app, auth.admin, &auth.user.uid, &auth.creds, &path, &rules) {
        return Err(Error(StatusCode::FORBIDDEN, "Only the owner or someone with Full control can share this.".into()));
    }
    // A link reached through a link could point anywhere.
    let real = std::fs::canonicalize(app.data.join(&path))?;
    if real != std::fs::canonicalize(&app.data)?.join(&path) || !(real.is_file() || real.is_dir()) {
        return Err(Error::bad("Only files and folders can be shared."));
    }
    let max = settings.link_max_days as i64;
    let days = match f.days {
        None if max > 0 => Some(max),
        None => None,
        Some(d) if (1..=3650).contains(&d) && (max == 0 || d <= max || auth.admin) => Some(d),
        Some(_) if max > 0 => return Err(Error::bad(format!("A link can last at most {max} days."))),
        Some(_) => return Err(Error::bad("Enter a number of days between 1 and 3650.")),
    };
    if !auth.admin {
        check_limit(&app, &auth.user.uid, &path, &rules)?;
    }
    let password = match f.password.as_str() {
        "" => None,
        p if (6..=200).contains(&p.chars().count()) => Some(hash_password(p)?),
        _ => return Err(Error::bad("A link password needs at least 6 characters.")),
    };
    let now = chrono::Utc::now().timestamp();
    let link = Link {
        id: random(4), token: random(16), path: path.clone(), by: auth.user.uid.clone(), by_id: auth.user.uid_number,
        created: now, expires: days.map(|d| now + d * 86400), downloads: 0, password,
    };
    let out = view(&link, &app);
    let id = link.id.clone();
    update(&app, |list| list.push(link))?;
    app.audit_as(&auth, "link-create", &format!("{path} (link {id}{})", days.map(|d| format!(", {d} days")).unwrap_or_default()));
    Ok(Json(out))
}

/// The rules for people who are not administrators: sharing on, and not past their number of items.
pub fn check_limit(app: &App, uid: &str, path: &str, rules: &[shares::Share]) -> Res<()> {
    let s = app.settings();
    if !s.users_may_share {
        return Err(Error::bad("Sharing has been turned off by the administrator."));
    }
    let links = load(app)?;
    let mine: std::collections::BTreeSet<&str> = rules
        .iter()
        .filter(|r| !r.deny && r.by == uid)
        .map(|r| r.path.as_str())
        .chain(links.iter().filter(|l| l.by == uid && !l.expired()).map(|l| l.path.as_str()))
        .collect();
    if s.max_shares_per_user > 0 && !mine.contains(path) && mine.len() >= s.max_shares_per_user as usize {
        return Err(Error::bad(format!("You can share at most {} items. Stop sharing one first.", s.max_shares_per_user)));
    }
    Ok(())
}

pub async fn delete(State(app): State<Shared>, auth: Auth, UrlPath(id): UrlPath<String>) -> Res<StatusCode> {
    let rules = shares::load(&app)?;
    let found = load(&app)?.into_iter().find(|l| l.id == id).ok_or_else(missing)?;
    if found.by != auth.user.uid && !allowed(&app, auth.admin, &auth.user.uid, &auth.creds, &found.path, &rules) {
        return Err(missing());
    }
    update(&app, |list| list.retain(|l| l.id != id))?;
    app.audit_as(&auth, "link-delete", &format!("{} (link {id})", found.path));
    Ok(StatusCode::NO_CONTENT)
}

// ---------- without signing in ----------

/// One answer for unknown, expired, revoked and disallowed links.
fn missing() -> Error {
    Error(StatusCode::NOT_FOUND, "This link does not exist or has ended.".into())
}

/// The link and the identity to read it with, if it still holds.
async fn resolve(app: &App, token: &str) -> Res<(Link, Creds, bool)> {
    let link = load(app)?.into_iter().find(|l| l.token == token && !l.expired()).ok_or_else(missing)?;
    let settings = app.settings();
    if !settings.public_links {
        return Err(missing());
    }
    let now = chrono::Utc::now().timestamp();
    let user = app
        .dir
        .user(&link.by)
        .await?
        .filter(|u| u.uid_number == link.by_id && !u.disabled && !u.admin_lock && u.expires.is_none_or(|t| t > now))
        .ok_or_else(missing)?;
    let mine: Vec<_> = app.dir.groups().await?.into_iter().filter(|g| g.members.contains(&link.by)).collect();
    let admin = mine.iter().any(|g| g.cn == ADMIN_GROUP);
    let creds = Creds { uid: user.uid_number, gid: USERS_GID, groups: mine.iter().map(|g| g.gid).chain([USERS_GID]).collect() };
    let rules = shares::load(app)?;
    if !admin && (!settings.users_may_share || !allowed(app, false, &link.by, &creds, &link.path, &rules)) {
        return Err(missing());
    }
    Ok((link, creds, admin))
}

async fn read_as<T: Send + 'static>(creds: Creds, admin: bool, f: impl FnOnce() -> Res<T> + Send + 'static) -> Res<T> {
    let out = if admin {
        tokio::task::spawn_blocking(f).await.map_err(anyhow::Error::from)?
    } else {
        fsops::run_as(creds, f).await
    };
    // Whatever went wrong, the holder of a link learns nothing about the server.
    out.map_err(|_| missing())
}

enum Found {
    Dir(Vec<Value>),
    File(std::fs::File, u64),
}

/// Opens `sub` inside the shared folder (or the shared file itself). Lookups are confined to the
/// shared folder and links are never followed.
fn open(data: &std::path::Path, shared: &str, sub: &str) -> Res<Found> {
    let root = Dir::open_ambient_dir(data, cap_std::ambient_authority())?;
    let meta = root.symlink_metadata(shared)?;
    if meta.is_file() {
        if !sub.is_empty() {
            return Err(missing());
        }
        return Ok(Found::File(root.open(shared)?.into_std(), meta.len()));
    }
    if !meta.is_dir() {
        return Err(missing());
    }
    let base = root.open_dir(shared)?;
    let mut walked = std::path::PathBuf::new();
    for part in sub.split('/').filter(|p| !p.is_empty()) {
        if part == "." || part == ".." || part.contains('\0') {
            return Err(missing());
        }
        walked.push(part);
        if base.symlink_metadata(&walked)?.is_symlink() {
            return Err(missing());
        }
    }
    if !walked.as_os_str().is_empty() {
        let m = base.symlink_metadata(&walked)?;
        if m.is_file() {
            return Ok(Found::File(base.open(&walked)?.into_std(), m.len()));
        }
    }
    let dir = if walked.as_os_str().is_empty() { base } else { base.open_dir(&walked)? };
    let mut items = Vec::new();
    for entry in dir.entries()? {
        let Ok(name) = entry?.file_name().into_string() else { continue };
        let Ok(m) = dir.symlink_metadata(&name) else { continue };
        if m.is_symlink() || rustix::fs::accessat(&dir, name.as_str(), rustix::fs::Access::READ_OK, rustix::fs::AtFlags::EACCESS).is_err() {
            continue;
        }
        use cap_std::fs::MetadataExt;
        items.push((!m.is_dir(), name.to_lowercase(), json!({ "name": name, "dir": m.is_dir(), "size": m.len(), "modified": m.mtime() })));
    }
    items.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    Ok(Found::Dir(items.into_iter().map(|i| i.2).collect()))
}

fn name_of<'a>(shared: &'a str, sub: &'a str) -> &'a str {
    let last = |p: &'a str| p.trim_matches('/').rsplit('/').next().unwrap_or("");
    if sub.trim_matches('/').is_empty() { last(shared) } else { last(sub) }
}

pub async fn open_public(State(app): State<Shared>, UrlPath(token): UrlPath<String>, Query(q): Query<Of>, headers: HeaderMap) -> Res<Json<Value>> {
    let (link, creds, admin) = resolve(&app, &token).await?;
    passed(&app, &link, &headers)?;
    let (data, shared, sub) = (app.data.clone(), link.path.clone(), q.path.clone());
    let found = read_as(creds, admin, move || open(&data, &shared, &sub)).await?;
    let (dir, size, entries) = match found {
        Found::Dir(entries) => (true, 0, entries),
        Found::File(_, size) => (false, size, Vec::new()),
    };
    Ok(Json(json!({ "name": name_of(&link.path, &q.path), "dir": dir, "size": size, "entries": entries, "by": link.by, "expires": link.expires })))
}

pub async fn download_public(State(app): State<Shared>, UrlPath(token): UrlPath<String>, Query(q): Query<Of>, headers: HeaderMap) -> Res<Response> {
    let (link, creds, admin) = resolve(&app, &token).await?;
    passed(&app, &link, &headers)?;
    let (data, shared, sub) = (app.data.clone(), link.path.clone(), q.path.clone());
    let Found::File(file, len) = read_as(creds, admin, move || open(&data, &shared, &sub)).await? else {
        return Err(missing());
    };
    let full = if q.path.trim_matches('/').is_empty() { link.path.clone() } else { format!("{}/{}", link.path, q.path.trim_matches('/')) };
    update(&app, |list| list.iter_mut().filter(|l| l.id == link.id).for_each(|l| l.downloads += 1))?;
    app.record("anonymous", &client_ip(&headers), "link-download", &format!("{full} (link {} by {})", link.id, link.by), true);
    crate::activity::record(&app, &[(full.clone(), true)]);
    let name = full.rsplit('/').next().unwrap_or("file");
    let stream = tokio_util::io::ReaderStream::new(tokio::fs::File::from_std(file));
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename*=UTF-8''{}", utf8_percent_encode(name, NON_ALPHANUMERIC))),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_string()),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        Body::from_stream(stream),
    )
        .into_response())
}
