//! Links that work without signing in. A read link opens one file or folder: the holder sees
//! exactly what the person who made it can see at that moment. An upload request lets the holder
//! add files to a folder and see nothing in it. Either stops working when its maker can no longer
//! share what it points at.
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
    /// Set for an upload request. Kept in a file of its own, so that a version that does not know
    /// about requests can never mistake one for a read link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<Upload>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Upload {
    /// What the maker asks for; shown to the holder instead of the folder's name.
    pub title: String,
    pub max_file: u64,
    pub max_files: u64,
    pub max_total: u64,
    pub files: u64,
    pub bytes: u64,
}

/// Who has given a link's password, and how often it was got wrong.
#[derive(Default)]
pub struct Gate {
    open: std::sync::Mutex<HashMap<String, (String, Instant)>>,
    failures: std::sync::Mutex<HashMap<String, (u32, Instant)>>,
    /// Files and bytes of each upload request that are on their way. Held in memory, so that a
    /// restart in the middle of an upload costs the request nothing.
    arriving: std::sync::Mutex<HashMap<String, (u64, u64)>>,
}

impl Gate {
    fn arriving(&self, id: &str) -> (u64, u64) {
        self.arriving.lock().unwrap_or_else(|e| e.into_inner()).get(id).copied().unwrap_or_default()
    }

    fn done(&self, id: &str, size: u64) {
        let mut arriving = self.arriving.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((files, bytes)) = arriving.get_mut(id) {
            *files = files.saturating_sub(1);
            *bytes = bytes.saturating_sub(size);
        }
        arriving.retain(|_, (files, _)| *files > 0);
    }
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
    let link = find(&app, &token)?;
    resolve(&app, &token, link.upload.is_some()).await?;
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

fn read_list(app: &App, file: &str) -> Res<Vec<Link>> {
    match std::fs::read(app.state.join(file)) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| anyhow::anyhow!("{file} is damaged: {e}").into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Read links and upload requests together.
pub fn load(app: &App) -> Res<Vec<Link>> {
    let mut list = read_list(app, "links.json")?;
    list.retain(|l| l.upload.is_none());
    list.extend(read_list(app, "requests.json")?.into_iter().filter(|l| l.upload.is_some()));
    Ok(list)
}

/// Every change goes through here, one at a time.
pub fn update<T>(app: &App, change: impl FnOnce(&mut Vec<Link>) -> T) -> Res<T> {
    let _guard = app.links_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut list = load(app)?;
    let before = serde_json::to_vec(&list).map_err(anyhow::Error::from)?;
    let out = change(&mut list);
    if serde_json::to_vec(&list).map_err(anyhow::Error::from)? != before {
        let (requests, links): (Vec<&Link>, Vec<&Link>) = list.iter().partition(|l| l.upload.is_some());
        crate::quota::write_json(&app.state.join("links.json"), &links)?;
        crate::quota::write_json(&app.state.join("requests.json"), &requests)?;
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
    let upload = l.upload.as_ref().map(|u| json!({ "title": u.title, "files": u.files, "bytes": u.bytes, "maxFiles": u.max_files }));
    json!({ "upload": upload, "id": l.id, "path": l.path, "by": l.by, "created": l.created, "expires": l.expires, "downloads": l.downloads, "protected": l.password.is_some(),
            "dir": app.data.join(&l.path).is_dir(), "url": format!("/{}/{}", if l.upload.is_some() { "u" } else { "s" }, l.token) })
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
    upload: Option<NewUpload>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewUpload {
    title: String,
    max_file_mb: u64,
    max_files: u64,
    max_total_mb: u64,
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
    let upload = match f.upload {
        None => None,
        Some(u) => {
            let title = u.title.trim().to_string();
            if !real.is_dir() {
                return Err(Error::bad("Files can only be requested into a folder."));
            }
            if title.is_empty() || title.chars().count() > 120 {
                return Err(Error::bad("Say what you are asking for, in at most 120 characters."));
            }
            if !(1..=102_400).contains(&u.max_file_mb) || !(1..=1000).contains(&u.max_files) || !(u.max_file_mb..=1_048_576).contains(&u.max_total_mb) {
                return Err(Error::bad("Allow 1 to 1000 files, each up to 100 GB, and a total no smaller than one file."));
            }
            Some(Upload { title, max_file: u.max_file_mb << 20, max_files: u.max_files, max_total: u.max_total_mb << 20, files: 0, bytes: 0 })
        }
    };
    let max = settings.link_max_days as i64;
    let days = match f.days {
        // A request always ends: anyone holding it can fill the folder.
        None if upload.is_some() => Some(if max > 0 { max.min(30) } else { 30 }),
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
        created: now, expires: days.map(|d| now + d * 86400), downloads: 0, password, upload,
    };
    let out = view(&link, &app);
    let id = link.id.clone();
    update(&app, |list| list.push(link))?;
    app.audit_as(&auth, if out["upload"].is_null() { "link-create" } else { "upload-request-create" }, &format!("{path} (link {id}{})", days.map(|d| format!(", {d} days")).unwrap_or_default()));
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

fn find(app: &App, token: &str) -> Res<Link> {
    load(app)?.into_iter().find(|l| l.token == token && !l.expired()).ok_or_else(missing)
}

/// The link of the wanted kind and the identity to use it with, if it still holds.
async fn resolve(app: &App, token: &str, upload: bool) -> Res<(Link, Creds, bool)> {
    let link = find(app, token)?;
    if link.upload.is_some() != upload {
        return Err(missing());
    }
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
    let (link, creds, admin) = resolve(&app, &token, false).await?;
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
    let (link, creds, admin) = resolve(&app, &token, false).await?;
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

// ---------- upload requests ----------

/// What the holder of a request is told: nothing about the folder.
pub async fn open_request(State(app): State<Shared>, UrlPath(token): UrlPath<String>, headers: HeaderMap) -> Res<Json<Value>> {
    let (link, _, _) = resolve(&app, &token, true).await?;
    passed(&app, &link, &headers)?;
    let u = link.upload.as_ref().ok_or_else(missing)?;
    let (files, bytes) = app.link_gate.arriving(&link.id);
    Ok(Json(json!({ "title": u.title, "by": link.by, "expires": link.expires, "maxFile": u.max_file,
        "filesLeft": u.max_files.saturating_sub(u.files + files), "bytesLeft": u.max_total.saturating_sub(u.bytes + bytes) })))
}

/// Names that make a computer browsing the folder run or fetch something.
fn hostile(name: &str) -> bool {
    let n = name.to_lowercase();
    n.starts_with('.')
        || ["desktop.ini", "autorun.inf", "thumbs.db"].contains(&n.as_str())
        || [".lnk", ".url", ".scf", ".library-ms", ".searchconnector-ms"].iter().any(|x| n.ends_with(x))
}

/// `report.pdf`, `report (2).pdf`, and so on.
fn numbered(name: &str, n: u32) -> String {
    if n < 2 {
        return name.to_string();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    let mark = format!(" ({n})");
    let mut end = stem.len().min(255usize.saturating_sub(mark.len() + ext.len()));
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{mark}{ext}", &stem[..end])
}

/// Room held for an upload and the partly written file, both given up when this goes, which
/// includes the sender going away.
struct Pending {
    app: Shared,
    id: String,
    size: u64,
    temp: Option<(Dir, String)>,
    kept: bool,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some((dir, name)) = self.temp.as_ref().filter(|_| !self.kept) {
            let _ = dir.remove_file(name);
        }
        self.app.link_gate.done(&self.id, self.size);
    }
}

const PART: (&str, &str) = (".upload-", ".part");

/// Removes what uploads cut off by a restart left behind.
pub fn sweep(data: &std::path::Path, started: std::time::SystemTime) {
    for area in ["homes", "groups", "shares"] {
        for (path, meta) in crate::versions::walk(data, area) {
            let name = path.rsplit('/').next().unwrap_or("");
            if name.len() == PART.0.len() + 16 + PART.1.len() && name.starts_with(PART.0) && name.ends_with(PART.1) && name[PART.0.len()..name.len() - PART.1.len()].bytes().all(|b| b.is_ascii_hexdigit()) && meta.modified().is_ok_and(|m| m < started) {
                let _ = std::fs::remove_file(data.join(&path));
            }
        }
    }
}

/// Opens the requested folder without following links, and starts a file in it under a
/// temporary name.
fn start_file(data: &std::path::Path, folder: &str, temp: &str) -> Res<(Dir, std::fs::File, u32)> {
    use cap_std::fs::MetadataExt;
    let root = Dir::open_ambient_dir(data, cap_std::ambient_authority())?;
    let mut walked = std::path::PathBuf::new();
    for part in folder.split('/') {
        walked.push(part);
        if !root.symlink_metadata(&walked)?.is_dir() {
            return Err(missing());
        }
    }
    let dir = root.open_dir(folder)?;
    let owner = root.metadata(folder.split('/').take(2).collect::<Vec<_>>().join("/"))?.uid();
    let file = dir.open_with(temp, cap_std::fs::OpenOptions::new().write(true).create_new(true))?;
    Ok((dir, file.into_std(), owner))
}

#[derive(Deserialize)]
pub struct Sent {
    name: String,
}

const STALLED: Duration = Duration::from_secs(120);
const DRAINED: usize = 8 << 20;

pub async fn upload(State(app): State<Shared>, UrlPath(token): UrlPath<String>, Query(q): Query<Sent>, headers: HeaderMap, mut body: Body) -> Res<StatusCode> {
    use http_body_util::BodyExt;
    let outcome = receive(&app, &token, &q.name, &headers, &mut body).await;
    if outcome.is_err() {
        // Answering while a small file is still on its way reaches the browser as a gateway
        // error. A large one is cut off: a refused stranger may not keep the server reading.
        let mut drained = 0;
        while drained < DRAINED {
            let Ok(Some(Ok(frame))) = tokio::time::timeout(STALLED, body.frame()).await else { break };
            drained += frame.data_ref().map_or(0, |d| d.len());
        }
    }
    outcome
}

async fn receive(app: &Shared, token: &str, name: &str, headers: &HeaderMap, body: &mut Body) -> Res<StatusCode> {
    use http_body_util::BodyExt;
    use tokio::io::AsyncWriteExt;
    let (link, creds, admin) = resolve(app, token, true).await?;
    passed(app, &link, headers)?;
    let size: u64 = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse().ok())
        .ok_or(Error(StatusCode::LENGTH_REQUIRED, "The size of the upload is missing.".into()))?;
    let name = fsops::valid_entry_name(name)?.to_string();
    if hostile(&name) {
        return Err(Error::bad("A file with that name cannot be sent here."));
    }
    let full = || Error(StatusCode::INSUFFICIENT_STORAGE, "There is no room for this file.".into());
    if crate::versions::paused(app, &crate::versions::config(app)?).is_some() {
        return Err(full());
    }
    // A stranger's file is taken only if it can be looked at.
    if crate::scan::enabled() && size > crate::scan::LIMIT {
        return Err(Error(StatusCode::PAYLOAD_TOO_LARGE, format!("Files can be at most {} each.", crate::quota::human(crate::scan::LIMIT))));
    }
    // Held before the first byte arrives, so uploads made at once cannot pass the limits together.
    {
        let mut arriving = app.link_gate.arriving.lock().unwrap_or_else(|e| e.into_inner());
        let u = load(app)?.into_iter().find(|l| l.id == link.id).and_then(|l| l.upload).ok_or_else(missing)?;
        if size > u.max_file {
            return Err(Error(StatusCode::PAYLOAD_TOO_LARGE, format!("Files can be at most {} each.", crate::quota::human(u.max_file))));
        }
        let held = arriving.get(&link.id).copied().unwrap_or_default();
        if u.files + held.0 >= u.max_files || u.bytes.saturating_add(held.1).saturating_add(size) > u.max_total {
            return Err(Error(StatusCode::INSUFFICIENT_STORAGE, "This request cannot take any more.".into()));
        }
        arriving.insert(link.id.clone(), (held.0 + 1, held.1 + size));
    }
    let mut pending = Pending { app: app.clone(), id: link.id.clone(), size, temp: None, kept: false };
    // The message must not describe the folder's limits to a stranger.
    crate::quota::reserve(app, &format!("{}/{name}", link.path), 0, size).map_err(|_| full())?;

    let temp = format!("{}{}{}", PART.0, random(8), PART.1);
    let (data, folder, t) = (app.data.clone(), link.path.clone(), temp.clone());
    let (dir, file, owner) = read_as(creds, admin, move || start_file(&data, &folder, &t)).await?;
    pending.temp = Some((dir, temp.clone()));
    fsops::give_to(&file, owner)?;
    let mut file = tokio::fs::File::from_std(file);
    let interrupted = || Error::bad("The upload was interrupted.");
    let mut written = 0u64;
    while let Some(frame) = tokio::time::timeout(STALLED, body.frame()).await.map_err(|_| interrupted())? {
        if let Ok(chunk) = frame.map_err(|_| interrupted())?.into_data() {
            written += chunk.len() as u64;
            if written > size {
                return Err(interrupted());
            }
            file.write_all(&chunk).await?;
        }
    }
    if written != size {
        return Err(interrupted());
    }
    file.flush().await?;
    drop(file);

    if crate::scan::enabled() {
        if let crate::scan::Verdict::Infected(virus) = crate::scan::file(&app.data.join(&link.path).join(&temp)).await? {
            app.record("anonymous", &client_ip(headers), "virus-found", &format!("{}/{name}: {virus} (request {} by {})", link.path, link.id, link.by), false);
            let title = link.upload.as_ref().map_or("", |u| u.title.as_str());
            let text = |n| match n {
                1 => format!("A file sent to “{title}” was refused: a virus was found in it."),
                n => format!("{n} files sent to “{title}” were refused: viruses were found in them."),
            };
            crate::scan::found(app, Some(&link.by), &format!("virus-request:{}", link.id), &format!("/files/{}", link.path), text).await;
            return Err(Error(StatusCode::UNPROCESSABLE_ENTITY, "This file was refused by the virus scanner.".into()));
        }
    }

    // A request deleted or ended while the file was on its way takes nothing.
    resolve(app, token, true).await?;
    // Never over a file that is there; the sender is not told that there was one.
    let dir = &pending.temp.as_ref().ok_or_else(interrupted)?.0;
    let mut saved = None;
    for n in (1..=200).chain([0]) {
        let target = if n == 0 { format!("{}-{name}", random(8)) } else { numbered(&name, n) };
        match rustix::fs::renameat_with(dir, temp.as_str(), dir, target.as_str(), rustix::fs::RenameFlags::NOREPLACE) {
            Ok(()) => {
                saved = Some(target);
                break;
            }
            Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(std::io::Error::from(e).into()),
        }
    }
    let saved = saved.ok_or_else(full)?;
    pending.kept = true;
    update(app, |list| {
        for u in list.iter_mut().filter(|l| l.id == link.id).filter_map(|l| l.upload.as_mut()) {
            u.files += 1;
            u.bytes += size;
        }
    })?;
    drop(pending);
    let path = format!("{}/{saved}", link.path);
    app.rescan.notify_one();
    app.record("anonymous", &client_ip(headers), "upload-request-file", &format!("{path} (request {} by {})", link.id, link.by), true);
    let title = link.upload.as_ref().map_or("", |u| u.title.as_str());
    let to = crate::notices::user(app, &link.by).await;
    crate::notices::push(app, &to, &format!("request:{}", link.id), &format!("/files/{}", link.path), |n| {
        format!("{n} file{} received for “{title}”", if n == 1 { "" } else { "s" })
    });
    Ok(StatusCode::NO_CONTENT)
}
