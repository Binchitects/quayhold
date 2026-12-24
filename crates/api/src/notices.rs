//! Notifications kept for each person, and the folders they asked to hear about.
use crate::auth::Auth;
use crate::directory::{ADMIN_GROUP, USERS_GID};
use crate::fsops::{self, Creds};
use crate::{App, Error, Res, Shared};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

const KEPT: usize = 100;
const KEPT_SECONDS: i64 = 90 * 86400;
const WATCHES: usize = 20;
const WATCHED_FILES: usize = 50_000;

#[derive(Clone, Serialize, Deserialize)]
pub struct Notice {
    pub id: u64,
    pub at: i64,
    /// Unread notices about the same thing are merged.
    key: String,
    count: u64,
    pub text: String,
    /// Where in the web app it leads.
    pub link: String,
    pub read: bool,
}

#[derive(Default, Serialize, Deserialize)]
struct Inbox {
    /// A new account with an old name inherits nothing.
    uid_number: u32,
    #[serde(default)]
    items: Vec<Notice>,
    #[serde(default)]
    watches: Vec<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct All {
    next: u64,
    people: BTreeMap<String, Inbox>,
}

fn load(app: &App) -> Res<All> {
    match std::fs::read(app.state.join("notices.json")) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| anyhow::anyhow!("notices.json is damaged: {e}").into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(All::default()),
        Err(e) => Err(e.into()),
    }
}

fn update<T>(app: &App, change: impl FnOnce(&mut All) -> T) -> Res<T> {
    let _guard = app.notices_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut all = load(app)?;
    let out = change(&mut all);
    crate::quota::write_json(&app.state.join("notices.json"), &all)?;
    Ok(out)
}

fn inbox<'a>(all: &'a mut All, uid: &str, uid_number: u32) -> &'a mut Inbox {
    let inbox = all.people.entry(uid.to_string()).or_default();
    if inbox.uid_number != uid_number {
        *inbox = Inbox { uid_number, ..Default::default() };
    }
    inbox
}

/// Tells each of `to` (name, number) something. `text` is built from how many times it has
/// happened since they last looked. A failure is logged: it must not undo what happened.
pub fn push(app: &App, to: &[(String, u32)], key: &str, link: &str, text: impl Fn(u64) -> String) {
    let now = chrono::Utc::now().timestamp();
    let done = update(app, |all| {
        for (uid, number) in to {
            all.next += 1;
            let id = all.next;
            let inbox = inbox(all, uid, *number);
            let count = inbox.items.iter().position(|n| !n.read && n.key == key).map_or(0, |i| inbox.items.remove(i).count) + 1;
            inbox.items.insert(0, Notice { id, at: now, key: key.to_string(), count, text: text(count), link: link.to_string(), read: false });
            inbox.items.retain(|n| now - n.at < KEPT_SECONDS);
            inbox.items.truncate(KEPT);
        }
    });
    if let Err(e) = done {
        eprintln!("could not record a notification: {}", e.1);
    }
}

async fn people(app: &App, keep: impl Fn(&crate::directory::User) -> bool) -> Vec<(String, u32)> {
    app.dir.users().await.unwrap_or_default().into_iter().filter(|u| keep(u)).map(|u| (u.uid, u.uid_number)).collect()
}

pub async fn admins(app: &App) -> Vec<(String, u32)> {
    let group = app.dir.group(ADMIN_GROUP).await.ok().flatten();
    people(app, |u| group.as_ref().is_some_and(|g| g.members.contains(&u.uid))).await
}

pub async fn user(app: &App, uid: &str) -> Vec<(String, u32)> {
    people(app, |u| u.uid == uid).await
}

/// The identity a person has on the files themselves, without any administrator's reach.
fn creds(user: &crate::directory::User, groups: &[crate::directory::Group]) -> Creds {
    let gids = groups.iter().filter(|g| g.members.contains(&user.uid)).map(|g| g.gid).chain([USERS_GID]).collect();
    Creds { uid: user.uid_number, gid: USERS_GID, groups: gids }
}

/// The web address of the folder holding a shared item.
fn place(path: &str, dir: bool) -> String {
    let folder = if dir { path } else { path.rsplit_once('/').map_or(path, |(p, _)| p) };
    format!("/files/{folder}")
}

/// Someone was given access: tells the person, or the members of the group, as they are now.
pub async fn shared(app: &App, by: &str, path: &str, kind: &str, name: &str) {
    let members = match kind {
        "g" => app.dir.group(name).await.ok().flatten().map(|g| g.members).unwrap_or_default(),
        _ => vec![name.to_string()],
    };
    // Only those who can in fact open it: someone may be denied what their group is given, and
    // must not learn its name.
    let users = app.dir.users().await.unwrap_or_default();
    let groups = app.dir.groups().await.unwrap_or_default();
    let mut to = Vec::new();
    for u in users.iter().filter(|u| u.uid != by && members.contains(&u.uid)) {
        if crate::shares::effective(app, creds(u, &groups), path).await.is_ok_and(|(read, _)| read) {
            to.push((u.uid.clone(), u.uid_number));
        }
    }
    let item = path.rsplit('/').next().unwrap_or(path);
    let dir = app.data.join(path).is_dir();
    // A single file cannot be browsed to, so it leads to the list of what is shared.
    let link = if dir { place(path, true) } else { "/shared".to_string() };
    push(app, &to, &format!("shared:{path}"), &link, |_| format!("{by} shared “{item}” with you"));
}

pub fn forget(app: &App, uid: &str) -> Res<()> {
    update(app, |all| {
        all.people.remove(uid);
    })
}

pub async fn list(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    let all = load(&app)?;
    let mine = all.people.get(&auth.user.uid).filter(|i| i.uid_number == auth.user.uid_number);
    let now = chrono::Utc::now().timestamp();
    let items: Vec<&Notice> = mine.map(|i| i.items.iter().filter(|n| now - n.at < KEPT_SECONDS).collect()).unwrap_or_default();
    Ok(Json(json!({ "unread": items.iter().filter(|n| !n.read).count(), "items": items, "watches": mine.map(|i| i.watches.clone()).unwrap_or_default() })))
}

pub async fn read(State(app): State<Shared>, auth: Auth) -> Res<StatusCode> {
    update(&app, |all| inbox(all, &auth.user.uid, auth.user.uid_number).items.iter_mut().for_each(|n| n.read = true))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn clear(State(app): State<Shared>, auth: Auth) -> Res<StatusCode> {
    update(&app, |all| inbox(all, &auth.user.uid, auth.user.uid_number).items.clear())?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct Watch {
    path: String,
    on: bool,
}

pub async fn watch(State(app): State<Shared>, auth: Auth, Json(f): Json<Watch>) -> Res<StatusCode> {
    let path = fsops::parts(&f.path)?.join("/");
    if f.on {
        // With their own identity, as it will be checked later: an administrator's reach into
        // other people's folders would otherwise promise notices that never come.
        let (data, p) = (app.data.clone(), path.clone());
        match fsops::run_as(auth.creds.clone(), move || snapshot(&data, &p)).await? {
            Snapshot::Files(_) => {}
            Snapshot::Closed => return Err(Error(StatusCode::FORBIDDEN, "You can watch only folders you have been given access to.".into())),
            Snapshot::TooBig => return Err(Error::bad("That folder holds too many files to watch. Watch a folder inside it.")),
        }
    }
    update(&app, |all| {
        let watches = &mut inbox(all, &auth.user.uid, auth.user.uid_number).watches;
        watches.retain(|w| w != &path);
        if f.on {
            if watches.len() >= WATCHES {
                return Err(Error::bad(format!("You can watch at most {WATCHES} folders.")));
            }
            watches.push(path.clone());
        }
        Ok(())
    })??;
    Ok(StatusCode::NO_CONTENT)
}

type Files = HashMap<String, (u64, i64, i64)>;

enum Snapshot {
    Files(Files),
    /// Gone, or not open to the watcher.
    Closed,
    TooBig,
}

/// A folder may be open only as the way to one shared file in it; the others must not be counted.
fn readable(path: &std::path::Path) -> bool {
    rustix::fs::accessat(rustix::fs::CWD, path, rustix::fs::Access::READ_OK, rustix::fs::AtFlags::EACCESS).is_ok()
}

/// Path to size and modification time of everything the caller can see under `folder`. Runs with
/// the watcher's identity.
fn snapshot(data: &std::path::Path, folder: &str) -> Res<Snapshot> {
    use std::os::unix::fs::MetadataExt;
    if !std::fs::symlink_metadata(data.join(folder)).is_ok_and(|m| m.is_dir()) || std::fs::read_dir(data.join(folder)).is_err() {
        return Ok(Snapshot::Closed);
    }
    let mut files = Files::new();
    let mut stack = vec![folder.to_string()];
    let mut visited = 0;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(data.join(&dir)) else { continue };
        for e in entries.flatten() {
            visited += 1;
            if visited > WATCHED_FILES {
                return Ok(Snapshot::TooBig);
            }
            let (Ok(name), Ok(m)) = (e.file_name().into_string(), e.metadata()) else { continue };
            let path = format!("{dir}/{name}");
            if m.is_dir() {
                stack.push(path);
            } else if m.is_file() && !crate::versions::excluded(&path) && readable(&data.join(&path)) {
                files.insert(path, (m.len(), m.mtime(), m.mtime_nsec()));
            }
        }
    }
    Ok(Snapshot::Files(files))
}

type Seen = HashMap<(String, u32, String), Files>;

async fn check(app: &Shared, seen: &mut Seen) -> Res<()> {
    let watching: Vec<(String, u32, Vec<String>)> = load(app)?.people.into_iter().filter(|(_, i)| !i.watches.is_empty()).map(|(u, i)| (u, i.uid_number, i.watches)).collect();
    seen.retain(|(uid, number, path), _| watching.iter().any(|(u, n, w)| u == uid && n == number && w.contains(path)));
    if watching.is_empty() {
        return Ok(());
    }
    let users = app.dir.users().await?;
    let groups = app.dir.groups().await?;
    for (uid, number, watches) in watching {
        let Some(user) = users.iter().find(|u| u.uid == uid && u.uid_number == number && !u.disabled) else { continue };
        let creds = creds(user, &groups);
        for folder in watches {
            let (data, f) = (app.data.clone(), folder.clone());
            let Snapshot::Files(now) = fsops::run_as(creds.clone(), move || snapshot(&data, &f)).await? else {
                seen.remove(&(uid.clone(), number, folder));
                continue;
            };
            let key = (uid.clone(), number, folder.clone());
            if let Some(before) = seen.get(&key) {
                let added = now.keys().filter(|p| !before.contains_key(*p)).count();
                let changed = now.iter().filter(|(p, s)| before.get(*p).is_some_and(|b| b != *s)).count();
                let removed = before.keys().filter(|p| !now.contains_key(*p)).count();
                if added + changed + removed > 0 {
                    let what: Vec<String> = [(added, "added"), (changed, "changed"), (removed, "removed")].iter().filter(|(n, _)| *n > 0).map(|(n, w)| format!("{n} {w}")).collect();
                    let what = what.join(", ");
                    push(app, &[(uid.clone(), number)], &format!("watch:{folder}"), &place(&folder, true), |times| {
                        if times > 1 { format!("“{folder}” keeps changing; latest: {what}") } else { format!("Files in “{folder}”: {what}") }
                    });
                }
            }
            seen.insert(key, now);
        }
    }
    Ok(())
}

pub async fn run(app: Shared) {
    while !app.ready.load(std::sync::atomic::Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let mut seen = Seen::new();
    loop {
        let started = Instant::now();
        if let Err(e) = check(&app, &mut seen).await {
            eprintln!("could not check watched folders: {}", e.1);
        }
        tokio::time::sleep(Duration::from_secs(10).max(started.elapsed() * 20)).await;
    }
}
