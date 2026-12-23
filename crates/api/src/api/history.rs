//! Previous versions of files, deleted files, and the administration of both.
use super::files::{act, may_manage, note_admin_access};
use crate::auth::Auth;
use crate::backup;
use crate::versions::{self, Index, Version};
use crate::{fsops, shares, App, Error, Res, Shared};
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;

#[derive(Deserialize)]
pub struct Of {
    #[serde(default)]
    path: String,
    #[serde(default)]
    id: u32,
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(p, _)| p)
}

fn manages(app: &App, auth: &Auth, path: &str) -> Res<bool> {
    Ok(auth.admin || may_manage(false, &auth.user.uid, &auth.creds, path, &shares::load(app)?))
}

/// The history of a path as far as this user may see it. An existing file needs read access; a
/// deleted one can only be seen by those who manage the folder it was in.
async fn visible(app: &App, auth: &Auth, path: &str) -> Res<(Index, bool)> {
    let exists = app.data.join(path).is_file();
    let manager = manages(app, auth, parent(path))?;
    if exists {
        let (data, p) = (app.data.clone(), path.to_string());
        act(auth, move || fsops::open(&data, &p).map(|_| ())).await?;
    } else if !manager {
        return Err(Error::not_found("Not found."));
    }
    let mut index = versions::read_index(app, path).unwrap_or_else(|| Index { path: path.to_string(), ..Default::default() });
    // A new file under the name of a deleted one does not reveal what the old one held.
    if !manager {
        let generation = index.generation;
        index.versions.retain(|v| v.generation == generation);
    }
    Ok((index, exists))
}

pub async fn list(State(app): State<Shared>, auth: Auth, Query(q): Query<Of>) -> Res<Json<Value>> {
    let path = fsops::parts(&q.path)?.join("/");
    let (index, exists) = visible(&app, &auth, &path).await?;
    let current = exists && versions::is_current(&app, &index);
    let newest = index.versions.last().map(|v| v.id);
    let can_restore = if exists { shares::effective(&app, auth.creds.clone(), &path).await?.1 || auth.admin } else { manages(&app, &auth, parent(&path))? };
    let list: Vec<Value> = index
        .versions
        .iter()
        .rev()
        .map(|v| json!({ "id": v.id, "at": v.at, "modified": v.modified, "size": v.size, "current": current && Some(v.id) == newest }))
        .collect();
    Ok(Json(json!({ "path": path, "exists": exists, "canRestore": can_restore, "enabled": versions::config(&app)?.enabled, "versions": list })))
}

fn find(index: &Index, id: u32) -> Res<Version> {
    index.versions.iter().find(|v| v.id == id).cloned().ok_or_else(|| Error::not_found("That version no longer exists."))
}

fn attachment(name: &str) -> String {
    format!("attachment; filename*=UTF-8''{}", utf8_percent_encode(name, NON_ALPHANUMERIC))
}

pub async fn download(State(app): State<Shared>, auth: Auth, Query(q): Query<Of>) -> Res<Response> {
    let path = fsops::parts(&q.path)?.join("/");
    let v = find(&visible(&app, &auth, &path).await?.0, q.id)?;
    let res = app.store.get(&versions::object_key(&v.sha)).await?;
    note_admin_access(&app, &auth, "admin-download", &path);
    app.audit_as(&auth, "version-download", &format!("{path} #{}", v.id));
    let name = path.rsplit('/').next().unwrap_or("file");
    Ok((
        [(header::CONTENT_TYPE, "application/octet-stream".to_string()), (header::CONTENT_LENGTH, v.size.to_string()), (header::CONTENT_DISPOSITION, attachment(name))],
        Body::from_stream(res.bytes_stream()),
    )
        .into_response())
}

/// Creates the folders leading to `folder` that no longer exist.
async fn create_folders(app: &App, auth: &Auth, folder: &str) -> Res<()> {
    let parts: Vec<String> = folder.split('/').map(str::to_string).collect();
    if parts.len() < 2 || !app.data.join(&parts[..2].join("/")).is_dir() {
        return Err(Error::bad("The top-level folder this file was in no longer exists."));
    }
    for n in 3..=parts.len() {
        let (up, name) = (parts[..n - 1].join("/"), parts[n - 1].clone());
        if app.data.join(&up).join(&name).is_dir() {
            continue;
        }
        let data = app.data.clone();
        let (dir, owner) = act(auth, move || fsops::mkdir(&data, &up, &name)).await?;
        fsops::give_to(&dir, owner)?;
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct Restore {
    path: String,
    id: u32,
}

pub async fn restore(State(app): State<Shared>, auth: Auth, Json(f): Json<Restore>) -> Res<StatusCode> {
    let path = fsops::parts(&f.path)?.join("/");
    let (index, exists) = visible(&app, &auth, &path).await?;
    let v = find(&index, f.id)?;
    let (folder, name) = (parent(&path).to_string(), path.rsplit('/').next().unwrap_or("").to_string());
    if exists && !auth.admin && !shares::effective(&app, auth.creds.clone(), &path).await?.1 {
        return Err(Error::forbidden());
    }
    let temp = crate::backup::fetch(&app, &v.sha).await?;
    let done = async {
        if exists {
            // What is replaced becomes a version of its own, so restoring can be undone.
            versions::keep_current(&app, &path).await;
        } else {
            create_folders(&app, &auth, &folder).await?;
        }
        let old = std::fs::symlink_metadata(app.data.join(&path)).map_or(0, |m| m.len());
        crate::quota::reserve(&app, &path, old, v.size)?;
        let (data, up, n) = (app.data.clone(), folder.clone(), name.clone());
        let (file, owner, new) = act(&auth, move || fsops::create(&data, &up, &n)).await?;
        if new {
            fsops::give_to(&file, owner)?;
        }
        let mut file = tokio::fs::File::from_std(file);
        tokio::io::copy(&mut tokio::fs::File::open(&temp).await?, &mut file).await?;
        file.flush().await?;
        Res::Ok(())
    }
    .await;
    let _ = tokio::fs::remove_file(&temp).await;
    done?;
    if !exists {
        versions::revive(&app, &path)?;
    }
    versions::keep_current(&app, &path).await;
    app.rescan.notify_one();
    note_admin_access(&app, &auth, "admin-change", &path);
    app.audit_as(&auth, "version-restore", &format!("{path} #{}", v.id));
    Ok(StatusCode::NO_CONTENT)
}

/// Deleted files under a folder that the user manages.
pub async fn deleted(State(app): State<Shared>, auth: Auth, Query(q): Query<Of>) -> Res<Json<Value>> {
    let folder = if q.path.trim_matches('/').is_empty() { String::new() } else { fsops::parts(&q.path)?.join("/") };
    if !manages(&app, &auth, &folder)? {
        return Err(Error(StatusCode::FORBIDDEN, "Only the owner or someone with Full control can see deleted files here.".into()));
    }
    let mut found = versions::deleted_under(&app, &folder);
    if folder.is_empty() {
        found = ["homes", "groups", "shares"].iter().flat_map(|a| versions::deleted_under(&app, a)).collect();
    }
    found.sort_by_key(|i| std::cmp::Reverse(i.deleted));
    found.truncate(500);
    let list: Vec<Value> = found
        .iter()
        .filter_map(|i| {
            let v = i.versions.last()?;
            Some(json!({ "path": i.path, "deletedAt": i.deleted, "size": v.size, "modified": v.modified, "id": v.id, "versions": i.versions.len() }))
        })
        .collect();
    Ok(Json(json!(list)))
}

pub async fn status(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    auth.require_admin()?;
    let config = versions::config(&app)?;
    let progress = app.versions.progress.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let store = app.store.status().await.unwrap_or_else(|e| json!({ "status": "unreachable", "error": format!("{e:#}") }));
    let disk = rustix::fs::statvfs(&app.data).map(|s| (s.f_bavail * s.f_frsize, s.f_blocks * s.f_frsize)).unwrap_or_default();
    let shared = app.clone();
    let totals = tokio::task::spawn_blocking(move || versions::totals(&shared)).await.map_err(anyhow::Error::from)?;
    Ok(Json(json!({ "config": config, "progress": progress, "totals": totals, "store": store, "diskFree": disk.0, "diskTotal": disk.1 })))
}

pub async fn set_config(State(app): State<Shared>, auth: Auth, Json(c): Json<versions::Config>) -> Res<StatusCode> {
    auth.require_admin()?;
    versions::save_config(&app, &c)?;
    app.audit_as(&auth, "versions-settings", &serde_json::to_string(&c).unwrap_or_default());
    let shared = app.clone();
    // Tighter limits take effect now rather than at the next hourly tidy.
    tokio::spawn(async move {
        if let Err(e) = versions::tidy(&shared).await {
            eprintln!("version history: {e:#}");
        }
    });
    Ok(StatusCode::NO_CONTENT)
}

/// Removes the history of a file, or of everything under a folder.
pub async fn purge(State(app): State<Shared>, auth: Auth, Query(q): Query<Of>) -> Res<Json<Value>> {
    auth.require_admin()?;
    let path = fsops::parts(&q.path)?.join("/");
    let removed = versions::purge(&app, &path)?;
    app.audit_as(&auth, "versions-purge", &format!("{path} ({removed} files)"));
    let shared = app.clone();
    tokio::spawn(async move {
        if let Err(e) = versions::tidy(&shared).await {
            eprintln!("version history: {e:#}");
        }
    });
    Ok(Json(json!({ "removed": removed })))
}

// ---------- backups ----------

pub async fn backups(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    auth.require_admin()?;
    let config = backup::config(&app)?;
    let job = app.backups.job.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let (list, error) = match backup::list(&app).await {
        Ok(l) => (l, None),
        Err(e) => (vec![], Some(format!("{e:#}"))),
    };
    Ok(Json(json!({
        "config": config, "job": job, "backups": list, "error": error,
        "mirrorAvailable": backup::mirror_dir().is_some(), "mirrorSameDisk": backup::mirror_on_data_disk(&app), "mirrorLocked": backup::mirror_locked(&app),
    })))
}

pub async fn backup_config(State(app): State<Shared>, auth: Auth, Json(c): Json<backup::Config>) -> Res<StatusCode> {
    auth.require_admin()?;
    backup::save_config(&app, &c)?;
    app.audit_as(&auth, "backup-settings", &serde_json::to_string(&c).unwrap_or_default());
    Ok(StatusCode::NO_CONTENT)
}

pub async fn backup_now(State(app): State<Shared>, auth: Auth) -> Res<StatusCode> {
    auth.require_admin()?;
    backup::start(&app, "manual")?;
    app.audit_as(&auth, "backup-start", "");
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
pub struct RestoreBackup {
    /// Only the files here; empty means everything, accounts and settings included.
    #[serde(default)]
    path: String,
}

pub async fn backup_restore(State(app): State<Shared>, auth: Auth, Path(id): Path<String>, Json(f): Json<RestoreBackup>) -> Res<StatusCode> {
    auth.require_admin()?;
    backup::valid_id(&id)?;
    let under = f.path.trim_matches('/');
    let under = if under.is_empty() { None } else { Some(fsops::parts(under)?.join("/")) };
    app.audit_as(&auth, "backup-restore-start", &format!("{id} {}", under.as_deref().unwrap_or("everything")));
    backup::start_restore(&app, id, under, auth.user.uid.clone())?;
    Ok(StatusCode::ACCEPTED)
}

/// The files and folders one level below `path` in a backup.
pub async fn backup_contents(State(app): State<Shared>, auth: Auth, Path(id): Path<String>, Query(q): Query<Of>) -> Res<Json<Value>> {
    auth.require_admin()?;
    let m = backup::manifest(&app, backup::valid_id(&id)?).await?;
    let folder = q.path.trim_matches('/');
    let below = |p: &str| -> Option<String> {
        let rest = if folder.is_empty() { p } else { p.strip_prefix(folder)?.strip_prefix('/')? };
        (!rest.contains('/')).then(|| rest.to_string())
    };
    let folders: Vec<String> = if folder.is_empty() {
        ["homes", "groups", "shares"].map(String::from).to_vec()
    } else {
        m.folders.iter().filter_map(|f| below(&f.path)).collect()
    };
    let files: Vec<Value> = m.files.iter().filter_map(|f| Some(json!({ "name": below(&f.path)?, "size": f.size }))).collect();
    Ok(Json(json!({ "folders": folders, "files": files })))
}

pub async fn backup_delete(State(app): State<Shared>, auth: Auth, Path(id): Path<String>) -> Res<StatusCode> {
    auth.require_admin()?;
    backup::remove(&app, backup::valid_id(&id)?).await?;
    app.audit_as(&auth, "backup-delete", &id);
    Ok(StatusCode::NO_CONTENT)
}
