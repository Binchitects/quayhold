//! Storage limits. The configuration is /state/quota.json; this module measures the folders and
//! publishes /state/usage.json, which the web upload, the Samba library and `dfree` all obey.
use crate::{shares, App, Error, Res, Shared};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq)]
pub struct Limit {
    /// Bytes; 0 means no limit.
    pub limit: u64,
    /// Bytes at which a warning is raised; 0 means none.
    #[serde(default)]
    pub warn: u64,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Config {
    /// Refuse writes past a limit. Off, limits are only reported.
    pub enforce: bool,
    /// For personal and group folders that have no entry of their own.
    pub default_user: Limit,
    pub default_group: Limit,
    /// By folder, relative to the data directory.
    pub folders: BTreeMap<String, Limit>,
}

impl Default for Config {
    fn default() -> Self {
        Config { enforce: true, default_user: Limit::default(), default_group: Limit::default(), folders: BTreeMap::new() }
    }
}

impl Config {
    pub fn of(&self, path: &str) -> Limit {
        if let Some(l) = self.folders.get(path) {
            return *l;
        }
        match path.split('/').collect::<Vec<_>>().as_slice() {
            ["homes", _] => self.default_user,
            ["groups", _] => self.default_group,
            _ => Limit::default(),
        }
    }
}

pub fn config(app: &App) -> Res<Config> {
    match std::fs::read_to_string(app.state.join("quota.json")) {
        Ok(s) => serde_json::from_str(&s).map_err(|e| anyhow::anyhow!("quota.json is damaged: {e}").into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(e.into()),
    }
}

pub fn save(app: &App, c: &Config) -> Res<()> {
    write_json(&app.state.join("quota.json"), c)
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Res<()> {
    write_mode(path, value, 0o660)
}

/// The permissions are set before the file appears under its name.
fn write_mode<T: Serialize>(path: &Path, value: &T, mode: u32) -> Res<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec(value).map_err(anyhow::Error::from)?)?;
    std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Folder {
    pub path: String,
    pub used: u64,
    pub files: u64,
    pub limit: u64,
    pub warn: u64,
    pub enforce: bool,
}

impl Folder {
    pub fn state(&self) -> &'static str {
        if self.limit > 0 && self.used >= self.limit {
            "over"
        } else if self.warn > 0 && self.used >= self.warn {
            "warning"
        } else {
            "ok"
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Usage {
    pub at: i64,
    pub folders: Vec<Folder>,
}

/// Total size and number of files under a folder. Links are not followed.
fn measure(dir: &Path) -> (u64, u64) {
    let (mut bytes, mut files) = (0, 0);
    let mut seen = HashSet::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(d) else { continue };
        for e in entries.flatten() {
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                stack.push(e.path());
            } else if m.is_file() && (m.nlink() == 1 || seen.insert(m.ino())) {
                bytes += m.len();
                files += 1;
            }
        }
    }
    (bytes, files)
}

/// Every personal, group and server folder, plus any folder with a limit or a network share.
fn measured(data: &Path, config: &Config, defs: &[shares::ShareDef]) -> Vec<Folder> {
    let mut paths: std::collections::BTreeSet<String> = config.folders.keys().cloned().collect();
    paths.extend(defs.iter().map(|d| d.folder()));
    for area in ["homes", "groups", "shares"] {
        for e in std::fs::read_dir(data.join(area)).into_iter().flatten().flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                paths.insert(format!("{area}/{}", e.file_name().to_string_lossy()));
            }
        }
    }
    paths
        .into_iter()
        .filter(|p| data.join(p).is_dir())
        .map(|path| {
            let (used, files) = measure(&data.join(&path));
            let l = config.of(&path);
            Folder { path, used, files, limit: l.limit, warn: l.warn, enforce: config.enforce }
        })
        .collect()
}

pub fn usage(app: &App) -> Usage {
    app.usage.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Measures now and publishes the result. Records each folder that newly passes a threshold.
pub async fn scan(app: &App) -> Res<()> {
    let _one_at_a_time = app.scan_lock.lock().await;
    let (data, config, defs) = (app.data.clone(), config(app)?, shares::defs(app)?);
    let folders = tokio::task::spawn_blocking(move || measured(&data, &config, &defs)).await.map_err(anyhow::Error::from)?;
    let next = Usage { at: chrono::Utc::now().timestamp(), folders };
    let previous = std::mem::replace(&mut *app.usage.lock().unwrap_or_else(|e| e.into_inner()), next.clone());
    // While limits exist every measurement is published: it replaces what smbd counted itself.
    let changed = next.folders.iter().any(|f| f.limit > 0)
        || previous.folders.len() != next.folders.len()
        || next.folders.iter().zip(&previous.folders).any(|(a, b)| (a.path.as_str(), a.used, a.limit, a.warn, a.enforce) != (b.path.as_str(), b.used, b.limit, b.warn, b.enforce));
    for f in &next.folders {
        let before = previous.folders.iter().find(|p| p.path == f.path).map_or("ok", |p| p.state());
        let now = f.state();
        // At the first scan after a start, `previous` is what was published before.
        if now != before && now != "ok" && !(now == "warning" && before == "over") {
            app.audit("system", if now == "over" { "storage-limit-reached" } else { "storage-warning" }, &format!("{} uses {} of {} bytes", f.path, f.used, if f.limit > 0 { f.limit } else { f.warn }));
            let (to, link) = match f.path.strip_prefix("homes/").map(|p| p.split('/').next().unwrap_or(p)) {
                Some(uid) => (crate::notices::user(app, uid).await, format!("/files/{}", f.path)),
                None => (crate::notices::admins(app).await, "/admin/storage".to_string()),
            };
            let state = if now == "over" { "has reached its storage limit" } else { "is nearly full" };
            crate::notices::push(app, &to, &format!("storage:{}", f.path), &link, |_| format!("“{}” {state}", f.path));
        }
    }
    if changed {
        let file = app.state.join("usage.json");
        // Read by smbd while it acts as the signed-in user, so it must be readable despite the umask.
        write_mode(&file, &next, 0o644)?;
    }
    Ok(())
}

/// Refuses an upload that would take any limited folder above the file past its limit.
/// `old` is the size of the file being replaced. Books the space on success.
pub fn reserve(app: &App, file: &str, old: u64, new: u64) -> Res<()> {
    let growth = new.saturating_sub(old);
    let mut u = app.usage.lock().unwrap_or_else(|e| e.into_inner());
    let above = |f: &Folder| file.starts_with(&format!("{}/", f.path));
    if let Some(f) = u.folders.iter().find(|f| growth > 0 && f.enforce && f.limit > 0 && above(f) && f.used.saturating_add(growth) > f.limit) {
        let free = f.limit.saturating_sub(f.used);
        return Err(Error(axum::http::StatusCode::INSUFFICIENT_STORAGE, format!("Not enough space: {} has {} left of its {} limit.", f.path, human(free), human(f.limit))));
    }
    for f in u.folders.iter_mut().filter(|f| above(f)) {
        f.used = f.used.saturating_add(growth);
    }
    Ok(())
}

pub fn human(n: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", units[i])
    }
}

pub async fn run(app: Shared) {
    // Thresholds already reported before a restart are not reported again.
    if let Some(u) = std::fs::read(app.state.join("usage.json")).ok().and_then(|b| serde_json::from_slice::<Usage>(&b).ok()) {
        *app.usage.lock().unwrap_or_else(|e| e.into_inner()) = u;
    }
    loop {
        let started = Instant::now();
        if let Err(e) = scan(&app).await {
            eprintln!("could not measure storage: {}", e.1);
        }
        // Often while limits matter, but never spending more than a twentieth of the time on it.
        let limited = config(&app).is_ok_and(|c| {
            c.default_user != Limit::default() || c.default_group != Limit::default() || c.folders.values().any(|l| *l != Limit::default())
        });
        let pause = Duration::from_secs(if limited { 5 } else { 60 }).max(started.elapsed() * 20);
        tokio::select! {
            _ = tokio::time::sleep(pause) => {}
            _ = app.rescan.notified() => {}
        }
    }
}
