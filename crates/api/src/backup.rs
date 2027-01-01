//! Backups: a manifest listing every file, the settings, DNS records and the directory, with the
//! content kept in the object store next to the version history. Optionally mirrored to a folder
//! on the host (`BACKUP_DIR`), from which a new installation can be restored.
use crate::versions::{self, object_key};
use crate::{App, Error, Res, Shared};
use anyhow::{ensure, Context};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Settings and records under the state folder that a backup carries.
const STATE_FILES: [&str; 18] = [
    "shares.json", "smb-shares.json", "settings.json", "quota.json", "links.json", "requests.json", "notices.json", "versions.json", "twofactor.json", "apps.json", "oidc-key.pem",
    "auto-groups.json", "auto-groups-optin", "backup.json", "pwhistory.json", "file-usage.json", "audit.jsonl", "web-audit.log",
];
const AREAS: [&str; 3] = ["homes", "groups", "shares"];

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Config {
    /// Run on a schedule.
    pub auto: bool,
    pub every_hours: u32,
    /// How many backups are kept.
    pub keep: u32,
    /// Also write each backup to `BACKUP_DIR` on the host.
    pub mirror: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config { auto: true, every_hours: 24, keep: 7, mirror: false }
    }
}

pub fn config(app: &App) -> Res<Config> {
    match std::fs::read_to_string(app.state.join("backup.json")) {
        Ok(s) => serde_json::from_str(&s).map_err(|e| anyhow::anyhow!("backup.json is damaged: {e}").into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(e.into()),
    }
}

pub fn save_config(app: &App, c: &Config) -> Res<()> {
    if !(1..=720).contains(&c.every_hours) || !(1..=365).contains(&c.keep) {
        return Err(Error::bad("Run every 1 to 720 hours and keep 1 to 365 backups."));
    }
    crate::quota::write_json(&app.state.join("backup.json"), c)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Item {
    pub path: String,
    pub sha: String,
    pub size: u64,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    /// Nanoseconds since 1970.
    pub mtime: i64,
    /// With `ctime` and `ino`, lets the next backup skip files that did not change.
    #[serde(default)]
    pub ctime: i64,
    #[serde(default)]
    pub ino: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Folder {
    pub path: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Blob {
    pub name: String,
    pub sha: String,
    pub size: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub id: String,
    pub at: i64,
    /// "scheduled" or "manual".
    pub kind: String,
    pub host: String,
    pub domain: String,
    pub base_dn: String,
    pub folders: Vec<Folder>,
    pub files: Vec<Item>,
    pub state: Vec<Blob>,
    pub dns: Vec<Blob>,
    pub directory: Blob,
    /// Files that could not be read.
    pub errors: Vec<String>,
}

impl Manifest {
    fn shas(&self) -> impl Iterator<Item = &str> {
        self.files.iter().map(|f| f.sha.as_str()).chain(self.state.iter().chain(&self.dns).chain([&self.directory]).map(|b| b.sha.as_str()))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub id: String,
    pub at: i64,
    pub kind: String,
    pub files: usize,
    pub bytes: u64,
    pub errors: usize,
    pub stored: bool,
    pub mirrored: bool,
}

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    /// "backup" or "restore" while one is running.
    pub running: Option<String>,
    pub done: usize,
    pub total: usize,
    pub finished_at: i64,
    pub result: Option<String>,
    pub failed: bool,
}

#[derive(Default)]
pub struct Backups {
    pub job: std::sync::Mutex<Job>,
    /// Read while a backup or restore runs, written while unused content is removed.
    pub content: tokio::sync::RwLock<()>,
    cache: std::sync::Mutex<HashMap<String, Summary>>,
}

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn key(id: &str) -> String {
    format!("backups/{id}.json")
}

pub fn valid_id(id: &str) -> Res<&str> {
    if !id.is_empty() && id.len() <= 40 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        Ok(id)
    } else {
        Err(Error::bad("No such backup."))
    }
}

// ---------- the mirror on the host ----------

pub fn mirror_dir() -> Option<PathBuf> {
    std::env::var_os("BACKUP_DIR").map(PathBuf::from).filter(|p| p.is_dir())
}

/// True when the mirror is on the same disk as the files, where it cannot survive a disk failure.
pub fn mirror_on_data_disk(app: &App) -> bool {
    let dev = |p: &Path| std::fs::metadata(p).map(|m| m.dev()).ok();
    mirror_dir().is_some_and(|m| dev(&m) == dev(&app.data))
}

fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// Encrypts `from` into the backup folder.
fn seal_into(app: &App, from: &Path, to: &Path) -> anyhow::Result<()> {
    private_dir(to.parent().unwrap_or(Path::new("/")))?;
    app.sealer.seal_file(from, to)
}

/// The list of a backup in the backup folder.
fn mirrored_manifest(app: &App, mirror: &Path, id: &str) -> anyhow::Result<Vec<u8>> {
    app.sealer.open_bytes(&mirror.join(key(id)))
}

/// Backups in the backup folder that this installation's recovery key does not open.
pub fn mirror_locked(app: &App) -> usize {
    let Some(mirror) = mirror_dir() else { return 0 };
    mirrored_ids().iter().filter(|id| mirrored_manifest(app, &mirror, id).is_err()).count()
}

// ---------- content ----------

/// Fetches content into a temporary file, from the store or else from the mirror, and checks it.
pub async fn fetch(app: &App, sha: &str) -> anyhow::Result<PathBuf> {
    ensure!(sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()), "damaged manifest");
    let file = versions::temp_file(app).await?;
    let got = async {
        match app.store.download(&object_key(sha), &file).await {
            Ok(got) => ensure!(got == sha, "stored content of {sha} is damaged"),
            Err(e) => {
                let Some(mirror) = mirror_dir() else { return Err(e) };
                app.sealer.open_file(&mirror.join(app.sealer.object(sha)), &file)?;
                let to = file.clone();
                let got = tokio::task::spawn_blocking(move || versions::hash_file(&to)).await??;
                ensure!(got == sha, "mirrored content of {sha} is damaged");
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = got {
        let _ = tokio::fs::remove_file(&file).await;
        return Err(e);
    }
    Ok(file)
}

async fn put_bytes(app: &App, name: &str, data: Vec<u8>) -> anyhow::Result<Blob> {
    let sha: String = Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
    let size = data.len() as u64;
    if app.store.size(&object_key(&sha)).await? != Some(size) {
        app.store.put(&object_key(&sha), data, size).await?;
    }
    Ok(Blob { name: name.to_string(), sha, size })
}

pub async fn manifest(app: &App, id: &str) -> anyhow::Result<Manifest> {
    let bytes = match app.store.get_bytes(&key(id)).await {
        Ok(b) => b,
        Err(e) => {
            let Some(mirror) = mirror_dir() else { return Err(e) };
            mirrored_manifest(app, &mirror, id).map_err(|_| e)?
        }
    };
    serde_json::from_slice(&bytes).context("the backup's list is damaged")
}

async fn stored_ids(app: &App) -> anyhow::Result<HashSet<String>> {
    Ok(app.store.list("backups/").await?.into_iter().filter_map(|(k, _)| Some(k.strip_prefix("backups/")?.strip_suffix(".json")?.to_string())).collect())
}

fn mirrored_ids() -> HashSet<String> {
    mirror_dir()
        .and_then(|m| std::fs::read_dir(m.join("backups")).ok())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| Some(e.file_name().to_str()?.strip_suffix(".json")?.to_string()))
        .collect()
}

/// Every backup there is, newest first.
pub async fn list(app: &App) -> anyhow::Result<Vec<Summary>> {
    let (stored, mirrored) = (stored_ids(app).await?, mirrored_ids());
    let mut out = vec![];
    for id in stored.union(&mirrored) {
        let cached = lock(&app.backups.cache).get(id).cloned();
        let mut s = match cached {
            Some(s) => s,
            None => {
                let Ok(m) = manifest(app, id).await else { continue };
                let s = summarise(&m);
                lock(&app.backups.cache).insert(id.clone(), s.clone());
                s
            }
        };
        s.stored = stored.contains(id);
        s.mirrored = mirrored.contains(id);
        out.push(s);
    }
    out.sort_by(|a, b| b.id.cmp(&a.id));
    Ok(out)
}

fn summarise(m: &Manifest) -> Summary {
    Summary { id: m.id.clone(), at: m.at, kind: m.kind.clone(), files: m.files.len(), bytes: m.files.iter().map(|f| f.size).sum(), errors: m.errors.len(), stored: false, mirrored: false }
}

/// Store keys that backups still need.
pub async fn referenced(app: &App) -> anyhow::Result<Vec<String>> {
    let mut out = vec![];
    for id in stored_ids(app).await? {
        let bytes = app.store.get_bytes(&key(&id)).await?;
        let m: Manifest = serde_json::from_slice(&bytes).with_context(|| format!("backup {id} is damaged"))?;
        out.extend(m.shas().map(object_key));
    }
    Ok(out)
}

// ---------- making a backup ----------

fn progress(app: &App, done: usize, total: usize) {
    let mut job = lock(&app.backups.job);
    job.done = done;
    job.total = total;
}

/// Marks a job as running, unless one already is.
fn claim(app: &App, what: &str) -> Res<()> {
    let mut job = lock(&app.backups.job);
    if job.running.is_some() {
        return Err(Error(axum::http::StatusCode::CONFLICT, "A backup or restore is already running.".into()));
    }
    *job = Job { running: Some(what.into()), ..Default::default() };
    Ok(())
}

fn finish(app: &App, result: anyhow::Result<String>) {
    let mut job = lock(&app.backups.job);
    job.running = None;
    job.finished_at = chrono::Utc::now().timestamp();
    job.failed = result.is_err();
    job.result = Some(result.unwrap_or_else(|e| format!("{e:#}")));
}

/// Starts a backup in the background.
pub fn start(app: &Shared, kind: &'static str) -> Res<()> {
    claim(app, "backup")?;
    let app = app.clone();
    tokio::spawn(async move {
        let result = make(&app, kind).await;
        let (ok, text) = match &result {
            Ok(t) => (true, t.clone()),
            Err(e) => (false, format!("{e:#}")),
        };
        app.record("system", "", "backup", &text, ok);
        if !ok {
            let to = crate::notices::admins(&app).await;
            crate::notices::push(&app, &to, "backup-failed", "/admin/backup", |_| format!("A backup failed: {text}"));
        }
        finish(&app, result);
    });
    Ok(())
}

async fn make(app: &App, kind: &str) -> anyhow::Result<String> {
    let _content = app.backups.content.read().await;
    let at = chrono::Utc::now();
    let previous: HashMap<String, Item> = match list(app).await?.iter().find(|s| s.stored) {
        Some(s) => manifest(app, &s.id).await?.files.into_iter().map(|f| (f.path.clone(), f)).collect(),
        None => HashMap::new(),
    };
    let present: HashSet<String> = app.store.list("objects/").await?.into_iter().map(|o| o.0).collect();

    let data = app.data.clone();
    let (folders, files) = tokio::task::spawn_blocking(move || scan(&data)).await?;
    let limits = versions::config(app).map_err(|e| anyhow::anyhow!(e.1))?;
    let total = files.len();
    let mut items = Vec::with_capacity(total);
    let mut errors = vec![];
    for (n, path) in files.into_iter().enumerate() {
        progress(app, n, total);
        let Ok((_, m)) = versions::open_data(&app.data, &path) else { continue };
        let (mtime, ctime) = (versions::nanos(m.mtime(), m.mtime_nsec()), versions::nanos(m.ctime(), m.ctime_nsec()));
        let unchanged = previous.get(&path).filter(|p| p.size == m.len() && p.mtime == mtime && p.ctime == ctime && p.ino == m.ino() && present.contains(&object_key(&p.sha)));
        let content = match unchanged {
            Some(p) => Some((p.sha.clone(), p.size)),
            None => {
                // A backup must never be what fills the disk the files live on.
                if let Some(why) = versions::paused(app, &limits) {
                    anyhow::bail!("backup stopped. {why}");
                }
                let mut got = Ok(None);
                for _ in 0..3 {
                    got = versions::upload(app, &path).await.map(|u| u.map(|(sha, m)| (sha, m.len())));
                    if !matches!(got, Ok(None)) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                match got {
                    Ok(Some(c)) => Some(c),
                    Ok(None) => {
                        errors.push(format!("{path}: kept changing"));
                        None
                    }
                    // Deleted while we were at it is not an error.
                    Err(e) => {
                        if app.data.join(&path).is_file() {
                            errors.push(format!("{path}: {e:#}"));
                        }
                        None
                    }
                }
            }
        };
        if let Some((sha, size)) = content {
            items.push(Item { path, sha, size, uid: m.uid(), gid: m.gid(), mode: m.mode() & 0o7777, mtime, ctime, ino: m.ino() });
        }
    }
    progress(app, total, total);

    let mut state = vec![];
    let counters = std::fs::read_dir(&app.state)?.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| n.starts_with("last-"));
    for name in STATE_FILES.iter().map(|s| s.to_string()).chain(counters) {
        if let Ok(data) = std::fs::read(app.state.join(&name)) {
            state.push(put_bytes(app, &name, data).await?);
        }
    }
    let mut dns = vec![];
    if let Ok(data) = std::fs::read(app.dns.join("zone.json")) {
        dns.push(put_bytes(app, "zone.json", data).await?);
    }
    let entries = app.dir.export().await.context("reading the directory")?;
    let directory = put_bytes(app, "directory.json", serde_json::to_vec(&entries)?).await?;

    let id = at.format("%Y%m%d-%H%M%S").to_string();
    let m = Manifest {
        id: id.clone(), at: at.timestamp(), kind: kind.into(), host: app.smb_host.clone(), domain: app.domain.clone(),
        base_dn: app.dir.base.clone(), folders, files: items, state, dns, directory, errors,
    };
    let json = serde_json::to_vec(&m)?;
    let size = json.len() as u64;
    app.store.put(&key(&id), json.clone(), size).await?;
    let summary = summarise(&m);
    let mut text = format!("{id}: {} files, {}", summary.files, crate::quota::human(summary.bytes));
    if !m.errors.is_empty() {
        text += &format!(", {} could not be read", m.errors.len());
    }
    lock(&app.backups.cache).insert(id.clone(), summary);

    let config = config(app).map_err(|e| anyhow::anyhow!(e.1))?;
    if config.mirror {
        write_mirror(app, &m, &json).await.context("the backup was stored, but copying it to the backup folder failed")?;
        text += ", copied to the backup folder";
    }
    prune(app, config.keep as usize, config.mirror).await?;
    Ok(text)
}

async fn write_mirror(app: &App, m: &Manifest, json: &[u8]) -> anyhow::Result<()> {
    let mirror = mirror_dir().context("BACKUP_DIR is not available")?;
    private_dir(&mirror)?;
    let shas: HashSet<&str> = m.shas().collect();
    let total = shas.len();
    for (n, sha) in shas.into_iter().enumerate() {
        progress(app, n, total);
        let to = mirror.join(app.sealer.object(sha));
        if to.is_file() {
            continue;
        }
        let limits = versions::config(app).map_err(|e| anyhow::anyhow!(e.1))?;
        let v = rustix::fs::statvfs(&mirror)?;
        ensure!(v.f_bavail.saturating_mul(100) / v.f_blocks.max(1) >= limits.min_free_percent as u64, "the disk of the backup folder is nearly full");
        let temp = fetch(app, sha).await?;
        let copied = seal_into(app, &temp, &to);
        let _ = tokio::fs::remove_file(&temp).await;
        copied?;
    }
    let file = mirror.join(key(&m.id));
    private_dir(&mirror.join("backups"))?;
    app.sealer.seal_bytes(json, &file)?;
    Ok(())
}

/// Removes backups beyond the number to keep. The mirror is only trimmed while backups are being
/// copied to it: it may hold the backups of an earlier installation.
async fn prune(app: &App, keep: usize, mirroring: bool) -> anyhow::Result<()> {
    let mut stored: Vec<String> = stored_ids(app).await?.into_iter().collect();
    stored.sort_by(|a, b| b.cmp(a));
    for id in stored.iter().skip(keep) {
        app.store.delete(&key(id)).await?;
    }
    let Some(mirror) = mirror_dir().filter(|_| mirroring) else { return Ok(()) };
    // A folder holding another installation's backups is left alone.
    if mirror_locked(app) > 0 {
        return Ok(());
    }
    let mut ids: Vec<String> = mirrored_ids().into_iter().collect();
    ids.sort_by(|a, b| b.cmp(a));
    if ids.len() <= keep {
        return Ok(());
    }
    for id in ids.iter().skip(keep) {
        std::fs::remove_file(mirror.join(key(id)))?;
    }
    sweep_mirror(app, &mirror, ids.into_iter().take(keep))
}

/// Removes mirrored content that no remaining backup needs.
fn sweep_mirror(app: &App, mirror: &Path, keep: impl Iterator<Item = String>) -> anyhow::Result<()> {
    let mut used = HashSet::new();
    for id in keep {
        // Without every list it is unknown what is still needed, so nothing is removed.
        let Ok(bytes) = mirrored_manifest(app, mirror, &id) else { return Ok(()) };
        let m: Manifest = serde_json::from_slice(&bytes)?;
        used.extend(m.shas().map(|sha| app.sealer.object(sha).rsplit('/').next().unwrap_or_default().to_string()));
    }
    for dir in std::fs::read_dir(mirror.join("objects"))?.flatten() {
        for object in std::fs::read_dir(dir.path())?.flatten() {
            if !used.contains(&*object.file_name().to_string_lossy()) {
                std::fs::remove_file(object.path())?;
            }
        }
    }
    Ok(())
}

pub async fn remove(app: &App, id: &str) -> anyhow::Result<()> {
    let _content = app.backups.content.read().await;
    app.store.delete(&key(id)).await?;
    if let Some(mirror) = mirror_dir() {
        if mirror.join(key(id)).is_file() {
            std::fs::remove_file(mirror.join(key(id)))?;
            sweep_mirror(app, &mirror, mirrored_ids().into_iter())?;
        }
    }
    lock(&app.backups.cache).remove(id);
    Ok(())
}

/// Folders (parents before children) and files under /data.
fn scan(data: &Path) -> (Vec<Folder>, Vec<String>) {
    let (mut folders, mut files) = (vec![], vec![]);
    let mut stack: Vec<String> = AREAS.iter().map(|a| a.to_string()).collect();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(data.join(&dir)) else { continue };
        for e in entries.flatten() {
            let (Ok(name), Ok(m)) = (e.file_name().into_string(), e.metadata()) else { continue };
            let path = format!("{dir}/{name}");
            if m.is_dir() {
                folders.push(Folder { path: path.clone(), uid: m.uid(), gid: m.gid(), mode: m.mode() & 0o7777 });
                stack.push(path);
            } else if m.is_file() {
                files.push(path);
            }
        }
    }
    folders.sort_by(|a, b| a.path.cmp(&b.path));
    files.sort();
    (folders, files)
}

// ---------- restoring ----------

/// Starts a restore in the background. With `under`, only the files there are brought back;
/// without it, the accounts, settings and DNS records too.
pub fn start_restore(app: &Shared, id: String, under: Option<String>, who: String) -> Res<()> {
    claim(app, "restore")?;
    let app = app.clone();
    tokio::spawn(async move {
        let result = restore(&app, &id, under.as_deref()).await;
        let (ok, text) = match &result {
            Ok(t) => (true, t.clone()),
            Err(e) => (false, format!("{e:#}")),
        };
        app.record(&who, "", "backup-restore", &format!("{id} {}: {text}", under.as_deref().unwrap_or("everything")), ok);
        finish(&app, result);
    });
    Ok(())
}

async fn restore(app: &App, id: &str, under: Option<&str>) -> anyhow::Result<String> {
    let _content = app.backups.content.read().await;
    let m = manifest(app, id).await?;
    ensure!(m.base_dn == app.dir.base, "this backup is from the directory {}, but this server uses {}; install with `--base-dn {}`", m.base_dn, app.dir.base, m.base_dn);
    let _guard = app.write_lock.lock().await;
    let inside = |p: &str| under.is_none_or(|u| crate::shares::within(p, u));
    let mut failed: Vec<String> = vec![];

    if under.is_none() {
        // Accounts first: the files belong to their numeric ids.
        let temp = fetch(app, &m.directory.sha).await?;
        let entries: Vec<BTreeMap<String, Vec<Vec<u8>>>> = serde_json::from_slice(&std::fs::read(&temp)?)?;
        let _ = std::fs::remove_file(temp);
        app.dir.import_all(entries).await.context("restoring the directory")?;
    }

    for f in m.folders.iter().filter(|f| inside(&f.path) || under.is_some_and(|u| crate::shares::within(u, &f.path))) {
        if let Err(e) = put_folder(&app.data, f) {
            failed.push(format!("{}: {e}", f.path));
        }
    }
    let files: Vec<&Item> = m.files.iter().filter(|f| inside(&f.path)).collect();
    let total = files.len();
    let mut restored = 0;
    for (n, item) in files.into_iter().enumerate() {
        progress(app, n, total);
        match put_file(app, item).await {
            Ok(changed) => restored += changed as usize,
            Err(e) => failed.push(format!("{}: {e:#}", item.path)),
        }
    }
    progress(app, total, total);

    if under.is_none() {
        // Rules for automatic groups that the backup does not have would not match its directory.
        let _ = std::fs::remove_file(app.state.join(crate::autogroups::FILE));
        let _ = std::fs::remove_file(app.state.join(crate::autogroups::OPT_IN));
        for blob in &m.state {
            let known = STATE_FILES.contains(&blob.name.as_str()) || (blob.name.starts_with("last-") && blob.name[5..].chars().all(|c| c.is_ascii_alphabetic()));
            if known {
                let temp = fetch(app, &blob.sha).await?;
                put_state(&temp, &app.state.join(&blob.name))?;
            }
        }
        for blob in m.dns.iter().filter(|b| b.name == "zone.json") {
            let temp = fetch(app, &blob.sha).await?;
            let mut zone = std::fs::read_to_string(&temp)?;
            let _ = std::fs::remove_file(&temp);
            // Records that pointed at the old server follow this one.
            if m.host != app.smb_host {
                zone = zone.replace(&format!("\"{}\"", m.host), &format!("\"{}\"", app.smb_host));
            }
            std::fs::write(app.dns.join("zone.tmp"), zone)?;
            std::fs::rename(app.dns.join("zone.tmp"), app.dns.join("zone.json"))?;
        }
        crate::autogroups::adopt(app).await.map_err(|e| anyhow::anyhow!(e.1))?;
        // The backup may be from before the server's domain was changed.
        crate::api::admin::adopt_domain(app)?;
        *app.settings.write().unwrap_or_else(|e| e.into_inner()) = crate::settings::Settings::load(&app.state);
        app.dir.apply_policy(&app.settings()).await?;
        app.sessions.clear();
        // Samba takes the domain id from the restored directory when it starts.
        std::fs::write(app.state.join("smb-restart.req"), b"restore")?;
    }
    drop(_guard);
    crate::shares::reconcile(app).await.map_err(|e| anyhow::anyhow!("applying permissions: {}", e.1))?;
    app.rescan.notify_one();

    let text = format!("{restored} of {total} files restored, the rest were already as in the backup");
    ensure!(failed.is_empty(), "{} items could not be restored, for example {}", failed.len(), failed.iter().take(3).cloned().collect::<Vec<_>>().join("; "));
    Ok(text)
}

/// Rejects anything in a manifest that would reach outside the three data areas.
fn checked(path: &str) -> anyhow::Result<&str> {
    let parts = crate::fsops::parts(path).map_err(|e| anyhow::anyhow!(e.1))?;
    ensure!(parts.len() >= 2 && parts.join("/") == path, "invalid path in backup");
    Ok(path)
}

fn put_folder(data: &Path, f: &Folder) -> anyhow::Result<()> {
    let root = cap_std::fs::Dir::open_ambient_dir(data, cap_std::ambient_authority())?;
    let path = checked(&f.path)?;
    match root.create_dir(path) {
        Ok(()) => {
            let dir = root.open(path)?.into_std();
            std::os::unix::fs::fchown(&dir, Some(f.uid), Some(f.gid))?;
            dir.set_permissions(std::fs::Permissions::from_mode(f.mode))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

/// Writes one file as it was. An existing file is rewritten in place, keeping its permissions.
/// Returns false when it already had this content.
async fn put_file(app: &App, item: &Item) -> anyhow::Result<bool> {
    let path = checked(&item.path)?.to_string();
    if let Ok((_, m)) = versions::open_data(&app.data, &path) {
        let full = app.data.join(&path);
        if m.len() == item.size && tokio::task::spawn_blocking(move || versions::hash_file(&full)).await?? == item.sha {
            return Ok(false);
        }
        versions::keep_current(app, &path).await;
    }
    let temp = fetch(app, &item.sha).await?;
    let (data, item, from) = (app.data.clone(), item.clone(), temp.clone());
    let written = tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let root = cap_std::fs::Dir::open_ambient_dir(&data, cap_std::ambient_authority())?;
        let new = root.symlink_metadata(&path).is_err();
        ensure!(new || root.symlink_metadata(&path)?.is_file(), "something else is in the way");
        let mut options = cap_std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        let mut file = root.open_with(&path, &options)?.into_std();
        std::io::copy(&mut std::fs::File::open(&from)?, &mut file)?;
        if new {
            std::os::unix::fs::fchown(&file, Some(item.uid), Some(item.gid))?;
            file.set_permissions(std::fs::Permissions::from_mode(item.mode))?;
        }
        file.set_modified(std::time::UNIX_EPOCH + Duration::from_nanos(item.mtime.max(0) as u64))?;
        Ok(())
    })
    .await;
    let _ = tokio::fs::remove_file(&temp).await;
    written??;
    Ok(true)
}

fn put_state(temp: &Path, to: &Path) -> std::io::Result<()> {
    let part = to.with_extension("restore");
    std::fs::copy(temp, &part)?;
    std::fs::set_permissions(&part, std::fs::Permissions::from_mode(0o660))?;
    std::fs::rename(part, to)?;
    std::fs::remove_file(temp)
}

pub async fn run(app: Shared) {
    while !app.ready.load(std::sync::atomic::Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let mut tried = 0;
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let Ok(c) = config(&app) else { continue };
        if !c.auto {
            continue;
        }
        let now = chrono::Utc::now().timestamp();
        // After a failure, wait an hour before trying again.
        if now - tried < 3600 {
            continue;
        }
        let Ok(list) = list(&app).await else { continue };
        let last = list.first().map_or(0, |b| b.at);
        // A new installation has nothing to back up, and empty backups must not push out the ones
        // it was installed to restore.
        let empty = AREAS.iter().all(|a| versions::walk(&app.data, a).is_empty());
        if !empty && now - last >= c.every_hours as i64 * 3600 && start(&app, "scheduled").is_ok() {
            tried = now;
        }
    }
}
