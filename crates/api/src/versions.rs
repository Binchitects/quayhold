//! Version history. Every file under /data is looked at periodically; once a change has settled its
//! content is copied into the object store, so SMB, web and restored writes are all covered.
//!
//! Content is stored once per SHA-256 under `objects/`. What belongs to which file is kept in one
//! small index per path under `state/versions/`.
use crate::{App, Error, Res, Shared};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// A file is read only after it has been left alone this long.
const SETTLE_SECONDS: i64 = 8;
/// A file that disappears and returns within this time is the same file being saved.
const SAME_FILE_SECONDS: i64 = 120;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Config {
    pub enabled: bool,
    pub max_versions: u32,
    /// Older versions are dropped; the newest one of an existing file always stays.
    pub keep_days: u32,
    /// How long a deleted file can still be restored.
    pub deleted_days: u32,
    pub max_file_mb: u64,
    /// Zero means no limit of its own.
    pub max_total_gb: u64,
    /// Shortest time between two versions of one file.
    pub min_minutes: u32,
    /// Nothing is added while less than this share of the disk is free.
    pub min_free_percent: u32,
}

impl Default for Config {
    fn default() -> Self {
        Config { enabled: true, max_versions: 20, keep_days: 90, deleted_days: 30, max_file_mb: 200, max_total_gb: 0, min_minutes: 1, min_free_percent: 10 }
    }
}

pub fn config(app: &App) -> Res<Config> {
    match std::fs::read_to_string(app.state.join("versions.json")) {
        Ok(s) => serde_json::from_str(&s).map_err(|e| anyhow::anyhow!("versions.json is damaged: {e}").into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(e.into()),
    }
}

pub fn save_config(app: &App, c: &Config) -> Res<()> {
    if !(1..=1000).contains(&c.max_versions) || !(1..=3650).contains(&c.keep_days) || !(1..=3650).contains(&c.deleted_days) {
        return Err(Error::bad("Keep between 1 and 1000 versions, for 1 to 3650 days."));
    }
    if !(1..=102_400).contains(&c.max_file_mb) || c.min_minutes > 1440 || !(1..=90).contains(&c.min_free_percent) || c.max_total_gb > 1_000_000 {
        return Err(Error::bad("One of the limits is out of range."));
    }
    crate::quota::write_json(&app.state.join("versions.json"), c)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Version {
    pub id: u32,
    /// When it was saved here, and when the file was last written before that.
    pub at: i64,
    pub modified: i64,
    pub size: u64,
    pub sha: String,
    /// Counts the files that have lived under this name.
    #[serde(default)]
    pub generation: u32,
}

/// What a file looked like when it was last read.
#[derive(Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Signature {
    size: u64,
    mtime: i64,
    ctime: i64,
    ino: u64,
}

impl Signature {
    fn of(m: &std::fs::Metadata) -> Self {
        Signature { size: m.len(), mtime: nanos(m.mtime(), m.mtime_nsec()), ctime: nanos(m.ctime(), m.ctime_nsec()), ino: m.ino() }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Index {
    pub path: String,
    #[serde(default)]
    pub generation: u32,
    #[serde(default)]
    pub deleted: Option<i64>,
    #[serde(default)]
    pub seen: Signature,
    pub versions: Vec<Version>,
}

/// The part of an index needed to decide whether a file changed.
#[derive(Clone, Copy)]
struct Head {
    seen: Signature,
    deleted: bool,
    last_at: i64,
}

impl Head {
    fn of(i: &Index) -> Self {
        Head { seen: i.seen, deleted: i.deleted.is_some(), last_at: i.versions.last().map_or(0, |v| v.at) }
    }
}

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Progress {
    pub last_scan: i64,
    pub pending: usize,
    pub paused: Option<String>,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct Versions {
    /// Guards the index files and the map of them.
    heads: std::sync::Mutex<HashMap<String, Head>>,
    /// Held while content is uploaded or unused content is removed.
    pub work: tokio::sync::Mutex<()>,
    pub progress: std::sync::Mutex<Progress>,
}

fn lock<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn index_file(app: &App, path: &str) -> PathBuf {
    let hash: String = Sha256::digest(path.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    app.state.join("versions").join(&hash[..2]).join(format!("{hash}.json"))
}

pub fn object_key(sha: &str) -> String {
    format!("objects/{}/{sha}", &sha[..2])
}

pub fn read_index(app: &App, path: &str) -> Option<Index> {
    std::fs::read(index_file(app, path)).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

/// The caller must hold the `heads` lock.
fn write_index(app: &App, heads: &mut HashMap<String, Head>, index: &Index) -> Res<()> {
    let file = index_file(app, &index.path);
    if index.versions.is_empty() {
        let _ = std::fs::remove_file(file);
        heads.remove(&index.path);
        return Ok(());
    }
    std::fs::create_dir_all(file.parent().context("no folder")?)?;
    crate::quota::write_json(&file, index)?;
    heads.insert(index.path.clone(), Head::of(index));
    Ok(())
}

fn every_index(app: &App) -> impl Iterator<Item = Index> {
    std::fs::read_dir(app.state.join("versions"))
        .into_iter()
        .flatten()
        .flatten()
        .flat_map(|d| std::fs::read_dir(d.path()).into_iter().flatten().flatten())
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok())
}

/// Scratch files of editors and file managers, which nobody wants back.
pub fn excluded(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or("").to_lowercase();
    name.starts_with("~$")
        || (name.starts_with('~') && name.ends_with(".tmp"))
        || [".tmp", ".part", ".partial", ".swp", ".crdownload"].iter().any(|x| name.ends_with(x))
        || name.starts_with(".~lock.")
        || name.contains("::tmpname")
        || [".ds_store", "thumbs.db", "desktop.ini"].contains(&name.as_str())
}

/// Every regular file under `top` (relative to the data folder). Links are not followed.
pub fn walk(data: &Path, top: &str) -> Vec<(String, std::fs::Metadata)> {
    let mut out = vec![];
    let mut stack = vec![top.to_string()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(data.join(&dir)) else { continue };
        for e in entries.flatten() {
            let (Ok(name), Ok(m)) = (e.file_name().into_string(), e.metadata()) else { continue };
            let path = format!("{dir}/{name}");
            if m.is_dir() {
                stack.push(path);
            } else if m.is_file() {
                out.push((path, m));
            }
        }
    }
    out
}

/// Opens a file under /data that is not a link.
pub fn open_data(data: &Path, path: &str) -> std::io::Result<(std::fs::File, std::fs::Metadata)> {
    let root = cap_std::fs::Dir::open_ambient_dir(data, cap_std::ambient_authority())?;
    if !root.symlink_metadata(path)?.is_file() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "not a file"));
    }
    let file = root.open(path)?.into_std();
    let meta = file.metadata()?;
    Ok((file, meta))
}

pub fn nanos(seconds: i64, nanos: i64) -> i64 {
    seconds.saturating_mul(1_000_000_000).saturating_add(nanos)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hash_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buf = vec![0; 1 << 20];
    loop {
        match file.read(&mut buf)? {
            0 => return Ok(hex(&hash.finalize())),
            n => hash.update(&buf[..n]),
        }
    }
}

/// A new name for a scratch file that only the server can read.
pub async fn temp_file(app: &App) -> std::io::Result<PathBuf> {
    let dir = app.state.join("tmp");
    tokio::fs::create_dir_all(&dir).await?;
    tokio::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).await?;
    Ok(dir.join(format!("{:032x}", rand::random::<u128>())))
}

/// Copies the content of a file into the store and returns its hash and size.
/// `None` when the file changed while it was being read.
pub async fn upload(app: &App, path: &str) -> anyhow::Result<Option<(String, std::fs::Metadata)>> {
    // A private copy is what gets stored, so the content always matches the name it is stored under.
    let temp = temp_file(app).await?;
    let (data, p, to) = (app.data.clone(), path.to_string(), temp.clone());
    let copied = tokio::task::spawn_blocking(move || -> std::io::Result<Option<(String, std::fs::Metadata)>> {
        let (mut file, meta) = open_data(&data, &p)?;
        let mut out = std::fs::File::create(&to)?;
        let mut hash = Sha256::new();
        let mut buf = vec![0; 1 << 20];
        loop {
            match file.read(&mut buf)? {
                0 => break,
                n => {
                    hash.update(&buf[..n]);
                    out.write_all(&buf[..n])?;
                }
            }
        }
        let same = Signature::of(&file.metadata()?) == Signature::of(&meta);
        Ok(same.then(|| (hex(&hash.finalize()), meta)))
    })
    .await;
    let stored = async {
        let Some((sha, meta)) = copied?? else { return Ok(None) };
        let key = object_key(&sha);
        if app.store.size(&key).await? != Some(meta.len()) {
            app.store.put_file(&key, &temp, meta.len()).await?;
        }
        Ok(Some((sha, meta)))
    }
    .await;
    let _ = tokio::fs::remove_file(&temp).await;
    stored
}

/// Saves the present content of one file as a version, unless it is the one saved last.
/// The caller must hold `work`.
async fn capture(app: &App, config: &Config, path: &str) -> anyhow::Result<()> {
    let Ok((_, meta)) = open_data(&app.data, path) else { return Ok(()) };
    if excluded(path) || meta.len() > config.max_file_mb << 20 {
        return Ok(());
    }
    let known = lock(&app.versions.heads).get(path).copied();
    if known.is_some_and(|h| !h.deleted && h.seen == Signature::of(&meta)) {
        return Ok(());
    }
    let Some((sha, meta)) = upload(app, path).await? else { return Ok(()) };
    let mut heads = lock(&app.versions.heads);
    let mut index = read_index(app, path).unwrap_or_else(|| Index { path: path.to_string(), ..Default::default() });
    if index.deleted.take().is_some_and(|t| now() - t > SAME_FILE_SECONDS) {
        index.generation += 1;
    }
    index.seen = Signature::of(&meta);
    let same = index.versions.last().is_some_and(|v| v.sha == sha && v.generation == index.generation);
    if !same {
        let id = index.versions.last().map_or(1, |v| v.id + 1);
        index.versions.push(Version { id, at: now(), modified: meta.mtime(), size: meta.len(), sha, generation: index.generation });
        let extra = index.versions.len().saturating_sub(config.max_versions as usize);
        index.versions.drain(..extra);
    }
    write_index(app, &mut heads, &index).map_err(|e| anyhow::anyhow!(e.1))
}

/// Saves what is there now, before the web app overwrites or deletes it.
pub async fn keep_current(app: &App, path: &str) {
    let Ok(config) = config(app) else { return };
    if !config.enabled || paused(app, &config).is_some() {
        return;
    }
    let _work = app.versions.work.lock().await;
    let files = if app.data.join(path).is_dir() {
        let (data, top) = (app.data.clone(), path.to_string());
        tokio::task::spawn_blocking(move || walk(&data, &top).into_iter().map(|f| f.0).collect()).await.unwrap_or_default()
    } else {
        vec![path.to_string()]
    };
    let mut failures = 0;
    for file in files {
        match capture(app, &config, &file).await {
            Ok(()) => failures = 0,
            Err(e) => {
                eprintln!("could not keep a version of {file}: {e:#}");
                // With the store down, do not hold up a large delete file by file.
                failures += 1;
                if failures == 3 {
                    break;
                }
            }
        }
    }
}

/// Why no versions are being added, if so.
pub fn paused(app: &App, config: &Config) -> Option<String> {
    let v = rustix::fs::statvfs(&app.data).ok()?;
    let free = v.f_bavail.saturating_mul(100) / v.f_blocks.max(1);
    (free < config.min_free_percent as u64).then(|| format!("Only {free}% of the disk is free; new versions and backups wait until {}% is.", config.min_free_percent))
}

/// Marks files that are no longer there.
fn mark_deleted(app: &App, gone: Vec<String>) {
    for path in gone {
        let mut heads = lock(&app.versions.heads);
        if app.data.join(&path).is_file() {
            continue;
        }
        if let Some(mut index) = read_index(app, &path) {
            index.deleted = Some(now());
            if let Err(e) = write_index(app, &mut heads, &index) {
                eprintln!("could not update the history of {path}: {}", e.1);
            }
        }
    }
}

async fn scan(app: &App, config: &Config) -> anyhow::Result<()> {
    let data = app.data.clone();
    let files = tokio::task::spawn_blocking(move || ["homes", "groups", "shares"].iter().flat_map(|a| walk(&data, a)).collect::<Vec<_>>()).await?;
    let (changed, gone) = {
        let heads = lock(&app.versions.heads);
        let present: HashSet<&str> = files.iter().map(|f| f.0.as_str()).collect();
        let gone: Vec<String> = heads.iter().filter(|(p, h)| !h.deleted && !present.contains(p.as_str())).map(|(p, _)| p.clone()).collect();
        let t = now();
        let wait = config.min_minutes as i64 * 60;
        let changed: Vec<String> = files
            .iter()
            .filter(|(path, m)| {
                !excluded(path)
                    && m.len() <= config.max_file_mb << 20
                    && t - m.ctime() >= SETTLE_SECONDS
                    && heads.get(path.as_str()).is_none_or(|h| h.deleted || (h.seen != Signature::of(m) && t - h.last_at >= wait))
            })
            .map(|f| f.0.clone())
            .collect();
        (changed, gone)
    };
    mark_deleted(app, gone);
    let paused = paused(app, config);
    lock(&app.versions.progress).paused = paused.clone();
    if paused.is_some() {
        return Ok(());
    }
    // One file that cannot be read must not stop the others from being saved.
    let mut failed = Ok(());
    for (done, path) in changed.iter().enumerate() {
        lock(&app.versions.progress).pending = changed.len() - done;
        let _work = app.versions.work.lock().await;
        if let Err(e) = capture(app, config, path).await {
            failed = Err(e.context(format!("saving {path}")));
        }
    }
    lock(&app.versions.progress).pending = 0;
    failed
}

/// Moves the history along with a renamed file or folder.
pub fn renamed(app: &App, from: &str, to: &str) -> Res<()> {
    let mut heads = lock(&app.versions.heads);
    let moved: Vec<String> = heads.keys().filter(|p| crate::shares::within(p, from)).cloned().collect();
    for old in moved {
        let Some(mut index) = read_index(app, &old) else { continue };
        let new = format!("{to}{}", &old[from.len()..]);
        let _ = std::fs::remove_file(index_file(app, &old));
        heads.remove(&old);
        index.path = new.clone();
        if app.data.join(&new).is_file() {
            index.deleted = None;
        }
        // The new name may have a history of its own, or the scan may have seen the file there already.
        if let Some(there) = read_index(app, &new) {
            index.generation = there.generation.max(index.generation);
            index.seen = there.seen;
            index.deleted = there.deleted;
            index.versions.extend(there.versions);
            index.versions.sort_by_key(|v| v.at);
            index.versions.dedup_by(|b, a| a.sha == b.sha);
            for (n, v) in index.versions.iter_mut().enumerate() {
                v.id = n as u32 + 1;
            }
        }
        write_index(app, &mut heads, &index)?;
    }
    Ok(())
}

/// A restored file continues the history it had when it was deleted.
pub fn revive(app: &App, path: &str) -> Res<()> {
    let mut heads = lock(&app.versions.heads);
    if let Some(mut index) = read_index(app, path) {
        index.deleted = None;
        index.seen = Signature::default();
        write_index(app, &mut heads, &index)?;
    }
    Ok(())
}

/// True when the index describes the file as it is now.
pub fn is_current(app: &App, index: &Index) -> bool {
    open_data(&app.data, &index.path).is_ok_and(|(_, m)| index.seen == Signature::of(&m))
}

/// Forgets the history of a file or of everything under a folder.
pub fn purge(app: &App, path: &str) -> Res<usize> {
    let mut heads = lock(&app.versions.heads);
    let found: Vec<String> = heads.keys().filter(|p| crate::shares::within(p, path)).cloned().collect();
    for p in &found {
        let _ = std::fs::remove_file(index_file(app, p));
        heads.remove(p);
    }
    Ok(found.len())
}

/// Deleted files under a folder that can still be restored.
pub fn deleted_under(app: &App, folder: &str) -> Vec<Index> {
    let paths: Vec<String> = lock(&app.versions.heads).iter().filter(|(p, h)| h.deleted && crate::shares::within(p, folder)).map(|(p, _)| p.clone()).collect();
    paths.iter().filter_map(|p| read_index(app, p)).collect()
}

#[derive(Default, Serialize)]
pub struct Totals {
    pub files: usize,
    pub deleted: usize,
    pub versions: usize,
    /// Size of every version, and what they take when identical content is counted once.
    pub bytes: u64,
    pub stored: u64,
}

pub fn totals(app: &App) -> Totals {
    let mut t = Totals::default();
    let mut unique = HashMap::new();
    for i in every_index(app) {
        t.files += 1;
        t.deleted += i.deleted.is_some() as usize;
        t.versions += i.versions.len();
        for v in i.versions {
            t.bytes += v.size;
            unique.insert(v.sha, v.size);
        }
    }
    t.stored = unique.values().sum();
    t
}

/// Like `every_index`, but an index that cannot be read is an error: what it refers to is unknown,
/// so nothing may be removed.
fn all_indexes(app: &App) -> anyhow::Result<Vec<Index>> {
    let mut out = vec![];
    let dirs = match std::fs::read_dir(app.state.join("versions")) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    for dir in dirs {
        for file in std::fs::read_dir(dir?.path())? {
            let path = file?.path();
            if path.extension().is_some_and(|x| x == "json") {
                out.push(serde_json::from_slice(&std::fs::read(&path)?).with_context(|| format!("{} is damaged", path.display()))?);
            }
        }
    }
    Ok(out)
}

/// Applies the retention settings, then removes content nothing refers to any more.
pub async fn tidy(app: &App) -> anyhow::Result<()> {
    let config = config(app).map_err(|e| anyhow::anyhow!(e.1))?;
    let _work = app.versions.work.lock().await;
    let t = now();
    let (oldest, gone_before) = (t - config.keep_days as i64 * 86400, t - config.deleted_days as i64 * 86400);
    let paths: Vec<String> = lock(&app.versions.heads).keys().cloned().collect();
    for path in paths {
        let mut heads = lock(&app.versions.heads);
        let Some(mut index) = read_index(app, &path) else { continue };
        let before = index.versions.len();
        if index.deleted.is_some_and(|d| d < gone_before) {
            index.versions.clear();
        } else {
            let last = index.versions.last().map(|v| v.id);
            index.versions.retain(|v| v.at >= oldest || Some(v.id) == last);
            let extra = index.versions.len().saturating_sub(config.max_versions as usize);
            index.versions.drain(..extra);
        }
        if index.versions.len() != before {
            write_index(app, &mut heads, &index).map_err(|e| anyhow::anyhow!(e.1))?;
        }
    }
    if config.max_total_gb > 0 {
        trim_to(app, config.max_total_gb << 30).map_err(|e| anyhow::anyhow!(e.1))?;
    }
    collect_garbage(app).await
}

/// Drops the oldest versions, never the newest of a file, until the total fits.
fn trim_to(app: &App, limit: u64) -> Res<()> {
    let mut all: Vec<Index> = every_index(app).collect();
    let mut uses: HashMap<String, (u64, usize)> = HashMap::new();
    for v in all.iter().flat_map(|i| &i.versions) {
        uses.entry(v.sha.clone()).or_insert((v.size, 0)).1 += 1;
    }
    let mut total: u64 = uses.values().map(|u| u.0).sum();
    let mut old: Vec<(i64, usize, u32)> = all.iter().enumerate().flat_map(|(n, i)| i.versions.iter().rev().skip(1).map(move |v| (v.at, n, v.id))).collect();
    old.sort();
    let mut changed = HashSet::new();
    for (_, n, id) in old {
        if total <= limit {
            break;
        }
        let Some(at) = all[n].versions.iter().position(|v| v.id == id) else { continue };
        let v = all[n].versions.remove(at);
        if let Some(u) = uses.get_mut(&v.sha) {
            u.1 -= 1;
            if u.1 == 0 {
                total -= u.0;
            }
        }
        changed.insert(n);
    }
    let mut heads = lock(&app.versions.heads);
    for n in changed {
        // Only shorten what is there now; a version may have been added meanwhile.
        let Some(mut index) = read_index(app, &all[n].path) else { continue };
        let kept: HashSet<u32> = all[n].versions.iter().map(|v| v.id).collect();
        let newest = all[n].versions.last().map_or(0, |v| v.id);
        index.versions.retain(|v| kept.contains(&v.id) || v.id > newest);
        write_index(app, &mut heads, &index)?;
    }
    Ok(())
}

/// The caller must hold `work`, so that nothing is uploaded and not yet recorded.
async fn collect_garbage(app: &App) -> anyhow::Result<()> {
    // A running backup has stored content it has not listed yet; the next tidy catches up.
    let Ok(_content) = app.backups.content.try_write() else { return Ok(()) };
    let indexes = {
        // Renames move index files; holding the lock keeps one from being missed.
        let _heads = lock(&app.versions.heads);
        all_indexes(app)?
    };
    let mut used: HashSet<String> = indexes.into_iter().flat_map(|i| i.versions).map(|v| object_key(&v.sha)).collect();
    used.extend(crate::backup::referenced(app).await?);
    for (key, _) in app.store.list("objects/").await? {
        if !used.contains(&key) {
            app.store.delete(&key).await?;
        }
    }
    Ok(())
}

pub async fn run(app: Shared) {
    while !app.ready.load(std::sync::atomic::Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    // Scratch copies left by an interrupted upload or restore.
    let _ = tokio::fs::remove_dir_all(app.state.join("tmp")).await;
    {
        let found: HashMap<String, Head> = every_index(&app).map(|i| (i.path.clone(), Head::of(&i))).collect();
        lock(&app.versions.heads).extend(found);
    }
    let mut tidied: Option<Instant> = None;
    loop {
        let started = Instant::now();
        let outcome = match config(&app) {
            Ok(c) if c.enabled => scan(&app, &c).await,
            Ok(_) => Ok(()),
            Err(e) => Err(anyhow::anyhow!(e.1)),
        };
        let tidy_due = tidied.is_none_or(|t| t.elapsed() >= Duration::from_secs(3600));
        let outcome = match outcome {
            Ok(()) if tidy_due => {
                tidied = Some(Instant::now());
                tidy(&app).await
            }
            other => other,
        };
        {
            let mut p = lock(&app.versions.progress);
            let error = outcome.err().map(|e| format!("{e:#}"));
            if error.is_some() && p.error != error {
                eprintln!("version history: {}", error.as_deref().unwrap_or(""));
            }
            p.error = error;
            p.last_scan = now();
        }
        // Never more than a tenth of the time goes into looking for changes.
        tokio::time::sleep(Duration::from_secs(5).max(started.elapsed() * 10)).await;
    }
}
