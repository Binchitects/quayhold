//! Virus scanning. The scanner reads the data volume at the same path, so a file is named rather than
//! sent. Files saved over SMB are scanned by Samba itself; its findings arrive through /state.
use crate::{Error, Res, Shared};
use axum::http::StatusCode;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const SOCKET: &str = "/run/qh-scan/clamd.sock";

/// Larger files are not scanned: ClamAV would call them clean without reading them.
pub const LIMIT: u64 = 500 << 20;

/// Uploads wait here until they are known to be clean. Only root can look inside.
const STAGING: &str = ".scan";

pub enum Verdict {
    Clean,
    Infected(String),
}

pub fn enabled() -> bool {
    std::env::var("ANTIVIRUS").is_ok_and(|v| v == "on")
}

fn unavailable() -> Error {
    Error(StatusCode::SERVICE_UNAVAILABLE, "The virus scanner is not ready, so the file was not saved. Try again in a few minutes.".into())
}

async fn ask(command: &str) -> std::io::Result<String> {
    let mut socket = UnixStream::connect(SOCKET).await?;
    socket.write_all(format!("z{command}\0").as_bytes()).await?;
    let mut answer = Vec::new();
    socket.take(64 << 10).read_to_end(&mut answer).await?;
    Ok(String::from_utf8_lossy(&answer).trim_end_matches('\0').trim().to_string())
}

/// "Name FOUND" and "OK" are the only answers that say anything about the file.
fn verdict(answer: &str) -> Option<Verdict> {
    if answer.ends_with(": OK") {
        return Some(Verdict::Clean);
    }
    let name = answer.strip_suffix(" FOUND")?.rsplit_once(": ")?.1;
    Some(Verdict::Infected(name.to_string()))
}

pub async fn file(path: &Path) -> Res<Verdict> {
    let path = path.to_str().filter(|p| !p.contains(['\0', '\n'])).ok_or_else(unavailable)?;
    let answer = tokio::time::timeout(Duration::from_secs(600), ask(&format!("SCAN {path}"))).await;
    let answer = answer.map_err(|_| unavailable())?.map_err(|_| unavailable())?;
    verdict(&answer).ok_or_else(|| {
        eprintln!("the virus scanner answered: {answer}");
        unavailable()
    })
}

/// "ClamAV 1.4.6/28221/Thu Dec 24 ..." once signatures are loaded.
pub async fn version() -> Option<String> {
    tokio::time::timeout(Duration::from_secs(3), ask("VERSION")).await.ok()?.ok()
}

/// A file in the staging folder, removed when dropped.
pub struct Staged(pub PathBuf);

impl Drop for Staged {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub fn stage(data: &Path) -> std::io::Result<(Staged, std::fs::File)> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let dir = data.join(STAGING);
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    let path = dir.join(format!("{:032x}", rand::random::<u128>()));
    let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
    Ok((Staged(path), file))
}

/// Tells the administrators, and the person concerned if there is one. Unread notices with the same
/// key are merged, so that sending an infected file again and again does not bury other notices.
pub async fn found(app: &Shared, who: Option<&str>, key: &str, link: &str, text: impl Fn(u64) -> String) {
    let mut to = crate::notices::admins(app).await;
    if let Some(uid) = who {
        for person in crate::notices::user(app, uid).await {
            if !to.contains(&person) {
                to.push(person);
            }
        }
    }
    crate::notices::push(app, &to, key, link, text);
}

/// What Samba's handler left, oldest first. Unfinished files start with a dot.
fn findings(dir: &Path) -> Vec<serde_json::Value> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .filter_map(|e| Some((e.metadata().ok().filter(|m| m.is_file() && m.len() < 16 << 10)?.modified().ok()?, e.path())))
        .collect();
    files.sort();
    files
        .into_iter()
        .filter_map(|(_, path)| {
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            // Reported only once, even if telling someone fails.
            std::fs::remove_file(&path).ok()?;
            serde_json::from_str(&text).ok()
        })
        .collect()
}

/// Removes what an interrupted run left in staging, then reports what Samba found.
pub async fn run(app: Shared) {
    let _ = std::fs::remove_dir_all(app.data.join(STAGING));
    let found_dir = app.state.join("virus.d");
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        for hit in findings(&found_dir) {
            let field = |k: &str| hit.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let (user, path, report) = (field("user"), field("path"), field("report"));
            let shown = path.strip_prefix("/data/").unwrap_or(&path);
            let (folder, name) = shown.rsplit_once('/').unwrap_or(("", shown));
            app.record(&user, "smb", "virus-found", &format!("{shown}: {report}"), false);
            found(&app, Some(&user), &format!("virus:{shown}"), &format!("/files/{folder}"), |_| format!("A virus was found in “{name}”, saved over the network drive. It was moved to quarantine.")).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_clear_answers_count() {
        assert!(matches!(verdict("/data/a: OK"), Some(Verdict::Clean)));
        assert!(matches!(verdict("/data/a: Eicar-Test FOUND"), Some(Verdict::Infected(n)) if n == "Eicar-Test"));
        assert!(verdict("/data/a: lstat() failed: No such file. ERROR").is_none());
        assert!(verdict("").is_none());
    }
}
