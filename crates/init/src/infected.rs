//! Samba runs this for each infected file it finds; the API reads the line and tells people.
use anyhow::Result;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

pub const FOUND: &str = "/state/virus.d";

pub fn run() -> Result<()> {
    let var = |name: &str| std::env::var(name).unwrap_or_default();
    let path = var("VIRUSFILTER_INFECTED_SERVICE_FILE_PATH");
    // Given relative to the share it was saved in.
    let path = if path.starts_with('/') { path } else { format!("{}/{path}", var("VIRUSFILTER_SERVICE_PATH")) };
    let hit = serde_json::json!({ "user": var("VIRUSFILTER_USER_NAME"), "path": path, "report": var("VIRUSFILTER_INFECTED_FILE_REPORT") });
    // This runs as the person who saved the file, who may add to the folder but not list it. The
    // name is taken once the file is complete, so a half-written one is never read.
    let name = format!("{}-{:x}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos());
    let part = format!("{FOUND}/.{name}");
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&part)?.write_all(hit.to_string().as_bytes())?;
    std::fs::rename(part, format!("{FOUND}/{name}"))?;
    Ok(())
}
