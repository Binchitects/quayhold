//! The virus scanner: ClamAV's daemon, with signatures shipped in the image or imported by hand.
use anyhow::{ensure, Context, Result};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const DB: &str = "/var/lib/clamav";
const SHIPPED: &str = "/usr/share/qh-signatures";
const IMPORT: &str = "/tmp/import";
const SOCKET: &str = "/run/qh-scan/clamd.sock";
const SETS: [&str; 3] = ["main", "daily", "bytecode"];

/// Larger files are not scanned. The API and Samba use the same number.
const MAX: &str = "500M";

fn is_signatures(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| ["cvd", "cld", "hdb", "hsb", "ndb", "ldb"].contains(&e))
}

/// The version number in a signature file's header: "ClamAV-VDB:date:version:...".
fn version(path: &Path) -> Option<u64> {
    let mut head = [0u8; 64];
    std::fs::File::open(path).ok()?.read_exact(&mut head).ok()?;
    let head = String::from_utf8_lossy(&head);
    let mut fields = head.split(':');
    (fields.next() == Some("ClamAV-VDB")).then_some(())?;
    fields.nth(1)?.parse().ok()
}

/// The version of one signature set in use, as downloaded (.cvd) or updated in place (.cld).
fn installed(set: &str) -> Option<u64> {
    ["cvd", "cld"].iter().filter_map(|e| version(&Path::new(DB).join(format!("{set}.{e}")))).max()
}

fn install(from: &Path, set: &str) -> Result<()> {
    let to = Path::new(DB).join(format!("{set}.cvd"));
    let part = to.with_extension("part");
    std::fs::copy(from, &part).with_context(|| format!("copy {set}"))?;
    std::fs::rename(&part, &to)?;
    let _ = std::fs::remove_file(Path::new(DB).join(format!("{set}.cld")));
    Ok(())
}

pub fn run() -> Result<()> {
    for set in SETS {
        let shipped = Path::new(SHIPPED).join(format!("{set}.cvd"));
        if version(&shipped) > installed(set) {
            install(&shipped, set)?;
        }
    }
    // ClamAV does not start without signatures; an import puts them here.
    let mut waited = 0u64;
    while std::fs::read_dir(DB)?.filter_map(|e| e.ok()).all(|e| !is_signatures(&e.path())) {
        if waited % 600 == 0 {
            eprintln!("no virus signatures yet: import them with `qhctl antivirus import <folder>`");
        }
        std::thread::sleep(Duration::from_secs(5));
        waited += 5;
    }
    let conf = format!(
        "LocalSocket {SOCKET}\nLocalSocketMode 666\nFixStaleSocket yes\nUser root\nForeground yes\n\
         DatabaseDirectory {DB}\nTemporaryDirectory /tmp\nMaxFileSize {MAX}\nMaxScanSize {MAX}\nStreamMaxLength {MAX}\n\
         MaxThreads 8\nSelfCheck 600\nConcurrentDatabaseReload no\n"
    );
    std::fs::write("/tmp/clamd.conf", conf)?;
    Err(Command::new("clamd").arg("--config-file=/tmp/clamd.conf").exec()).context("start clamd")
}

/// Prints what the running daemon calls itself, for `qhctl antivirus`. It answers once loaded.
pub fn daemon_version() -> Result<()> {
    let mut socket = UnixStream::connect(SOCKET).context("the scanner is not answering")?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    socket.write_all(b"zVERSION\0")?;
    let mut answer = String::new();
    socket.read_to_string(&mut answer)?;
    println!("{}", answer.trim_end_matches('\0').trim());
    Ok(())
}

/// Takes newer signature files copied into the container. Only files signed by ClamAV are accepted.
pub fn import() -> Result<()> {
    let mut taken = 0;
    for set in SETS {
        let found: Vec<PathBuf> = ["cvd", "cld"].iter().map(|e| Path::new(IMPORT).join(format!("{set}.{e}"))).filter(|p| p.exists()).collect();
        let Some(file) = found.first() else { continue };
        ensure!(file.extension().is_some_and(|e| e == "cvd"), "{set}: import the signed .cvd file, not the .cld one");
        let signed = Command::new("sigtool").arg(format!("--info={}", file.display())).output().context("run sigtool")?;
        ensure!(
            signed.status.success() && String::from_utf8_lossy(&signed.stdout).contains("Verification OK"),
            "{set}.cvd does not carry a valid ClamAV signature"
        );
        let new = version(file).with_context(|| format!("{set}.cvd is not a signature file"))?;
        match installed(set) {
            Some(old) if old >= new => println!("{set}: version {old} is already installed; {new} is not newer"),
            _ => {
                install(file, set)?;
                println!("{set}: version {new} installed");
                taken += 1;
            }
        }
    }
    let _ = std::fs::remove_dir_all(IMPORT);
    ensure!(taken > 0, "no newer main.cvd, daily.cvd or bytecode.cvd was found");
    Ok(())
}
