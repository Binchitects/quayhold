//! What the installer carries: images, compose file, Traefik config and a manifest, appended to the binary.
use crate::env::Root;
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"QHPAYLD1";
pub const FILES: [&str; 5] = ["docker-compose.yml", "traefik/traefik.yml", "traefik/dynamic.yml", "store/garage.toml", "README.md"];

pub struct Manifest {
    pub version: String,
    pub images: Vec<(String, String)>,
    pub files: Vec<(String, String)>,
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Manifest> {
        let mut m = Manifest { version: String::new(), images: vec![], files: vec![] };
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let f: Vec<&str> = line.split_whitespace().collect();
            match f.as_slice() {
                ["version", v] => m.version = v.to_string(),
                ["image", r, id] => m.images.push((r.to_string(), id.to_string())),
                ["file", sha, path] => m.files.push((sha.to_string(), path.to_string())),
                _ => bail!("bad manifest line: {line}"),
            }
        }
        ensure!(!m.version.is_empty() && !m.images.is_empty(), "manifest has no version or images");
        Ok(m)
    }

    pub fn render(&self) -> String {
        let mut s = format!("version {}\n", self.version);
        for (r, id) in &self.images {
            s += &format!("image {r} {id}\n");
        }
        for (sha, p) in &self.files {
            s += &format!("file {sha} {p}\n");
        }
        s
    }

    pub fn load(dir: &Path) -> Result<Manifest> {
        Manifest::parse(&std::fs::read_to_string(dir.join("manifest.txt")).with_context(|| format!("read {}/manifest.txt", dir.display()))?)
    }

    pub fn sha(&self, path: &str) -> Option<&str> {
        self.files.iter().find(|(_, p)| p == path).map(|(s, _)| s.as_str())
    }
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Checks every file listed in the manifest (and images.tar) against its checksum.
pub fn verify_dir(dir: &Path, m: &Manifest) -> Result<()> {
    for (sha, rel) in &m.files {
        let got = sha256_file(&dir.join(rel)).with_context(|| format!("payload file {rel}"))?;
        ensure!(&got == sha, "payload file {rel} is corrupt (checksum mismatch)");
    }
    Ok(())
}

/// Position of the payload inside this executable, if one is attached.
fn embedded() -> Result<Option<(PathBuf, u64, u64)>> {
    let exe = std::env::current_exe()?;
    let mut f = File::open(&exe)?;
    let size = f.metadata()?.len();
    if size < 16 {
        return Ok(None);
    }
    f.seek(SeekFrom::Start(size - 16))?;
    let mut t = [0u8; 16];
    f.read_exact(&mut t)?;
    if &t[8..] != MAGIC {
        return Ok(None);
    }
    let len = u64::from_le_bytes(t[..8].try_into()?);
    ensure!(len + 16 <= size, "the installer file is damaged");
    Ok(Some((exe, size - 16 - len, len)))
}

pub fn has_embedded() -> bool {
    matches!(embedded(), Ok(Some(_)))
}

/// Writes this program without its payload.
pub fn write_own_binary(dest: &Path) -> Result<()> {
    let exe = std::env::current_exe()?;
    let end = embedded()?.map(|(_, start, _)| start).unwrap_or(std::fs::metadata(&exe)?.len());
    let tmp = dest.with_extension("new");
    let mut src = File::open(&exe)?.take(end);
    let mut out = File::create(&tmp)?;
    std::io::copy(&mut src, &mut out)?;
    out.sync_all()?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    std::fs::rename(&tmp, dest).with_context(|| format!("install {}", dest.display()))?;
    Ok(())
}

/// Finds the payload: an explicit directory, the one attached to this installer, or the installed copy.
/// Returns a verified directory and whether it is a temporary extraction.
pub fn stage(root: &Root, from: Option<&Path>) -> Result<(PathBuf, bool)> {
    let (dir, temp) = if let Some(d) = from {
        (d.to_path_buf(), false)
    } else if let Some((exe, start, len)) = embedded()? {
        let dir = root.p("payload.incoming");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let mut f = File::open(exe)?;
        f.seek(SeekFrom::Start(start))?;
        println!("Unpacking the installer payload...");
        tar::Archive::new(f.take(len)).unpack(&dir).context("unpack the installer payload")?;
        (dir, true)
    } else {
        (root.p("payload"), false)
    };
    let m = Manifest::load(&dir).context("no installer payload found (run the installer file, or pass --from <directory>)")?;
    ensure!(dir.join("images.tar").exists(), "payload has no images.tar");
    verify_dir(&dir, &m)?;
    Ok((dir, temp))
}

/// Makes the staged payload the installed copy used later by repair.
pub fn keep(root: &Root, dir: &Path, temp: bool) -> Result<()> {
    let dest = root.p("payload");
    if dir == dest {
        return Ok(());
    }
    let _ = std::fs::remove_dir_all(&dest);
    if temp {
        std::fs::rename(dir, &dest)?;
    } else {
        std::fs::create_dir_all(dest.join("traefik"))?;
        std::fs::create_dir_all(dest.join("store"))?;
        for f in std::iter::once("images.tar").chain(std::iter::once("manifest.txt")).chain(FILES.into_iter()) {
            std::fs::copy(dir.join(f), dest.join(f)).with_context(|| format!("copy {f}"))?;
        }
    }
    Ok(())
}

pub fn discard(dir: &Path, temp: bool) {
    if temp {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Builds the single-file installer: this binary, then a tar of `stage`, then a trailer.
pub fn build_installer(stage: &Path, out: &Path) -> Result<()> {
    write_own_binary(out)?;
    let mut f = std::fs::OpenOptions::new().append(true).open(out)?;
    let start = f.metadata()?.len();
    {
        let mut b = tar::Builder::new(&mut f);
        for rel in ["images.tar", "manifest.txt"].into_iter().chain(FILES) {
            b.append_path_with_name(stage.join(rel), rel)?;
        }
        b.finish()?;
    }
    f.flush()?;
    let len = f.metadata()?.len() - start;
    f.write_all(&len.to_le_bytes())?;
    f.write_all(MAGIC)?;
    f.sync_all()?;
    std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}
