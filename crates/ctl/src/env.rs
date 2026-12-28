//! The installation root, its `.env` file and calls into docker compose.
use sha2::{Digest, Sha256};
use anyhow::{bail, ensure, Context, Result};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

pub const DEFAULT_ROOT: &str = "/opt/quayhold";
pub const DEFAULT_PROJECT: &str = "quayhold";

#[derive(Clone)]
pub struct Root(pub PathBuf);

impl Root {
    pub fn p(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    /// An explicit `--root`/`QH_ROOT`, else the directory the binary was installed in, else the
    /// current directory when it holds a project, else the default install location.
    pub fn resolve(explicit: Option<PathBuf>) -> Root {
        if let Some(p) = explicit.or_else(|| std::env::var_os("QH_ROOT").map(PathBuf::from)) {
            return Root(p);
        }
        if let Some(parent) = std::env::current_exe().ok().and_then(|e| e.parent()?.parent().map(Path::to_path_buf)) {
            if parent.join(".env").exists() {
                return Root(parent);
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            if cwd.join(".env").exists() || cwd.join("docker-compose.yml").exists() {
                return Root(cwd);
            }
        }
        Root(PathBuf::from(DEFAULT_ROOT))
    }

    pub fn installed(&self) -> bool {
        self.p(".env").exists() || self.p("manifest.txt").exists()
    }

    pub fn env(&self) -> Result<Env> {
        let path = self.p(".env");
        Env::parse(&std::fs::read_to_string(&path).with_context(|| format!("read {} (is quayhold installed here?)", path.display()))?)
    }

    pub fn project(&self) -> String {
        self.env().ok().and_then(|e| e.get("COMPOSE_PROJECT_NAME").map(str::to_string)).unwrap_or_else(|| DEFAULT_PROJECT.into())
    }

    fn compose_cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new("docker");
        c.arg("compose")
            .args(["-p", &self.project(), "--project-directory"])
            .arg(&self.0)
            .arg("-f")
            .arg(self.p("docker-compose.yml"))
            .arg("--env-file")
            .arg(self.p(".env"))
            .args(args);
        c
    }

    pub fn compose(&self, args: &[&str]) -> Result<ExitStatus> {
        self.compose_cmd(args).status().context("run docker compose")
    }

    pub fn compose_ok(&self, args: &[&str]) -> Result<()> {
        ensure!(self.compose(args)?.success(), "docker compose {} failed", args.join(" "));
        Ok(())
    }

    pub fn compose_out(&self, args: &[&str]) -> Result<String> {
        let out = self.compose_cmd(args).stderr(Stdio::null()).output().context("run docker compose")?;
        ensure!(out.status.success(), "docker compose {} failed", args.join(" "));
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

/// A `.env` file that keeps comments and order, so edits leave the rest untouched.
pub struct Env {
    lines: Vec<String>,
}

impl Env {
    pub fn parse(text: &str) -> Result<Env> {
        Ok(Env { lines: text.lines().map(str::to_string).collect() })
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.lines.iter().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).map(str::trim)
    }

    pub fn need(&self, key: &str) -> Result<&str> {
        self.get(key).filter(|v| !v.is_empty()).with_context(|| format!("{key} is not set in .env"))
    }

    pub fn set(&mut self, key: &str, value: &str) {
        let line = format!("{key}={value}");
        match self.lines.iter_mut().find(|l| l.strip_prefix(key).is_some_and(|r| r.starts_with('='))) {
            Some(l) => *l = line,
            None => self.lines.push(line),
        }
    }

    pub fn keys(&self) -> impl Iterator<Item = (&str, &str)> {
        self.lines.iter().filter(|l| !l.starts_with('#')).filter_map(|l| l.split_once('='))
    }

    pub fn save(&self, root: &Root) -> Result<()> {
        write_atomic(&root.p(".env"), (self.lines.join("\n") + "\n").as_bytes(), 0o600)
    }
}

/// Writes next to the target, then renames, so a crash never leaves a half-written file.
pub fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp).with_context(|| format!("create {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

pub fn chmod(path: &Path, mode: u32) -> Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).with_context(|| format!("chmod {}", path.display()))
}

pub fn mode_of(path: &Path) -> Option<u32> {
    std::fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o777)
}

pub fn docker_out(args: &[&str]) -> Result<String> {
    let out = Command::new("docker").args(args).stderr(Stdio::null()).output().context("run docker")?;
    ensure!(out.status.success(), "docker {} failed", args.join(" "));
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn docker_ok(args: &[&str]) -> Result<()> {
    ensure!(Command::new("docker").args(args).status().context("run docker")?.success(), "docker {} failed", args.join(" "));
    Ok(())
}

pub fn image_id(reference: &str) -> Option<String> {
    docker_out(&["image", "inspect", "-f", "{{.Id}}", reference]).ok().filter(|s| !s.is_empty())
}

/// Identifies an image the same way on every Docker installation. `{{.Id}}` does not: the
/// containerd image store reports the manifest digest, the classic store the config digest.
pub fn image_fingerprint(reference: &str) -> Option<String> {
    let layers = docker_out(&["image", "inspect", "-f", "{{json .RootFS.Layers}}", reference]).ok()?;
    layers.starts_with("[\"sha256:").then(|| format!("layers:{:x}", Sha256::digest(layers.as_bytes())))
}

/// Whether the loaded image is the one a manifest names. Manifests written up to 0.5.1 hold IDs.
pub fn image_matches(reference: &str, wanted: &str) -> bool {
    let found = if wanted.starts_with("layers:") { image_fingerprint(reference) } else { image_id(reference) };
    found.as_deref() == Some(wanted)
}

pub fn ensure_docker() -> Result<()> {
    if Command::new("docker").arg("version").stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| !s.success()).unwrap_or(true) {
        bail!("Docker is not available. Install Docker Engine, start it, and make sure this user may use it (run as root or join the docker group).");
    }
    ensure!(
        Command::new("docker").args(["compose", "version"]).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false),
        "the Docker Compose plugin (docker compose) is not installed"
    );
    Ok(())
}
