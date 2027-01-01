//! qhctl: installer and management tool for quayhold.
mod certs;
mod env;
mod manage;
mod payload;
mod setup;

use anyhow::{bail, ensure, Context, Result};
use env::Root;
use setup::Flags;
use std::path::{Path, PathBuf};
use std::process::Command;

const USAGE: &str = "qhctl: install and manage quayhold

Installing (run the installer file, or qhctl with a payload):
  backup-key  print the recovery key that opens the backup folder
  install   [--lan-ip IP] [--domain quayhold.home.arpa] [--prefix DIR] [--bind-ip IP]
            [--http-port N] [--https-port N] [--ldaps-port N] [--dot-port N] [--smb-port N] [--dns-port N]
            [--project NAME] [--base-dn DN] [--no-service] [--no-start] [--yes]
  upgrade   [--from DIR] [--force] [--yes]     move to the version in this installer, keeping data and settings
  repair    [--check] [--from DIR]             verify the installation and fix what is wrong
  uninstall [--purge --yes]                    remove the service and containers (--purge: also all data)
  (no command with an installer file: install, or upgrade if an older version is installed)

Managing:
  status                          services, ports, certificates and service state
  start | stop | restart          control the whole stack (data is never removed)
  logs [SERVICE] [-f] [--tail N]  show service logs
  config [show]                   show settings (passwords hidden)
  config set KEY=VALUE ...        change ports, addresses, DNS forwarder; applies and restarts
  renew                           issue a new server certificate from the existing CA
  antivirus [status]              whether uploads are scanned, and with which signatures
  antivirus import FOLDER         load newer main.cvd, daily.cvd and bytecode.cvd

Building (source checkout):
  init --lan-ip IP [--domain D]   write .env and certificates
  bundle                          build images and write the installer to dist/

Global option: --root DIR (installation directory, default /opt/quayhold)";

/// Pulls `--root DIR` / `--prefix DIR` out of the arguments.
fn take_root(args: &mut Vec<String>) -> Result<Option<PathBuf>> {
    let mut found = None;
    while let Some(i) = args.iter().position(|a| a == "--root" || a == "--prefix") {
        ensure!(i + 1 < args.len(), "{} needs a directory", args[i]);
        found = Some(PathBuf::from(args[i + 1].clone()));
        args.drain(i..i + 2);
    }
    Ok(found)
}

const THIRD_PARTY: [&str; 2] = ["traefik:v3.8.0", "dxflrs/garage:v2.1.0"];

fn bundle() -> Result<()> {
    ensure!(Path::new("docker-compose.yml").exists(), "run from the project directory");
    let version = std::env::var("VERSION").unwrap_or_else(|_| env!("CARGO_PKG_VERSION").into());
    println!("Building quayhold {version}...");
    // Placeholders satisfy compose's required variables while building.
    let status = Command::new("docker")
        .args(["compose", "-p", "quayhold-build", "--profile", "antivirus", "build"])
        .envs([("LDAP_BASE_DN", "x"), ("LDAP_ADMIN_PASSWORD", "x"), ("ADMIN_PASSWORD", "x"), ("LAN_IP", "127.0.0.1"), ("VERSION", version.as_str()), ("STORE_RPC_SECRET", "x"), ("STORE_ADMIN_TOKEN", "x"), ("STORE_KEY_ID", "x"), ("STORE_SECRET", "x"), ("BACKUP_KEY", "x")])
        .status()?;
    ensure!(status.success(), "docker compose build failed");

    let stage = Path::new("dist/stage");
    let _ = std::fs::remove_dir_all(stage);
    std::fs::create_dir_all(stage.join("traefik"))?;
    std::fs::create_dir_all(stage.join("store"))?;
    let refs: Vec<String> = ["ldap", "samba", "api", "web", "dns", "scanner"].iter().map(|s| format!("quayhold/{s}:{version}")).chain(THIRD_PARTY.map(String::from)).collect();
    for image in THIRD_PARTY {
        if env::image_id(image).is_none() {
            env::docker_ok(&["pull", image])?;
        }
    }
    let mut args = vec!["save", "-o", "dist/stage/images.tar"];
    args.extend(refs.iter().map(String::as_str));
    env::docker_ok(&args)?;
    // Some Docker installations save layers uncompressed. The name stays `images.tar`;
    // `docker load` detects the compression.
    let gzip = Command::new("gzip").args(["-n", "dist/stage/images.tar"]).status().context("run gzip")?;
    ensure!(gzip.success(), "compressing the images failed");
    std::fs::rename(stage.join("images.tar.gz"), stage.join("images.tar"))?;
    for f in payload::FILES {
        std::fs::copy(f, stage.join(f)).with_context(|| format!("copy {f}"))?;
    }
    let images = refs.iter().map(|r| Ok((r.clone(), env::image_fingerprint(r).with_context(|| format!("image {r} is missing"))?))).collect::<Result<Vec<_>>>()?;
    let files = ["images.tar"].into_iter().chain(payload::FILES).map(|f| Ok((payload::sha256_file(&stage.join(f))?, f.to_string()))).collect::<Result<Vec<_>>>()?;
    std::fs::write(stage.join("manifest.txt"), payload::Manifest { version: version.clone(), images, files }.render())?;

    let out = PathBuf::from(format!("dist/quayhold-installer-{version}"));
    payload::build_installer(stage, &out)?;
    std::fs::copy("README.md", "dist/README.md")?;
    let sum = payload::sha256_file(&out)?;
    std::fs::write("dist/SHA256SUMS", format!("{sum}  {}\n", out.file_name().unwrap().to_string_lossy()))?;
    std::fs::remove_dir_all(stage)?;
    println!("Installer: {} ({} MB). Copy that one file to the offline machine and run it as root.", out.display(), std::fs::metadata(&out)?.len() / 1_000_000);
    Ok(())
}

fn run() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let explicit = take_root(&mut args)?;
    // An installer file never guesses the target from the current directory.
    let root = if explicit.is_none() && std::env::var_os("QH_ROOT").is_none() && payload::has_embedded() { Root(PathBuf::from(env::DEFAULT_ROOT)) } else { Root::resolve(explicit) };
    let cmd = args.first().cloned();
    let rest = args.get(1..).unwrap_or(&[]);
    let install_flags = ["lan-ip", "domain", "bind-ip", "http-port", "https-port", "ldaps-port", "dot-port", "smb-port", "dns-port", "project", "from", "base-dn"];
    match cmd.as_deref() {
        None if payload::has_embedded() => {
            // Double-clicking the installer: install fresh, or upgrade what is there.
            let flags = Flags::parse(&[], &[], &[])?;
            if root.installed() { setup::upgrade(&root, &flags) } else { setup::install(&root, &flags) }
        }
        Some("install") => setup::install(&root, &Flags::parse(rest, &install_flags, &["no-service", "no-start", "yes"])?),
        Some("upgrade") => setup::upgrade(&root, &Flags::parse(rest, &["from"], &["force", "yes"])?),
        Some("repair") => {
            env::ensure_docker()?;
            let f = Flags::parse(rest, &["from"], &["check"])?;
            setup::repair(&root, &f, !f.has("check"))
        }
        Some("uninstall") => setup::uninstall(&root, &Flags::parse(rest, &[], &["purge", "yes"])?),
        Some("status") => manage::status(&root),
        Some("backup-key") => {
            println!("{}", root.env()?.need("BACKUP_KEY")?);
            eprintln!("Keep this somewhere safe and away from this server: the backup folder cannot be opened without it.");
            Ok(())
        }
        Some("start") => manage::start(&root),
        Some("stop") => manage::stop(&root),
        Some("restart") => manage::restart(&root),
        Some("service-start") => manage::service_start(&root),
        Some("service-stop") => manage::service_stop(&root),
        Some("logs") => manage::logs(&root, rest),
        Some("config") => manage::config(&root, rest),
        Some("renew") => manage::renew(&root, true),
        Some("antivirus") => manage::antivirus(&root, rest),
        Some("init") => setup::init(&root, &Flags::parse(rest, &["lan-ip", "domain", "project", "http-port", "https-port", "ldaps-port", "dot-port", "smb-port", "dns-port", "bind-ip", "base-dn"], &[])?),
        Some("bundle") => bundle(),
        Some("help" | "--help" | "-h") => {
            println!("{USAGE}");
            Ok(())
        }
        _ => bail!("{USAGE}"),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}
