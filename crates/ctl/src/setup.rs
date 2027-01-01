//! Install, upgrade, repair, check and uninstall.
use crate::certs;
use crate::env::*;
use crate::payload::{self, Manifest, FILES};
use anyhow::{bail, ensure, Context, Result};
use rand::distributions::{Alphanumeric, DistString};
use std::collections::HashMap;
use std::net::{IpAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const PORTS: [(&str, &str, &str); 6] = [
    ("HTTP", "HTTP_PORT", "80"),
    ("HTTPS", "HTTPS_PORT", "443"),
    ("LDAPS", "LDAPS_PORT", "636"),
    ("DNS-over-TLS", "DOT_PORT", "853"),
    ("SMB", "SMB_PORT", "445"),
    ("DNS", "DNS_PORT", "53"),
];

/// Settings an upgrade or repair adds when an older `.env` lacks them.
const DEFAULTS: [(&str, &str); 14] = [
    ("ANTIVIRUS", "off"),
    ("COMPOSE_PROFILES", ""),
    ("HTTP_PORT", "80"),
    ("HTTPS_PORT", "443"),
    ("LDAPS_PORT", "636"),
    ("DOT_PORT", "853"),
    ("SMB_PORT", "445"),
    ("DNS_PORT", "53"),
    ("DNS_FORWARDER", ""),
    ("NETBIOS_NAME", "FILES"),
    ("WORKGROUP", "QUAYHOLD"),
    ("ADMIN_USER", "admin"),
    ("COMPOSE_PROJECT_NAME", DEFAULT_PROJECT),
    ("VERSION", "1.0"),
];
const SECRET_KEYS: [&str; 6] = ["DOMAIN", "LAN_IP", "LDAP_BASE_DN", "LDAP_ADMIN_PASSWORD", "ADMIN_PASSWORD", "BIND_IP"];

/// Credentials of the internal object store, and the recovery key that encrypts the backup folder. Unlike the directory passwords these protect no data
/// by themselves, so a missing one is simply generated again.
const STORE_KEYS: [&str; 5] = ["STORE_RPC_SECRET", "STORE_ADMIN_TOKEN", "STORE_KEY_ID", "STORE_SECRET", "BACKUP_KEY"];

fn store_secret(key: &str) -> String {
    let hex = |n: usize| (0..n).map(|_| format!("{:02x}", rand::random::<u8>())).collect::<String>();
    match key {
        "STORE_KEY_ID" => format!("GK{}", hex(12)),
        _ => hex(32),
    }
}

pub struct Flags {
    pub vals: HashMap<String, String>,
    pub bools: Vec<String>,
}

impl Flags {
    pub fn parse(args: &[String], valued: &[&str], boolean: &[&str]) -> Result<Flags> {
        let mut f = Flags { vals: HashMap::new(), bools: vec![] };
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let name = a.strip_prefix("--").with_context(|| format!("unexpected argument {a}"))?;
            if valued.contains(&name) {
                f.vals.insert(name.into(), it.next().with_context(|| format!("--{name} needs a value"))?.clone());
            } else if boolean.contains(&name) {
                f.bools.push(name.into());
            } else {
                bail!("unknown option {a}");
            }
        }
        Ok(f)
    }
    pub fn get(&self, k: &str) -> Option<&str> {
        self.vals.get(k).map(String::as_str)
    }
    pub fn has(&self, k: &str) -> bool {
        self.bools.iter().any(|b| b == k)
    }
}

fn secret() -> String {
    Alphanumeric.sample_string(&mut rand::thread_rng(), 24)
}

pub fn version_key(v: &str) -> Vec<u64> {
    v.split('.').map(|p| p.parse().unwrap_or(0)).collect()
}

pub fn installed_version(root: &Root) -> String {
    Manifest::load(&root.0).map(|m| m.version).ok().or_else(|| root.env().ok().and_then(|e| e.get("VERSION").map(str::to_string))).unwrap_or_else(|| "1.0".into())
}

fn detect_ip() -> Option<IpAddr> {
    let route = Command::new("ip").args(["-4", "route", "get", "1.1.1.1"]).stderr(Stdio::null()).output().ok()?;
    let text = String::from_utf8_lossy(&route.stdout).to_string();
    let mut it = text.split_whitespace();
    while let Some(w) = it.next() {
        if w == "src" {
            return it.next()?.parse().ok();
        }
    }
    let out = Command::new("hostname").arg("-I").output().ok()?;
    String::from_utf8_lossy(&out.stdout).split_whitespace().find_map(|s| s.parse::<std::net::Ipv4Addr>().ok()).map(IpAddr::V4)
}

/// Fails if an address is not on this machine or a port is already taken.
pub fn check_ports(bind: &str, wanted: &[(&str, u16)]) -> Result<()> {
    let ip: IpAddr = if bind.is_empty() { "0.0.0.0".parse()? } else { bind.parse().with_context(|| format!("BIND_IP {bind} is not an IP address"))? };
    let mut busy = vec![];
    for (name, port) in wanted {
        let tcp = TcpListener::bind((ip, *port));
        let udp = if *name == "DNS" { Some(UdpSocket::bind((ip, *port))) } else { None };
        for r in std::iter::once(tcp.map(|_| ())).chain(udp.map(|u| u.map(|_| ()))) {
            match r {
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => busy.push(format!("{name} port {port}")),
                Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => bail!("{ip} is not an address of this machine"),
                _ => {}
            }
        }
    }
    busy.sort();
    busy.dedup();
    ensure!(busy.is_empty(), "already in use on {ip}: {}. Pick other ports (for example --https-port 8443) or stop what uses them.", busy.join(", "));
    Ok(())
}

pub fn unit_name(project: &str) -> String {
    if project == DEFAULT_PROJECT { "qhctl.service".into() } else { format!("qhctl-{project}.service") }
}

fn unit_text(root: &Root) -> String {
    let bin = root.p("bin/qhctl");
    let r = root.0.display();
    format!(
        "[Unit]\nDescription=quayhold file server stack\nRequires=docker.service\nAfter=docker.service network-online.target\nWants=network-online.target\n\n\
         [Service]\nType=oneshot\nRemainAfterExit=yes\nWorkingDirectory={r}\nExecStart={b} --root {r} service-start\n\
         ExecStop={b} --root {r} service-stop\nTimeoutStartSec=600\nTimeoutStopSec=120\n\n[Install]\nWantedBy=multi-user.target\n",
        b = bin.display()
    )
}

fn systemd_dir() -> PathBuf {
    std::env::var_os("QH_SYSTEMD_DIR").map(PathBuf::from).unwrap_or_else(|| "/etc/systemd/system".into())
}

fn systemctl(args: &[&str]) -> bool {
    Command::new("systemctl").args(args).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}

pub fn service_installed(root: &Root) -> Option<String> {
    let name = std::fs::read_to_string(root.p("service.name")).ok()?.trim().to_string();
    (!name.is_empty()).then_some(name)
}

/// Writes the unit (and a reference copy under the root). Returns whether anything changed.
fn install_unit(root: &Root, system: bool, enable: bool) -> Result<bool> {
    let name = unit_name(&root.project());
    let text = unit_text(root);
    write_atomic(&root.p(&name), text.as_bytes(), 0o644)?;
    if !system {
        return Ok(false);
    }
    let target = systemd_dir().join(&name);
    let changed = std::fs::read_to_string(&target).map(|t| t != text).unwrap_or(true);
    if changed {
        write_atomic(&target, text.as_bytes(), 0o644).with_context(|| format!("write {} (run as root)", target.display()))?;
        systemctl(&["daemon-reload"]);
    }
    if enable {
        ensure!(systemctl(&["enable", &name]), "systemctl enable {name} failed");
    }
    write_atomic(&root.p("service.name"), name.as_bytes(), 0o644)?;
    Ok(changed)
}

fn link_dir() -> PathBuf {
    std::env::var_os("QH_LINK_DIR").map(PathBuf::from).unwrap_or_else(|| "/usr/local/bin".into())
}

fn install_link(root: &Root) -> Result<bool> {
    if root.0 != Path::new(DEFAULT_ROOT) && std::env::var_os("QH_LINK_DIR").is_none() {
        return Ok(false);
    }
    let link = link_dir().join("qhctl");
    let want = root.p("bin/qhctl");
    if std::fs::read_link(&link).ok().as_deref() == Some(want.as_path()) {
        return Ok(false);
    }
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&want, &link).with_context(|| format!("create {}", link.display()))?;
    Ok(true)
}

fn load_images(dir: &Path, m: &Manifest) -> Result<()> {
    println!("Loading images (this takes a minute)...");
    docker_ok(&["load", "-i", &dir.join("images.tar").to_string_lossy()])?;
    for (r, id) in &m.images {
        ensure!(image_matches(r, id), "image {r} did not load as expected");
    }
    Ok(())
}

pub fn services(root: &Root) -> Result<Vec<String>> {
    Ok(root.compose_out(&["config", "--services"])?.lines().map(str::to_string).filter(|s| !s.is_empty()).collect())
}

/// Services currently running, with their state text.
pub fn states(root: &Root) -> Result<Vec<(String, String, String)>> {
    let out = root.compose_out(&["ps", "-a", "--format", "{{.Service}}\t{{.State}}\t{{.Status}}"])?;
    Ok(out.lines().filter_map(|l| {
        let mut p = l.split('\t');
        Some((p.next()?.to_string(), p.next()?.to_string(), p.next().unwrap_or("").to_string()))
    }).collect())
}

/// True when every service has been running steadily for a few seconds.
pub fn wait_running(root: &Root, timeout: Duration) -> Result<bool> {
    let want = services(root)?;
    let end = Instant::now() + timeout;
    let mut stable = 0;
    while Instant::now() < end {
        let st = states(root)?;
        let ok = want.iter().all(|w| st.iter().any(|(s, state, status)| s == w && state == "running" && !status.contains("Restarting")));
        stable = if ok { stable + 1 } else { 0 };
        if stable >= 3 {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_secs(3));
    }
    Ok(false)
}

fn write_env(root: &Root, domain: &str, ip: IpAddr, flags: &Flags, project: &str, version: &str) -> Result<()> {
    let base = base_dn(flags, domain)?;
    let port = |flag: &str, default: &str| -> Result<String> {
        let v = flags.get(flag).unwrap_or(default).to_string();
        v.parse::<u16>().ok().filter(|p| *p > 0).with_context(|| format!("--{flag} must be a port number"))?;
        Ok(v)
    };
    let bind = flags.get("bind-ip").map(str::to_string).unwrap_or_else(|| ip.to_string());
    bind.parse::<IpAddr>().context("--bind-ip must be an IP address")?;
    let text = format!(
        "DOMAIN={domain}\nLAN_IP={ip}\nLDAP_BASE_DN={}\nLDAP_ADMIN_PASSWORD={}\n\
         ADMIN_USER=admin\nADMIN_PASSWORD={}\nNETBIOS_NAME=FILES\nWORKGROUP=QUAYHOLD\n\
         # Address and ports published on this host\nBIND_IP={bind}\nHTTP_PORT={}\nHTTPS_PORT={}\n\
         LDAPS_PORT={}\nDOT_PORT={}\nSMB_PORT={}\nDNS_PORT={}\n\
         # Leave empty on an isolated network\nDNS_FORWARDER=\n\
         COMPOSE_PROJECT_NAME={project}\nVERSION={version}\n\
         # Virus scanning of uploads (needs about 3 GB of memory): qhctl config set ANTIVIRUS=on\n\
         ANTIVIRUS=off\nCOMPOSE_PROFILES=\n\
         # Internal object store for file versions and backups\n{}",
        base,
        secret(),
        secret(),
        port("http-port", "80")?,
        port("https-port", "443")?,
        port("ldaps-port", "636")?,
        port("dot-port", "853")?,
        port("smb-port", "445")?,
        port("dns-port", "53")?,
        STORE_KEYS.iter().map(|k| format!("{k}={}\n", store_secret(k))).collect::<String>(),
    );
    write_atomic(&root.p(".env"), text.as_bytes(), 0o600)
}

fn parse_domain(flags: &Flags) -> Result<String> {
    let domain = flags.get("domain").unwrap_or("quayhold.home.arpa").to_lowercase();
    ensure!(valid_domain(&domain), "invalid domain");
    Ok(domain)
}

pub fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253 && domain.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
}

/// The directory's base, needed to restore a backup of a server whose domain was changed.
fn base_dn(flags: &Flags, domain: &str) -> Result<String> {
    let Some(base) = flags.get("base-dn") else {
        return Ok(domain.split('.').map(|l| format!("dc={l}")).collect::<Vec<_>>().join(","));
    };
    let ok = base.split(',').all(|p| p.strip_prefix("dc=").is_some_and(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')));
    ensure!(ok, "--base-dn looks like dc=office,dc=home,dc=arpa");
    Ok(base.to_string())
}

/// The Compose project name. Docker Compose accepts only lowercase names.
fn parse_project(flags: &Flags) -> Result<String> {
    let project = flags.get("project").unwrap_or(DEFAULT_PROJECT).to_lowercase();
    let valid = project.starts_with(|c: char| c.is_ascii_alphanumeric()) && project.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ensure!(valid, "--project may hold only letters, digits, '-' and '_', and must start with a letter or digit");
    Ok(project)
}

/// `qhctl init`: configuration and certificates only, for use from a source checkout.
pub fn init(root: &Root, flags: &Flags) -> Result<()> {
    let ip: IpAddr = flags.get("lan-ip").context("--lan-ip is required")?.parse().context("invalid IP address")?;
    let domain = parse_domain(flags)?;
    ensure!(!root.p(".env").exists() && !root.p("certs/server.key").exists(), ".env or certs/ already exist; not overwriting");
    let project = parse_project(flags)?;
    certs::create(root, &domain, ip)?;
    write_env(root, &domain, ip, flags, &project, env!("CARGO_PKG_VERSION"))?;
    println!("Wrote .env and certs/.");
    println!("First sign-in: user 'admin', password is ADMIN_PASSWORD in .env (change it after signing in).");
    println!("Install certs/ca.crt as a trusted authority on client machines.");
    Ok(())
}

fn confirm(flags: &Flags, question: &str) -> Result<()> {
    use std::io::IsTerminal;
    if flags.has("yes") || !std::io::stdin().is_terminal() {
        return Ok(());
    }
    print!("{question} [y/N] ");
    std::io::Write::flush(&mut std::io::stdout())?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    ensure!(s.trim().eq_ignore_ascii_case("y"), "cancelled");
    Ok(())
}

pub fn install(root: &Root, flags: &Flags) -> Result<()> {
    if root.installed() {
        bail!("quayhold {} is already installed in {}. Use `upgrade` to move to a newer version or `repair` to fix this installation; nothing was changed.", installed_version(root), root.0.display());
    }
    ensure_docker()?;
    let ip: IpAddr = match flags.get("lan-ip") {
        Some(v) => v.parse().context("--lan-ip is not an IP address")?,
        None => detect_ip().context("could not detect this machine's address; pass --lan-ip <address>")?,
    };
    let domain = parse_domain(flags)?;
    let project = parse_project(flags)?;
    base_dn(flags, &domain)?;
    let service = !flags.has("no-service");

    let fresh = !root.0.exists() || std::fs::read_dir(&root.0).map(|mut d| d.next().is_none()).unwrap_or(false);
    ensure!(fresh, "{} is not empty and does not hold a quayhold installation", root.0.display());
    // Validate the ports and address before touching anything.
    let probe = Flags { vals: flags.vals.clone(), bools: vec![] };
    let bind = probe.get("bind-ip").map(str::to_string).unwrap_or_else(|| ip.to_string());
    let ports: Vec<(&str, u16)> = PORTS.iter().map(|(n, _, d)| {
        let flag = format!("{}-port", n.to_lowercase().replace("dns-over-tls", "dot"));
        (*n, probe.get(&flag).unwrap_or(d).parse().unwrap_or(0))
    }).collect();
    ensure!(ports.iter().all(|(_, p)| *p > 0), "a port option is not a valid port number");
    check_ports(&bind, &ports)?;
    if service {
        ensure!(std::env::var_os("QH_SYSTEMD_DIR").is_some() || Path::new("/run/systemd/system").exists(), "systemd is not running here; add --no-service to install without a boot service");
    }

    let (dir, temp) = payload::stage(root, flags.get("from").map(Path::new))?;
    let m = Manifest::load(&dir)?;
    println!("Installing quayhold {} into {} (address {ip}, project {project})", m.version, root.0.display());
    confirm(flags, "Continue?")?;

    let prepared = (|| -> Result<()> {
        std::fs::create_dir_all(root.p("bin")).with_context(|| format!("create {} (run the installer as root, for example with sudo)", root.0.display()))?;
        std::fs::create_dir_all(root.p("traefik"))?;
        std::fs::create_dir_all(root.p("store"))?;
        load_images(&dir, &m)?;
        for f in FILES {
            std::fs::copy(dir.join(f), root.p(f)).with_context(|| format!("copy {f}"))?;
        }
        certs::create(root, &domain, ip)?;
        write_env(root, &domain, ip, flags, &project, &m.version)?;
        payload::write_own_binary(&root.p("bin/qhctl"))?;
        write_atomic(&root.p("manifest.txt"), m.render().as_bytes(), 0o644)?;
        payload::keep(root, &dir, temp)?;
        Ok(())
    })();
    if let Err(e) = prepared {
        if fresh {
            let _ = std::fs::remove_dir_all(&root.0);
        }
        return Err(e.context("installation failed; nothing was left behind"));
    }

    if install_link(root)? {
        println!("Linked {}/qhctl", link_dir().display());
    }
    install_unit(root, service, service)?;
    if flags.has("no-start") {
        println!("Installed without starting. Start it with: {}/bin/qhctl start", root.0.display());
        return Ok(());
    }
    if service {
        ensure!(systemctl(&["start", &unit_name(&project)]), "the service did not start; see `journalctl -u {}` and `{}/bin/qhctl repair`", unit_name(&project), root.0.display());
    } else {
        root.compose_ok(&["up", "-d", "--no-build", "--remove-orphans"])?;
    }
    if !wait_running(root, Duration::from_secs(120))? {
        bail!("the stack did not become healthy; run `{}/bin/qhctl status` and `logs`", root.0.display());
    }
    let env = root.env()?;
    println!("\nquayhold {} is running.", m.version);
    println!("  Web UI:       https://{}{}/   (or https://{}{})", domain, port_suffix(env.get("HTTPS_PORT")), ip, port_suffix(env.get("HTTPS_PORT")));
    println!("  First sign-in: user '{}', password: ADMIN_PASSWORD in {}/.env (change it after signing in)", env.get("ADMIN_USER").unwrap_or("admin"), root.0.display());
    println!("  Trust this CA on every client: {}/certs/ca.crt", root.0.display());
    println!("  Manage it with: qhctl status | config | logs | repair | upgrade");
    Ok(())
}

fn port_suffix(p: Option<&str>) -> String {
    match p {
        Some("443") | None => String::new(),
        Some(p) => format!(":{p}"),
    }
}

fn add_defaults(env: &mut Env, version: &str) -> Vec<String> {
    let mut added = vec![];
    for (k, v) in DEFAULTS {
        if env.get(k).is_none() {
            env.set(k, if k == "VERSION" { version } else { v });
            added.push(k.to_string());
        }
    }
    for k in STORE_KEYS {
        if env.get(k).is_none_or(str::is_empty) {
            env.set(k, &store_secret(k));
            added.push(k.to_string());
        }
    }
    if env.get("BIND_IP").is_none() {
        let ip = env.get("LAN_IP").unwrap_or("0.0.0.0").to_string();
        env.set("BIND_IP", &ip);
        added.push("BIND_IP".into());
    }
    added
}

fn backup(root: &Root, label: &str) -> Result<PathBuf> {
    let dir = root.p(&format!("backups/{label}-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()));
    std::fs::create_dir_all(dir.join("traefik"))?;
    std::fs::create_dir_all(dir.join("store"))?;
    for f in [".env", "docker-compose.yml", "traefik/traefik.yml", "traefik/dynamic.yml", "store/garage.toml", "manifest.txt"] {
        if root.p(f).exists() {
            std::fs::copy(root.p(f), dir.join(f))?;
        }
    }
    chmod(&dir.join(".env"), 0o600).ok();
    // Keep the five most recent.
    let mut all: Vec<_> = std::fs::read_dir(root.p("backups"))?.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    all.sort();
    while all.len() > 5 {
        let _ = std::fs::remove_dir_all(all.remove(0));
    }
    Ok(dir)
}

fn restore_backup(root: &Root, dir: &Path) -> Result<()> {
    for f in [".env", "docker-compose.yml", "traefik/traefik.yml", "traefik/dynamic.yml", "store/garage.toml", "manifest.txt"] {
        if dir.join(f).exists() {
            std::fs::copy(dir.join(f), root.p(f))?;
        }
    }
    chmod(&root.p(".env"), 0o600)?;
    Ok(())
}

pub fn upgrade(root: &Root, flags: &Flags) -> Result<()> {
    ensure!(root.installed(), "quayhold is not installed in {} (use the installer's `install`)", root.0.display());
    ensure_docker()?;
    ensure!(certs::ca_present(root), "certs/ca.crt or ca.key is missing; run `repair` first (it will tell you what to restore)");
    let old = installed_version(root);
    let (dir, temp) = payload::stage(root, flags.get("from").map(Path::new))?;
    let m = Manifest::load(&dir)?;
    let (a, b) = (version_key(&old), version_key(&m.version));
    if a == b {
        payload::discard(&dir, temp);
        println!("quayhold {old} is already installed; nothing to upgrade. Use `repair` to verify and fix this installation.");
        return Ok(());
    }
    if b < a && !flags.has("force") {
        payload::discard(&dir, temp);
        bail!("this installer is version {} but {old} is installed; pass --force to downgrade", m.version);
    }
    println!("Upgrading quayhold {old} -> {} (settings, certificates and data are kept)", m.version);
    confirm(flags, "Continue?")?;

    let saved = backup(root, &old)?;
    load_images(&dir, &m)?;
    std::fs::create_dir_all(root.p("traefik"))?;
    std::fs::create_dir_all(root.p("store"))?;
    for f in FILES {
        std::fs::copy(dir.join(f), root.p(f)).with_context(|| format!("copy {f}"))?;
    }
    let mut env = root.env()?;
    let added = add_defaults(&mut env, &m.version);
    env.set("VERSION", &m.version);
    env.save(root)?;
    if !added.is_empty() {
        println!("Added new settings: {}", added.join(", "));
    }
    write_atomic(&root.p("manifest.txt"), m.render().as_bytes(), 0o644)?;
    std::fs::create_dir_all(root.p("bin"))?;
    payload::write_own_binary(&root.p("bin/qhctl"))?;
    install_link(root)?;
    let svc = service_installed(root).is_some();
    if svc { install_unit(root, true, false).ok(); }

    // Traefik's routes are mounted files, which compose does not treat as a change.
    let started = root.compose(&["up", "-d", "--no-build", "--remove-orphans"])?.success()
        && root.compose(&["up", "-d", "--no-build", "--force-recreate", "traefik"])?.success()
        && wait_running(root, Duration::from_secs(120))?;
    if !started {
        eprintln!("The new version did not start. Rolling back to {old}...");
        restore_backup(root, &saved)?;
        payload::discard(&dir, temp);
        let _ = root.compose(&["up", "-d", "--no-build", "--remove-orphans"]);
        let _ = root.compose(&["up", "-d", "--no-build", "--force-recreate", "traefik"]);
        let ok = wait_running(root, Duration::from_secs(120)).unwrap_or(false);
        bail!("upgrade to {} failed and {old} was restored{}; settings are unchanged (backup in {})", m.version, if ok { "" } else { " but is not healthy either: run `repair`" }, saved.display());
    }
    // Only now does the new payload replace the installed copy that repair relies on.
    payload::keep(root, &dir, temp)?;
    println!("Upgraded to {}. Previous settings are saved in {}", m.version, saved.display());
    if svc {
        println!("The boot service was kept.");
    }
    Ok(())
}

struct Report {
    problems: usize,
    fixed: usize,
    apply: bool,
}

impl Report {
    fn ok(&self, what: &str) {
        println!("  ok       {what}");
    }
    /// Records a problem; runs the fix when repairing.
    fn bad(&mut self, what: &str, fix: impl FnOnce() -> Result<()>) {
        self.problems += 1;
        if !self.apply {
            println!("  PROBLEM  {what}");
            return;
        }
        match fix() {
            Ok(()) => {
                self.fixed += 1;
                println!("  fixed    {what}");
            }
            Err(e) => println!("  FAILED   {what}: {e:#}"),
        }
    }
}

/// Verifies the installation against its manifest; with `apply` also fixes what it can.
pub fn repair(root: &Root, flags: &Flags, apply: bool) -> Result<()> {
    ensure!(root.p(".env").exists() || root.p("manifest.txt").exists(), "quayhold is not installed in {}", root.0.display());
    let mut r = Report { problems: 0, fixed: 0, apply };
    println!("{} {}", if apply { "Repairing" } else { "Checking" }, root.0.display());

    // Things that cannot be recreated: stop rather than invent new secrets.
    let env_text = std::fs::read_to_string(root.p(".env")).ok();
    let Some(env_text) = env_text else {
        bail!("{}/.env is missing. It holds the passwords for the existing directory data and cannot be regenerated. Restore it from a backup (backups/ or your own).", root.0.display());
    };
    let mut env = Env::parse(&env_text)?;
    for k in SECRET_KEYS {
        ensure!(env.get(k).is_some_and(|v| !v.is_empty()) || k == "BIND_IP", ".env has no {k}; it cannot be regenerated. Restore .env from a backup.");
    }
    ensure!(certs::ca_present(root), "certs/ca.crt or certs/ca.key is missing. The CA cannot be regenerated without every client having to trust a new one; restore certs/ from a backup.");
    r.ok(".env and the CA are present");

    let manifest = Manifest::load(&root.0).ok();
    let payload = payload::stage(root, flags.get("from").map(Path::new));
    let usable = match &payload {
        Ok((d, _)) => {
            let pm = Manifest::load(d)?;
            if let Some(im) = &manifest {
                ensure!(pm.version == im.version, "the payload is version {} but {} is installed; use `upgrade` to change versions", pm.version, im.version);
            }
            Some((d.clone(), pm))
        }
        Err(e) => {
            println!("  note     no installer payload available ({e:#}); only fixes that need no files can be made");
            None
        }
    };
    let wanted = manifest.as_ref().or(usable.as_ref().map(|(_, m)| m));
    let Some(wanted) = wanted else { bail!("no manifest found; give the installer file or --from <directory>") };
    let from_payload = |rel: &str| -> Result<PathBuf> {
        match &usable {
            Some((d, _)) => Ok(d.join(rel)),
            None => bail!("needs the installer payload"),
        }
    };

    // Settings added by newer versions.
    let added = add_defaults(&mut env, &wanted.version);
    if added.is_empty() {
        r.ok("settings complete");
    } else {
        r.bad(&format!(".env lacks {}", added.join(", ")), || env.save(root));
    }

    // Permissions on secrets.
    for (rel, mode) in [(".env", 0o600), ("certs", 0o700), ("certs/ca.key", 0o600), ("certs/server.key", 0o600)] {
        let p = root.p(rel);
        match mode_of(&p) {
            Some(m) if m == mode => {}
            Some(m) => r.bad(&format!("{rel} has mode {m:o}, should be {mode:o}"), || chmod(&p, mode)),
            None if rel == "certs/server.key" => {} // reported by the certificate check
            None => r.bad(&format!("{rel} is missing"), || bail!("cannot be recreated")),
        }
    }

    // Files from the installed version.
    let mut files_ok = true;
    for rel in FILES {
        let Some(want) = wanted.sha(rel) else { continue };
        let path = root.p(rel);
        let state = match payload::sha256_file(&path) {
            Ok(s) if s == want => continue,
            Ok(_) => "was modified",
            Err(_) => "is missing",
        };
        files_ok = false;
        r.bad(&format!("{rel} {state}"), || {
            if path.exists() {
                std::fs::copy(&path, root.p(&format!("{rel}.modified")))?;
            }
            std::fs::create_dir_all(path.parent().unwrap())?;
            std::fs::copy(from_payload(rel)?, &path)?;
            Ok(())
        });
    }
    if files_ok {
        r.ok("configuration files match the installed version");
    }
    if manifest.is_none() {
        r.bad("manifest.txt is missing", || write_atomic(&root.p("manifest.txt"), wanted.render().as_bytes(), 0o644));
    }

    // Certificates.
    match certs::inspect(root) {
        Ok(info) if info.problems.is_empty() => r.ok(&format!("certificates valid (server certificate until {})", info.server_expires.date())),
        Ok(info) => {
            for p in info.problems {
                r.bad(&p, || certs::renew(root).map(|_| ()));
            }
        }
        Err(e) => r.bad(&format!("certificates cannot be read: {e:#}"), || certs::renew(root).map(|_| ())),
    }

    // Images.
    let missing: Vec<&(String, String)> = wanted.images.iter().filter(|(n, id)| !image_matches(n, id)).collect();
    if missing.is_empty() {
        r.ok("all images are loaded");
    } else {
        let names: Vec<&str> = missing.iter().map(|(n, _)| n.as_str()).collect();
        r.bad(&format!("images missing or different: {}", names.join(", ")), || {
            let d = from_payload("")?;
            load_images(&d, wanted)
        });
    }

    // Program, shortcut and boot service.
    let own = root.p("bin/qhctl");
    if own.exists() {
        r.ok("qhctl is installed");
    } else {
        r.bad("bin/qhctl is missing", || {
            std::fs::create_dir_all(root.p("bin"))?;
            payload::write_own_binary(&own)
        });
    }
    if service_installed(root).is_some() {
        let name = unit_name(&root.project());
        let want = unit_text(root);
        let current = std::fs::read_to_string(systemd_dir().join(&name)).ok();
        if current.as_deref() == Some(want.as_str()) {
            r.ok("boot service is in place");
        } else {
            r.bad(&format!("{name} is missing or outdated"), || install_unit(root, true, true).map(|_| ()));
        }
    }

    // Containers.
    match (services(root), states(root)) {
        (Ok(want), Ok(st)) => {
            let down: Vec<&String> = want.iter().filter(|w| !st.iter().any(|(s, state, status)| &s == w && state == "running" && !status.contains("Restarting"))).collect();
            if down.is_empty() {
                r.ok("all services are running");
            } else {
                let names = down.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ");
                r.bad(&format!("not running: {names}"), || {
                    root.compose_ok(&["up", "-d", "--no-build", "--remove-orphans"])?;
                    ensure!(wait_running(root, Duration::from_secs(120))?, "still not healthy; see `qhctl logs`");
                    Ok(())
                });
            }
        }
        (Err(e), _) | (_, Err(e)) => r.bad(&format!("cannot query Docker Compose: {e:#}"), || bail!("check that Docker is running")),
    }

    if let Ok((d, temp)) = payload {
        if apply {
            payload::keep(root, &d, temp)?;
        } else {
            payload::discard(&d, temp);
        }
    }
    println!();
    if r.problems == 0 {
        println!("Everything is in order.");
        Ok(())
    } else if apply {
        ensure!(r.fixed == r.problems, "{} of {} problems could not be fixed", r.problems - r.fixed, r.problems);
        println!("Fixed {} problem(s).", r.fixed);
        Ok(())
    } else {
        bail!("{} problem(s) found; run `qhctl repair` to fix them", r.problems)
    }
}

pub fn uninstall(root: &Root, flags: &Flags) -> Result<()> {
    ensure!(root.installed(), "quayhold is not installed in {}", root.0.display());
    let purge = flags.has("purge");
    if purge {
        ensure!(flags.has("yes"), "--purge permanently deletes all users, files and settings in {} and its Docker volumes; add --yes to confirm", root.0.display());
    } else {
        confirm(flags, "Remove the service and containers (settings and data are kept)?")?;
    }
    if let Some(name) = service_installed(root) {
        systemctl(&["disable", "--now", &name]);
        let _ = std::fs::remove_file(systemd_dir().join(&name));
        systemctl(&["daemon-reload"]);
        let _ = std::fs::remove_file(root.p("service.name"));
        println!("Removed {name}");
    }
    let link = link_dir().join("qhctl");
    if std::fs::read_link(&link).ok().as_deref() == Some(root.p("bin/qhctl").as_path()) {
        let _ = std::fs::remove_file(&link);
    }
    let args: &[&str] = if purge { &["--profile", "*", "down", "--volumes", "--remove-orphans"] } else { &["--profile", "*", "down", "--remove-orphans"] };
    let _ = root.compose(args);
    if purge {
        if let Ok(m) = Manifest::load(&root.0) {
            for (r, _) in m.images.iter().filter(|(r, _)| r.starts_with("quayhold/")) {
                let _ = docker_out(&["rmi", r]);
            }
        }
        // Mirrored backups are what is left if this was a mistake; they are moved aside, not removed.
        let backups = root.p("backup");
        if std::fs::read_dir(&backups).is_ok_and(|mut d| d.next().is_some()) {
            let name = root.0.file_name().map_or_else(|| "quayhold".into(), |n| n.to_string_lossy().into_owned());
            let kept = root.0.with_file_name(format!("{name}-backups-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()));
            std::fs::rename(&backups, &kept)?;
            println!("Mirrored backups were kept in {}.", kept.display());
        }
        std::fs::remove_dir_all(&root.0)?;
        println!("quayhold and all of its data were removed.");
    } else {
        println!("Containers removed. Settings, certificates and data are kept in {}; `qhctl repair` brings everything back.", root.0.display());
    }
    Ok(())
}
