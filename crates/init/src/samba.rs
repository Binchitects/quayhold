use crate::env;
use anyhow::{ensure, Context, Result};
use std::io::{BufRead, BufReader, Write};
use std::net::ToSocketAddrs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Where Samba moves infected files; only root can look inside.
const QUARANTINE: &str = "/data/.quarantine";

/// Everything smb.conf depends on: environment plus the runtime files the web admin writes.
struct Conf {
    base: String,
    netbios: String,
    workgroup: String,
    antivirus: bool,
}


fn write_private(path: &str, content: &str) -> Result<()> {
    std::fs::write(path, content).with_context(|| format!("write {path}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn wait_for_ldap(host: &str) {
    loop {
        let up = format!("{host}:389").to_socket_addrs().ok().and_then(|mut a| a.next()).is_some_and(|a| {
            std::net::TcpStream::connect_timeout(&a, Duration::from_secs(2)).is_ok()
        });
        if up {
            return;
        }
        eprintln!("waiting for LDAP at {host}");
        std::thread::sleep(Duration::from_secs(2));
    }
}

pub fn run() -> Result<()> {
    let base = env("LDAP_BASE_DN")?;
    let password = env("LDAP_ADMIN_PASSWORD")?;
    let netbios = env("NETBIOS_NAME")?;
    let workgroup = env("WORKGROUP")?;
    let host = "ldap";

    let antivirus = std::env::var("ANTIVIRUS").is_ok_and(|v| v == "on");
    let conf = Conf { base: base.clone(), netbios, workgroup, antivirus };
    std::fs::write("/etc/samba/smb.conf", conf.render())?;

    write_private(
        "/etc/nslcd.conf",
        &format!(
            "uid nslcd\ngid nslcd\nuri ldap://{host}/\nbase {base}\nbinddn cn=admin,{base}\nbindpw {password}\n\
             cache dn2uid 1s 1s\nreconnect_invalidate passwd,group\n"
        ),
    )?;
    std::fs::write(
        "/etc/nsswitch.conf",
        "passwd: files ldap\ngroup: files ldap\nshadow: files\nhosts: files dns\n",
    )?;

    wait_for_ldap(host);

    std::fs::create_dir_all("/run/nslcd")?;
    ensure!(Command::new("chown").args(["nslcd:nslcd", "/run/nslcd"]).status()?.success(), "chown nslcd");
    let mut nslcd = Command::new("nslcd").arg("-n").spawn().context("start nslcd")?;

    for dir in ["/data", "/data/homes", "/data/groups", "/state"] {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    }

    // Named shares live here: reachable by everyone, listable by administrators only.
    std::fs::create_dir_all("/data/shares")?;
    std::fs::set_permissions("/data/shares", std::fs::Permissions::from_mode(0o711))?;
    let _ = Command::new("setfacl").args(["-m", "g:10001:r-x", "/data/shares"]).status();

    if antivirus {
        std::fs::create_dir_all(QUARANTINE)?;
        std::fs::set_permissions(QUARANTINE, std::fs::Permissions::from_mode(0o700))?;
        // Findings are dropped here by processes running as the person who saved the file.
        std::fs::create_dir_all(crate::infected::FOUND)?;
        std::fs::set_permissions(crate::infected::FOUND, std::fs::Permissions::from_mode(0o1733))?;
    }

    let mut pw = Command::new("smbpasswd")
        .args(["-s", "-W"])
        .stdin(Stdio::piped())
        .spawn()
        .context("smbpasswd -W")?;
    write!(pw.stdin.take().context("stdin")?, "{password}\n{password}\n")?;
    ensure!(pw.wait()?.success(), "storing the LDAP password in Samba failed");

    // Creates the sambaDomain entry in LDAP on first start.
    ensure!(Command::new("net").arg("getlocalsid").status()?.success(), "net getlocalsid failed");

    let mut smbd = Command::new("smbd")
        .args(["--foreground", "--no-process-group", "--debug-stdout"])
        // Refuses writes that would take a folder past its storage limit.
        .env("LD_PRELOAD", "/usr/local/lib/libqh_quota.so")
        .stdout(Stdio::piped())
        .spawn()
        .context("start smbd")?;
    let stdout = smbd.stdout.take().context("smbd stdout")?;
    std::thread::spawn(move || collect_log(stdout));
    std::thread::spawn(move || control_loop(conf));

    loop {
        if let Some(s) = smbd.try_wait()? {
            anyhow::bail!("smbd exited: {s}");
        }
        if let Some(s) = nslcd.try_wait()? {
            anyhow::bail!("nslcd exited: {s}");
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Echoes smbd output and copies full_audit records into /state/smb-audit.log.
fn collect_log(stdout: impl std::io::Read) {
    const PATH: &str = "/state/smb-audit.log";
    for line in BufReader::new(stdout).split(b'\n').map_while(Result::ok) {
        let line = String::from_utf8_lossy(&line);
        println!("{line}");
        // Connecting to IPC$ and opening a share's root directory happen on every connection; skip that noise.
        let noise = line.contains("|IPC_|") || line.contains("|create_file|ok|") && line.contains("|dir|open|") && line.matches('/').count() <= 3;
        if !line.starts_with('[') && line.matches('|').count() >= 4 && !noise {
            let stamp = utc_stamp();
            if std::fs::metadata(PATH).is_ok_and(|m| m.len() > 10 << 20) {
                for i in (1..10).rev() {
                    let _ = std::fs::rename(format!("{PATH}.{i}"), format!("{PATH}.{}", i + 1));
                }
                let _ = std::fs::rename(PATH, format!("{PATH}.1"));
            }
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(PATH) {
                let _ = writeln!(f, "{stamp}|{}", line.trim());
            }
        }
    }
}

/// "2026/12/17 10:00:00", UTC, without a date library.
fn utc_stamp() -> String {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}/{month:02}/{day:02} {:02}:{:02}:{:02}", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn text(v: &serde_json::Value, key: &str) -> String {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn number(v: &serde_json::Value, key: &str) -> u64 {
    v.get(key).and_then(|x| x.as_u64()).unwrap_or(0)
}

fn read_json(path: &str) -> serde_json::Value {
    std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(serde_json::Value::Null)
}

/// Values go into smb.conf, so only plain characters are accepted.
fn plain(s: &str, extra: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || " .-_:,/".contains(c) || extra.contains(c))
}

impl Conf {
    fn render(&self) -> String {
        let settings = read_json("/state/settings.json");
        let defs = read_json("/state/smb-shares.json");
        let min_protocol = match text(&settings, "smb_min_protocol").as_str() {
            p @ ("SMB3_00" | "SMB3_02" | "SMB3_11") => p.to_string(),
            _ => "SMB3_00".into(),
        };
        let encrypt = if text(&settings, "smb_encrypt") == "desired" { "desired" } else { "required" };
        let detailed = text(&settings, "smb_audit") == "detailed";
        let hosts = text(&settings, "smb_hosts_allow");
        let idle = number(&settings, "smb_idle_minutes");
        let (base, netbios, workgroup) = (&self.base, &self.netbios, &self.workgroup);

        let success = if detailed {
            "connect disconnect mkdirat unlinkat renameat create_file fchmod fchown fset_nt_acl linkat symlinkat ftruncate"
        } else {
            "connect disconnect mkdirat unlinkat renameat create_file"
        };
        let everyone = crate::EVERYONE;
        let objects = if self.antivirus { "full_audit virusfilter" } else { "full_audit" };
        let mut conf = format!(
            r#"[global]
  netbios name = {netbios}
  workgroup = {workgroup}
  server string = quayhold file server
  server role = standalone server
  security = user
  passdb backend = ldapsam:ldap://ldap
  ldap suffix = {base}
  ldap user suffix = ou=people
  ldap group suffix = ou=groups
  ldap admin dn = cn=admin,{base}
  ldap ssl = off
  ldap passwd sync = yes

  # Storage limits: clients see what is left, and sizes are checked before they are reserved.
  dfree command = /usr/local/bin/qh-dfree
  dfree cache time = 5
  strict allocate = yes

  server min protocol = {min_protocol}
  server smb encrypt = {encrypt}
  disable netbios = yes
  smb ports = 445
  map to guest = never
  restrict anonymous = 2
  deadtime = {idle}

  load printers = no
  printing = bsd
  printcap name = /dev/null
  disable spoolss = yes

  log level = 1
  vfs objects = {objects}
  full_audit:syslog = false
  full_audit:prefix = %u|%I|%S
  full_audit:success = {success}
  full_audit:failure = connect create_file mkdirat unlinkat renameat

  valid users = @{everyone}
  read only = no
  create mask = 0660
  force create mode = 0660
  directory mask = 0770
  force directory mode = 0770
  inherit acls = yes
  inherit permissions = yes
  inherit owner = yes
  hide unreadable = yes

  # Permissions come from the web admin's access list (POSIX ACLs) and nowhere else:
  # clients cannot rewrite ACLs or change modes through DOS attributes.
  nt acl support = no
  dos filemode = no
  unix extensions = no
  map archive = no
  map hidden = no
  map system = no
  map readonly = no
"#
        );
        if plain(&hosts, "") {
            conf.push_str(&format!("  hosts allow = {hosts}\n"));
        }
        if self.antivirus {
            // Files are scanned when a client has finished writing them; reading is not slowed down.
            conf.push_str(&format!(
                "  virusfilter:scanner = clamav\n  virusfilter:socket path = /run/qh-scan/clamd.sock\n\
                 \x20 virusfilter:scan on open = no\n  virusfilter:scan on close = yes\n  virusfilter:max file size = {}\n\
                 \x20 virusfilter:infected file action = quarantine\n  virusfilter:quarantine directory = {QUARANTINE}\n\
                 \x20 virusfilter:block access on error = no\n  virusfilter:infected file command = /usr/local/bin/qh-infected\n",
                500u64 << 20
            ));
        }
        conf.push_str(
            r#"
[home]
  comment = Personal folder
  path = /data/homes/%U

[users]
  comment = Folders shared with you
  path = /data/homes

[groups]
  comment = Group folders
  path = /data/groups
"#,
        );
        if settings.get("smb_admin_share").and_then(|v| v.as_bool()) == Some(true) {
            conf.push_str("\n[files$]\n  comment = All data\n  path = /data\n  browseable = no\n  valid users = @admins\n  admin users = @admins\n");
        }
        for d in defs.as_array().into_iter().flatten() {
            let name = text(d, "name");
            let valid = !name.is_empty()
                && name.len() <= 32
                && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_".contains(c))
                && !["home", "users", "groups", "global", "printers", "homes"].contains(&name.as_str());
            if !valid || d.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
                continue;
            }
            let comment = text(d, "comment");
            let comment = if plain(&comment, "") { comment } else { String::new() };
            // A share is its own folder under shares/ unless it points at an existing folder.
            let path = match text(d, "path") {
                p if p.is_empty() => format!("shares/{name}"),
                p => p,
            };
            let mut parts = path.split('/');
            let inside = matches!(parts.next(), Some("homes" | "groups" | "shares")) && parts.clone().next().is_some()
                && parts.all(|p| !p.is_empty() && p != "." && p != "..");
            if !inside || path.chars().any(|c| c.is_control() || c == '%') {
                continue;
            }
            conf.push_str(&format!("\n[{name}]\n  comment = {comment}\n  path = /data/{path}\n"));
            conf.push_str(&format!("  browseable = {}\n", if d.get("hidden").and_then(|v| v.as_bool()) == Some(true) { "no" } else { "yes" }));
            if d.get("read_only").and_then(|v| v.as_bool()) == Some(true) {
                conf.push_str("  read only = yes\n");
            }
            let hosts = text(d, "hosts_allow");
            if plain(&hosts, "") {
                conf.push_str(&format!("  hosts allow = {hosts}\n"));
            }
            let max = number(d, "max_connections");
            if max > 0 {
                conf.push_str(&format!("  max connections = {max}\n"));
            }
        }
        conf
    }
}

/// Ends the SMB sessions of the named users so that revoked access takes effect at once.
fn process_kicks() {
    const REQ: &str = "/state/smb-kick.req";
    const WORK: &str = "/state/smb-kick.work";
    if std::fs::rename(REQ, WORK).is_err() {
        return;
    }
    let text = std::fs::read_to_string(WORK).unwrap_or_default();
    let names: std::collections::HashSet<&str> =
        text.lines().map(str::trim).filter(|n| !n.is_empty() && n.len() <= 64 && !n.contains(['/', '\\', '\0'])).collect();
    if let Ok(out) = Command::new("smbstatus").arg("--json").output() {
        let status: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        for s in status.get("sessions").and_then(|s| s.as_object()).into_iter().flat_map(|m| m.values()) {
            let user = s.get("username").and_then(|u| u.as_str()).unwrap_or("");
            // smbstatus prints the pid as a string.
            let pid = s.get("server_id").and_then(|i| i.get("pid")).and_then(|p| p.as_u64().or_else(|| p.as_str()?.parse().ok()));
            if let (true, Some(pid)) = (names.contains(user) || names.contains("*"), pid) {
                println!("ending SMB session of {user} (pid {pid})");
                let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
            }
        }
    }
    let _ = std::fs::remove_file(WORK);
}

/// Bytes this container has received and sent, for the dashboard.
fn publish_traffic() {
    let (mut rx, mut tx) = (0u64, 0u64);
    for line in std::fs::read_to_string("/proc/net/dev").unwrap_or_default().lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else { continue };
        let f: Vec<u64> = rest.split_whitespace().filter_map(|v| v.parse().ok()).collect();
        if name.trim() != "lo" && f.len() >= 9 {
            rx += f[0];
            tx += f[8];
        }
    }
    if std::fs::write("/state/net-smb.tmp", format!("{{\"rx\":{rx},\"tx\":{tx}}}")).is_ok() {
        let _ = std::fs::rename("/state/net-smb.tmp", "/state/net-smb.json");
    }
}

/// Publishes smbstatus, applies configuration changes and ends sessions on request.
fn control_loop(conf: Conf) {
    let fingerprint = |c: &Conf| c.render();
    let mut current = fingerprint(&conf);
    let mut tick = 0u64;
    loop {
        std::thread::sleep(Duration::from_secs(2));
        tick += 1;
        process_kicks();
        // Asked for after a restore: the container starts again and reads the restored directory.
        if std::fs::remove_file("/state/smb-restart.req").is_ok() {
            println!("restarting after a restore");
            std::process::exit(0);
        }
        if tick % 5 == 0 {
            publish_traffic();
        }
        let next = fingerprint(&conf);
        if next != current {
            let ok = std::fs::write("/etc/samba/smb.conf.new", &next).is_ok()
                && Command::new("testparm").args(["-s", "/etc/samba/smb.conf.new"]).output().is_ok_and(|o| o.status.success());
            if ok && std::fs::rename("/etc/samba/smb.conf.new", "/etc/samba/smb.conf").is_ok() {
                let _ = Command::new("smbcontrol").args(["all", "reload-config"]).status();
                println!("smb.conf reloaded");
                current = next;
            } else {
                eprintln!("new Samba settings are invalid and were not applied");
                current = next;
            }
        }
        if tick % 3 == 0 {
            if let Ok(out) = Command::new("smbstatus").arg("--json").output() {
                if out.status.success() && std::fs::write("/state/smb-status.tmp", out.stdout).is_ok() {
                    let _ = std::fs::rename("/state/smb-status.tmp", "/state/smb-status.json");
                }
            }
        }
    }
}
