//! Day-to-day management: status, start/stop, logs and settings.
use crate::certs;
use crate::env::*;
use crate::setup;
use anyhow::{bail, ensure, Context, Result};
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};
use std::time::Duration;

fn sysctl_out(args: &[&str]) -> String {
    Command::new("systemctl").args(args).stderr(Stdio::null()).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

fn days_left(t: time::OffsetDateTime) -> i64 {
    (t - time::OffsetDateTime::now_utc()).whole_days()
}

pub fn status(root: &Root) -> Result<()> {
    let env = root.env()?;
    let version = setup::installed_version(root);
    let mut bad = 0;
    println!("quayhold {version}   {}   project {}", root.0.display(), root.project());

    match setup::service_installed(root) {
        Some(unit) => println!("Service     {unit}: {}, {} at boot", sysctl_out(&["is-active", &unit]), sysctl_out(&["is-enabled", &unit])),
        None => println!("Service     not managed by systemd (use `qhctl start|stop`)"),
    }

    println!("\nContainers");
    let want = setup::services(root)?;
    let st = setup::states(root)?;
    for w in &want {
        match st.iter().find(|(s, _, _)| s == w) {
            Some((_, state, status)) => {
                let healthy = state == "running" && !status.contains("Restarting");
                if !healthy {
                    bad += 1;
                }
                println!("  {} {w:<8} {status}", if healthy { "ok  " } else { "FAIL" });
            }
            None => {
                bad += 1;
                println!("  FAIL {w:<8} not created");
            }
        }
    }

    println!("\nEndpoints (address {})", env.get("BIND_IP").unwrap_or("all"));
    let host = env.get("DOMAIN").unwrap_or("quayhold.home.arpa");
    let https = env.get("HTTPS_PORT").unwrap_or("443");
    let bind = env.get("BIND_IP").filter(|b| !b.is_empty() && *b != "0.0.0.0").or(env.get("LAN_IP")).unwrap_or("127.0.0.1").to_string();
    for (name, key, default) in setup::PORTS {
        let port = env.get(key).unwrap_or(default);
        let up = format!("{bind}:{port}").parse::<SocketAddr>().ok().map(|a| std::net::TcpStream::connect_timeout(&a, Duration::from_secs(2)).is_ok());
        let tag = match (name, up) {
            ("DNS", _) => "    ",
            (_, Some(true)) => "ok  ",
            (_, _) => "FAIL",
        };
        if tag == "FAIL" {
            bad += 1;
        }
        println!("  {tag} {name:<13} {port}");
    }
    println!("  Web UI: https://{host}{}/", if https == "443" { String::new() } else { format!(":{https}") });

    println!("\nCertificates");
    match certs::inspect(root) {
        Ok(i) => {
            let line = |label: &str, t: time::OffsetDateTime| {
                let d = days_left(t);
                format!("  {label:<7} expires {} ({d} days){}", t.date(), if d < 30 { "  <-- renew soon: qhctl renew" } else { "" })
            };
            println!("{}", line("server", i.server_expires));
            println!("{}", line("CA", i.ca_expires));
            for p in i.problems {
                bad += 1;
                println!("  FAIL {p}");
            }
        }
        Err(e) => {
            bad += 1;
            println!("  FAIL {e:#}");
        }
    }
    println!();
    ensure!(bad == 0, "{bad} problem(s). Try `qhctl repair --check`, then `qhctl repair`.");
    println!("All good.");
    Ok(())
}

pub fn start(root: &Root) -> Result<()> {
    match setup::service_installed(root) {
        Some(unit) => ensure!(Command::new("systemctl").args(["start", &unit]).status()?.success(), "systemctl start {unit} failed"),
        None => service_start(root)?,
    }
    println!("Started.");
    Ok(())
}

pub fn stop(root: &Root) -> Result<()> {
    match setup::service_installed(root) {
        Some(unit) => ensure!(Command::new("systemctl").args(["stop", &unit]).status()?.success(), "systemctl stop {unit} failed"),
        None => service_stop(root)?,
    }
    println!("Stopped. Data is kept.");
    Ok(())
}

pub fn restart(root: &Root) -> Result<()> {
    stop(root)?;
    start(root)
}

/// What the boot service runs.
pub fn service_start(root: &Root) -> Result<()> {
    root.compose_ok(&["up", "-d", "--no-build", "--remove-orphans"])?;
    ensure!(setup::wait_running(root, Duration::from_secs(120))?, "the stack did not become healthy; run `qhctl status`");
    Ok(())
}

/// Stops containers but never removes them or their volumes.
pub fn service_stop(root: &Root) -> Result<()> {
    root.compose_ok(&["stop"])
}

pub fn logs(root: &Root, args: &[String]) -> Result<()> {
    let mut a: Vec<&str> = vec!["logs"];
    if !args.iter().any(|x| x == "--tail") {
        a.extend(["--tail", "100"]);
    }
    a.extend(args.iter().map(String::as_str));
    let _ = root.compose(&a)?;
    Ok(())
}

/// Settings that may be changed here, with their checks.
fn validate(key: &str, value: &str) -> Result<()> {
    match key {
        "HTTP_PORT" | "HTTPS_PORT" | "LDAPS_PORT" | "DOT_PORT" | "SMB_PORT" | "DNS_PORT" => {
            ensure!(value.parse::<u16>().is_ok_and(|p| p > 0), "{key} must be a port number (1-65535)")
        }
        "BIND_IP" | "LAN_IP" => {
            value.parse::<IpAddr>().with_context(|| format!("{key} must be an IP address"))?;
        }
        "DNS_FORWARDER" => ensure!(value.is_empty() || value.parse::<SocketAddr>().is_ok() || value.parse::<IpAddr>().is_ok(), "DNS_FORWARDER must be empty, an IP address, or ip:port"),
        "NETBIOS_NAME" | "WORKGROUP" => ensure!(
            !value.is_empty() && value.len() <= 15 && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "{key} must be 1-15 letters, digits or hyphens"
        ),
        "BACKUP_KEY" => ensure!(value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()), "BACKUP_KEY is the 64 hexadecimal digits shown by `qhctl backup-key`"),
        "ANTIVIRUS" => ensure!(["on", "off"].contains(&value), "ANTIVIRUS is on or off"),
        "BACKUP_DIR" => ensure!(value.is_empty() || (value.starts_with('/') && !value.contains(':') && std::path::Path::new(value).is_dir()), "BACKUP_DIR must be an existing folder given as a full path, or empty for the default"),
        "DOMAIN" => ensure!(setup::valid_domain(value), "DOMAIN is a domain name in small letters, for example office.home.arpa"),
        "LDAP_BASE_DN" => bail!("LDAP_BASE_DN cannot be changed after installation: every account lives under it"),
        "ADMIN_USER" | "ADMIN_PASSWORD" | "LDAP_ADMIN_PASSWORD" | "VERSION" | "COMPOSE_PROJECT_NAME" => bail!("{key} cannot be changed with `config set`"),
        _ => bail!("unknown setting {key}. Settings: DOMAIN HTTP_PORT HTTPS_PORT LDAPS_PORT DOT_PORT SMB_PORT DNS_PORT BIND_IP LAN_IP DNS_FORWARDER NETBIOS_NAME WORKGROUP BACKUP_DIR BACKUP_KEY ANTIVIRUS"),
    }
    Ok(())
}

pub fn config(root: &Root, args: &[String]) -> Result<()> {
    let mut env = root.env()?;
    let (sub, rest) = args.split_first().map(|(s, r)| (s.as_str(), r)).unwrap_or(("show", &[]));
    match sub {
        "show" => {
            for (k, v) in env.keys() {
                let secret = ["PASSWORD", "SECRET", "TOKEN"].iter().any(|w| k.contains(w));
                println!("{k}={}", if secret { "********" } else { v });
            }
            println!("\nChange with: qhctl config set KEY=VALUE [KEY=VALUE ...]");
            Ok(())
        }
        "set" => {
            let no_apply = rest.iter().any(|a| a == "--no-apply");
            let pairs: Vec<(&str, &str)> = rest.iter().filter(|a| *a != "--no-apply").map(|a| a.split_once('=').with_context(|| format!("expected KEY=VALUE, got {a}"))).collect::<Result<_>>()?;
            ensure!(!pairs.is_empty(), "usage: qhctl config set KEY=VALUE [KEY=VALUE ...]");
            for (k, v) in &pairs {
                validate(k, v)?;
            }
            let mut changed = vec![];
            for (k, v) in &pairs {
                if env.get(k) != Some(v) {
                    changed.push(*k);
                }
            }
            if changed.is_empty() {
                println!("Nothing to change.");
                return Ok(());
            }
            // Ports and the address must be free before the stack is told to use them.
            let old_bind = env.get("BIND_IP").unwrap_or("").to_string();
            let mut new = Env::parse(&env.keys().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("\n"))?;
            for (k, v) in &pairs {
                new.set(k, v);
            }
            let bind = new.get("BIND_IP").unwrap_or("").to_string();
            let mut wanted = vec![];
            for (name, key, d) in setup::PORTS {
                if changed.contains(&key) || (changed.contains(&"BIND_IP") && bind != old_bind) {
                    wanted.push((name, new.get(key).unwrap_or(d).parse::<u16>()?));
                }
            }
            if !wanted.is_empty() {
                setup::check_ports(&bind, &wanted)?;
            }
            for (k, v) in &pairs {
                env.set(k, v);
            }
            if changed.contains(&"ANTIVIRUS") {
                // The scanner is a compose profile, so that nothing of it runs while it is off.
                env.set("COMPOSE_PROFILES", if env.get("ANTIVIRUS") == Some("on") { "antivirus" } else { "" });
            }
            let backup = std::fs::read(root.p(".env"))?;
            write_atomic(&root.p(".env.before-config"), &backup, 0o600)?;
            env.save(root)?;
            println!("Updated: {}", changed.join(", "));
            if changed.contains(&"LAN_IP") {
                let (d, ip) = certs::renew(root)?;
                println!("Issued a new server certificate for {d} and {ip}. Update your DNS records and clients that use the old address.");
            }
            if changed.contains(&"DOMAIN") {
                let (d, ip) = certs::renew(root)?;
                println!("Issued a new server certificate for {d} and {ip}. The CA is the same, so clients need no new certificate.");
                println!("Still to do: point clients at the new name, and give apps that use sign-in the new addresses.");
                println!("LDAP programs keep using the base {}.", env.get("LDAP_BASE_DN").unwrap_or(""));
            }
            if no_apply {
                println!("Not applied. Run `qhctl restart` to apply.");
                return Ok(());
            }
            if changed.contains(&"ANTIVIRUS") && env.get("ANTIVIRUS") == Some("off") {
                root.compose_ok(&["--profile", "antivirus", "rm", "--stop", "--force", "scanner"])?;
            }
            root.compose_ok(&["up", "-d", "--no-build", "--remove-orphans", "--force-recreate"])?;
            ensure!(setup::wait_running(root, Duration::from_secs(120))?, "the stack did not become healthy; the previous settings are in .env.before-config");
            println!("Applied.");
            Ok(())
        }
        _ => bail!("usage: qhctl config [show] | qhctl config set KEY=VALUE ..."),
    }
}

pub fn antivirus(root: &Root, args: &[String]) -> Result<()> {
    let on = root.env()?.get("ANTIVIRUS") == Some("on");
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] | ["status"] => {
            if !on {
                println!("Virus scanning is off. Turn it on with: qhctl config set ANTIVIRUS=on");
                return Ok(());
            }
            let version = root.compose_out(&["exec", "-T", "scanner", "qh-init", "scanner-version"]).unwrap_or_default();
            match version.trim().split('/').collect::<Vec<_>>()[..] {
                [engine, signatures, date] => println!("Virus scanning is on: {engine}, signatures {signatures} from {date}."),
                [engine] if engine.starts_with("ClamAV") => println!("Virus scanning is on: {engine}."),
                _ => println!("Virus scanning is on but not ready, so uploads are refused. Without signatures, run: qhctl antivirus import <folder>"),
            }
            Ok(())
        }
        ["import", folder] => {
            ensure!(on, "turn virus scanning on first: qhctl config set ANTIVIRUS=on");
            let folder = std::fs::canonicalize(folder).with_context(|| format!("open {folder}"))?;
            ensure!(folder.is_dir(), "give the folder that holds main.cvd, daily.cvd and bytecode.cvd");
            root.compose_ok(&["exec", "-T", "scanner", "rm", "-rf", "/tmp/import"])?;
            root.compose_ok(&["exec", "-T", "scanner", "mkdir", "/tmp/import"])?;
            // Only the signature files: the folder may be a whole memory stick.
            let mut found = 0;
            for name in ["main.cvd", "daily.cvd", "bytecode.cvd"] {
                let file = folder.join(name);
                if file.is_file() {
                    root.compose_ok(&["cp", &file.display().to_string(), &format!("scanner:/tmp/import/{name}")])?;
                    found += 1;
                }
            }
            ensure!(found > 0, "no main.cvd, daily.cvd or bytecode.cvd in {}", folder.display());
            root.compose_ok(&["exec", "-T", "scanner", "qh-init", "scanner-import"])?;
            root.compose_ok(&["restart", "scanner"])?;
            println!("Loading the signatures takes a minute or two.");
            Ok(())
        }
        _ => bail!("usage: qhctl antivirus [status] | qhctl antivirus import <folder>"),
    }
}

pub fn renew(root: &Root, apply: bool) -> Result<()> {
    let (domain, ip) = certs::renew(root)?;
    println!("New server certificate for {domain} and {ip}. The previous one is kept as certs/server.*.old.");
    if apply && root.p("docker-compose.yml").exists() {
        root.compose_ok(&["up", "-d", "--no-build", "--force-recreate", "traefik"])?;
        println!("Traefik now serves the new certificate.");
    } else {
        println!("Load it with: qhctl restart");
    }
    Ok(())
}
