//! Background upkeep: keeps the disk equal to the access list, expires accounts and passwords,
//! and trims the audit history.
use crate::shares;
use crate::{App, Shared};
use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Renames are logged with absolute paths such as /data/homes/alice/proj.
fn data_path(abs: &str) -> Option<String> {
    let rel = abs.strip_prefix("/data/")?.trim_matches('/');
    let top = rel.split('/').next()?;
    (["homes", "groups", "shares"].contains(&top) && !rel.split('/').any(|p| p == ".." || p.contains("::TMPNAME"))).then(|| rel.to_string())
}

/// The user and file of an audit line that reads an existing file. Clients also open files just to
/// show their names and dates, so the access asked for must include reading the content.
fn opened(line: &str) -> Option<(String, String)> {
    let f: Vec<&str> = line.splitn(10, '|').collect();
    let [_, user, _, _, "create_file", "ok", access, "file", "open" | "open_if", path] = f.as_slice() else { return None };
    let access = u32::from_str_radix(access.trim_start_matches("0x"), 16).ok()?;
    let name = path.rsplit('/').next().unwrap_or("");
    let clutter = name.starts_with('.') || name.starts_with("~$") || ["desktop.ini", "thumbs.db"].contains(&name.to_lowercase().as_str()) || name.contains(':');
    // FILE_READ_DATA, GENERIC_ALL or GENERIC_READ.
    (access & 0x9000_0001 != 0 && !clutter).then(|| Some((user.to_string(), data_path(path)?)))?
}

/// Renames (old path, new path) and file opens recorded in the SMB audit log since `offset`.
fn new_events(app: &App, offset: &mut u64) -> (Vec<(String, String)>, Vec<(String, String)>, bool) {
    let path = app.state.join("smb-audit.log");
    let Ok(mut f) = std::fs::File::open(&path) else { return Default::default() };
    let len = f.metadata().map_or(0, |m| m.len());
    if len < *offset {
        *offset = 0;
    }
    if len == *offset || f.seek(SeekFrom::Start(*offset)).is_err() {
        return Default::default();
    }
    let mut buf = Vec::new();
    let _ = f.take(8 << 20).read_to_end(&mut buf);
    // Only whole lines are consumed; a partial last line is read again next time.
    let end = buf.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    *offset += end as u64;
    let text = String::from_utf8_lossy(&buf[..end]);
    let events: Vec<_> = text.lines().filter_map(crate::audit::parse_smb).filter(|e| e.ok).collect();
    let renames = events
        .iter()
        .filter(|e| e.action == "renameat")
        .filter_map(|e| {
            let (_, args) = e.detail.split_once(": ")?;
            let (from, to) = args.split_once('|')?;
            Some((data_path(from)?, data_path(to)?))
        })
        .collect();
    let opens = text.lines().filter_map(opened).collect();
    // Something deleted over SMB may have been shared; the check below drops what is gone.
    let deleted = events.iter().any(|e| e.action == "unlinkat");
    (renames, opens, deleted)
}

async fn sweep_accounts(app: &App) {
    let settings = app.settings();
    let Ok(users) = app.dir.users().await else { return };
    let now = chrono::Utc::now().timestamp();
    for u in users {
        // A lockout counted by LDAP must also stop SMB, and one counted by Samba must stop LDAP and the web.
        if settings.lockout_threshold > 0 && !u.disabled && !u.admin_lock {
            let ldap_locked = crate::api::directory::is_locked(&u, &settings);
            let smb_locked = u.flags.contains('L');
            if ldap_locked && !smb_locked {
                let _ = app.dir.set_samba_lock(&u, true).await;
            } else if smb_locked && !ldap_locked {
                if u.locked_at.is_some() {
                    // The LDAP lockout ran out; the mirrored Samba flag goes with it.
                    let _ = app.dir.set_samba_lock(&u, false).await;
                } else if app.dir.lock_ldap_now(&u).await.is_ok() {
                    app.audit("system", "account-locked", &format!("{} (locked by SMB sign-in failures)", u.uid));
                }
            }
        }
        if u.expires.is_some_and(|t| t <= now) && !u.disabled && !u.admin_lock {
            if app.dir.set_state(&u, false, u.expires).await.is_ok() {
                app.sessions.drop_user(&u.uid);
                shares::kick(app, &[u.uid.clone()]);
                app.audit("system", "account-expired", &u.uid);
            }
        } else if settings.max_age_days > 0 && !u.must_change && !u.never_expires && !u.cannot_change && u.password_set.is_some_and(|t| t + settings.max_age_days as i64 * 86400 <= now) {
            if app.dir.require_change(&u, true).await.is_ok() {
                shares::kick(app, &[u.uid.clone()]);
                app.audit("system", "password-expired", &u.uid);
            }
        }
    }
}

async fn run_reconcile(app: &App, who: &str) {
    match shares::reconcile(app).await {
        Ok(report) => {
            if !report.fixed.is_empty() || !report.pruned.is_empty() {
                let detail = format!("corrected: {}; dropped: {}", report.fixed.join(", "), report.pruned.join("; "));
                app.audit(who, "acl-reconcile", &detail);
            }
            *app.last_reconcile.lock().unwrap_or_else(|e| e.into_inner()) = Some(report);
        }
        Err(e) => {
            eprintln!("permission check failed: {}", e.1);
            let r = shares::Report { at: chrono::Utc::now().timestamp(), error: Some(e.1), ..Default::default() };
            *app.last_reconcile.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
        }
    }
}

pub async fn run(app: Shared) {
    while !app.ready.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let mut offset = std::fs::metadata(app.state.join("smb-audit.log")).map_or(0, |m| m.len());
    let mut dirty = true;
    let mut recent = std::collections::HashMap::new();
    let mut last_reconcile = Instant::now();
    let mut last_sweep = Instant::now() - Duration::from_secs(3600);
    let mut last_prune = Instant::now() - Duration::from_secs(7200);
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let (renames, opens, deleted) = new_events(&app, &mut offset);
        if deleted {
            dirty = true;
        }
        // One program reading a file in several steps counts once a minute.
        recent.retain(|_, t: &mut Instant| t.elapsed() < Duration::from_secs(60));
        let opens: Vec<(String, bool)> = opens
            .into_iter()
            .filter(|key| recent.insert(key.clone(), Instant::now()).is_none())
            .map(|(_, path)| (path, false))
            .collect();
        crate::activity::record(&app, &opens);
        if !renames.is_empty() {
            let guard = app.write_lock.lock().await;
            for (from, to) in &renames {
                crate::activity::renamed(&app, from, to);
                if let Err(e) = shares::renamed(&app, from, to) {
                    eprintln!("could not follow SMB rename {from} → {to}: {}", e.1);
                }
            }
            drop(guard);
            dirty = true;
        }
        let every = app.settings().reconcile_minutes as u64 * 60;
        if dirty || (every > 0 && last_reconcile.elapsed() >= Duration::from_secs(every)) {
            dirty = false;
            last_reconcile = Instant::now();
            run_reconcile(&app, "system").await;
            if let Err(e) = crate::links::prune(&app) {
                eprintln!("could not tidy links: {}", e.1);
            }
        }
        if shares::load(&app).is_ok_and(|l| l.iter().any(|s| s.expires.is_some_and(|t| t <= chrono::Utc::now().timestamp()))) {
            dirty = true;
        }
        if last_sweep.elapsed() >= Duration::from_secs(20) {
            last_sweep = Instant::now();
            sweep_accounts(&app).await;
            // Catches anything an interrupted change left behind.
            {
                let _guard = app.write_lock.lock().await;
                if let Err(e) = crate::autogroups::sync(&app).await {
                    eprintln!("automatic groups: {}", e.1);
                }
            }
        }
        if last_prune.elapsed() >= Duration::from_secs(3600) {
            last_prune = Instant::now();
            crate::audit::prune(&app, app.settings().audit_days);
        }
    }
}
