//! Runtime settings, kept in /state/settings.json. The Samba container reads the same file.
use crate::{App, Error, Res};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Settings {
    /// Shortest password accepted by the web interface.
    pub min_length: u32,
    /// Require three of: lower case, upper case, digit, symbol.
    pub complexity: bool,
    /// Days until a password must be changed; 0 means never.
    pub max_age_days: u32,
    /// Days before a user may change a password again; 0 means any time.
    pub min_age_days: u32,
    /// How many previous passwords a user may not reuse; 0 turns this off.
    pub history: u32,
    /// Failed sign-ins before an account locks; 0 turns lockout off.
    pub lockout_threshold: u32,
    /// Minutes an account stays locked; 0 means until an administrator unlocks it.
    pub lockout_minutes: u32,
    /// Minutes after which the count of failed sign-ins starts again.
    pub lockout_window: u32,
    pub session_hours: u32,
    /// Days of web audit history to keep.
    pub audit_days: u32,
    /// "basic" or "detailed" SMB auditing.
    pub smb_audit: String,
    pub smb_min_protocol: String,
    pub smb_encrypt: String,
    pub smb_hosts_allow: String,
    pub smb_idle_minutes: u32,
    /// Minutes between automatic checks that folder permissions match the access list; 0 disables.
    pub reconcile_minutes: u32,
    /// Offers the hidden \\server\files$ share of all data to administrators over SMB.
    pub smb_admin_share: bool,
    /// Whether people who are not administrators may share their folders.
    pub users_may_share: bool,
    /// How many folders each of them may have shared at once; 0 means any number.
    pub max_shares_per_user: u32,
    /// Whether files and folders may be opened by link without signing in.
    pub public_links: bool,
    /// The longest a link may last; 0 means it may never end.
    pub link_max_days: u32,
    /// Who must use two-step sign-in on the web: "optional", "admins" or "everyone".
    pub two_factor: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            min_length: 10,
            complexity: false,
            max_age_days: 0,
            min_age_days: 0,
            history: 0,
            lockout_threshold: 5,
            lockout_minutes: 5,
            lockout_window: 15,
            session_hours: 8,
            audit_days: 90,
            smb_audit: "basic".into(),
            smb_min_protocol: "SMB3_00".into(),
            smb_encrypt: "required".into(),
            smb_hosts_allow: String::new(),
            smb_idle_minutes: 0,
            reconcile_minutes: 30,
            smb_admin_share: false,
            users_may_share: true,
            max_shares_per_user: 0,
            public_links: true,
            link_max_days: 30,
            two_factor: "optional".into(),
        }
    }
}

impl Settings {
    /// A missing file means defaults. A damaged one also does, but loudly, and is never overwritten silently.
    pub fn load(state: &Path) -> Self {
        match std::fs::read_to_string(state.join("settings.json")) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
                eprintln!("settings.json is damaged ({e}); using defaults");
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self, state: &Path) -> Res<()> {
        let tmp = state.join("settings.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).map_err(anyhow::Error::from)?)?;
        std::fs::rename(tmp, state.join("settings.json"))?;
        Ok(())
    }
}

impl App {
    pub fn settings(&self) -> Settings {
        self.settings.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Checks a new password against the current policy.
pub fn check_password(s: &Settings, user: &str, p: &str) -> Res<()> {
    if (p.chars().count() as u32) < s.min_length || p.chars().any(char::is_control) {
        return Err(Error::bad(format!("Passwords need at least {} characters.", s.min_length)));
    }
    if s.complexity {
        if !user.is_empty() && p.to_lowercase().contains(&user.to_lowercase()) {
            return Err(Error::bad("The password must not contain the user name."));
        }
        let classes = [
            p.chars().any(|c| c.is_lowercase()),
            p.chars().any(|c| c.is_uppercase()),
            p.chars().any(|c| c.is_ascii_digit()),
            p.chars().any(|c| !c.is_alphanumeric()),
        ];
        if classes.iter().filter(|c| **c).count() < 3 {
            return Err(Error::bad("Use at least three of: lower case, upper case, digits and symbols."));
        }
    }
    Ok(())
}

impl Settings {
    pub fn requires_two_factor(&self, admin: bool) -> bool {
        self.two_factor == "everyone" || (admin && self.two_factor == "admins")
    }

    pub fn validate(&self) -> Res<()> {
        if !self.smb_hosts_allow.chars().all(|c| c.is_ascii_hexdigit() || ".:/, ".contains(c)) || self.smb_hosts_allow.len() > 200 {
            return Err(Error::bad("Allowed client addresses use digits, dots, colons, slashes, commas and spaces."));
        }
        let ok = ["basic", "detailed"].contains(&self.smb_audit.as_str())
            && ["SMB3_00", "SMB3_02", "SMB3_11"].contains(&self.smb_min_protocol.as_str())
            && ["required", "desired"].contains(&self.smb_encrypt.as_str())
            && ["optional", "admins", "everyone"].contains(&self.two_factor.as_str())
            && (6..=64).contains(&self.min_length)
            && (1..=168).contains(&self.session_hours)
            && (1..=3650).contains(&self.audit_days)
            && self.max_age_days <= 3650
            && self.min_age_days <= 998
            && (self.max_age_days == 0 || self.min_age_days < self.max_age_days)
            && self.history <= 24
            && self.max_shares_per_user <= 10_000
            && self.link_max_days <= 3650
            && self.lockout_threshold <= 100
            && self.lockout_minutes <= 10080
            && (1..=10080).contains(&self.lockout_window)
            && self.smb_idle_minutes <= 10080
            && self.reconcile_minutes <= 10080;
        if ok {
            Ok(())
        } else {
            Err(Error::bad("A setting is out of range."))
        }
    }
}

// ---------- password history ----------

fn history_file(app: &App) -> std::path::PathBuf {
    app.state.join("pwhistory.json")
}

fn load_history(app: &App) -> std::collections::BTreeMap<String, Vec<String>> {
    std::fs::read_to_string(history_file(app)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_history(app: &App, h: &std::collections::BTreeMap<String, Vec<String>>) {
    let tmp = app.state.join("pwhistory.tmp");
    let written = serde_json::to_vec(h).ok().is_some_and(|v| {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp).and_then(|mut f| f.write_all(&v)).is_ok()
    });
    if written {
        let _ = std::fs::rename(tmp, history_file(app));
    }
}

/// Keeps the salted hashes of a user's last passwords.
pub fn remember(app: &App, uid: &str, password: &str) {
    let keep = app.settings().history as usize;
    let mut h = load_history(app);
    if keep == 0 {
        if h.remove(uid).is_none() {
            return;
        }
    } else {
        let list = h.entry(uid.to_string()).or_default();
        list.insert(0, crate::directory::ssha(password));
        list.truncate(keep);
    }
    save_history(app, &h);
}

pub fn forget(app: &App, uid: &str) {
    let mut h = load_history(app);
    if h.remove(uid).is_some() {
        save_history(app, &h);
    }
}

pub fn reused(app: &App, uid: &str, password: &str) -> bool {
    let keep = app.settings().history as usize;
    load_history(app).get(uid).is_some_and(|l| l.iter().take(keep).any(|h| crate::directory::ssha_matches(h, password)))
}
