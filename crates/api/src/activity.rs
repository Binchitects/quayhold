//! Which files are used most: network drive opens (from the SMB audit log) and web downloads.
use crate::quota::write_json;
use crate::App;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const KEEP: usize = 5000;

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct Use {
    pub network: u64,
    pub web: u64,
    pub last: i64,
}

pub type Files = HashMap<String, Use>;

pub fn load(app: &App) -> Files {
    std::fs::read(app.state.join("file-usage.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Adds opens `(path, over the web)`. The file list is bounded: the least used drop out.
pub fn record(app: &App, opens: &[(String, bool)]) {
    if opens.is_empty() {
        return;
    }
    let _guard = app.activity_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut files = load(app);
    let now = chrono::Utc::now().timestamp();
    for (path, web) in opens {
        let u = files.entry(path.clone()).or_default();
        if *web {
            u.web += 1;
        } else {
            u.network += 1;
        }
        u.last = now;
    }
    if files.len() > KEEP {
        let mut all: Vec<(String, Use)> = files.into_iter().collect();
        all.sort_by_key(|(_, u)| std::cmp::Reverse((u.network + u.web, u.last)));
        all.truncate(KEEP * 9 / 10);
        files = all.into_iter().collect();
    }
    let _ = write_json(&app.state.join("file-usage.json"), &files);
}

/// Follows a rename so a file keeps its history.
pub fn renamed(app: &App, from: &str, to: &str) {
    let _guard = app.activity_lock.lock().unwrap_or_else(|e| e.into_inner());
    let files = load(app);
    let inside = |p: &str| p == from || p.starts_with(&format!("{from}/"));
    if files.keys().any(|p| inside(p)) {
        let files: Files = files.into_iter().map(|(p, u)| if inside(&p) { (format!("{to}{}", &p[from.len()..]), u) } else { (p, u) }).collect();
        let _ = write_json(&app.state.join("file-usage.json"), &files);
    }
}
