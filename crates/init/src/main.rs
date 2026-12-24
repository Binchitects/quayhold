//! Container entrypoint for the OpenLDAP, Samba and virus scanner services.
mod dfree;
mod infected;
mod ldap;
mod samba;
mod scanner;

use anyhow::{bail, Context, Result};

pub fn env(name: &str) -> Result<String> {
    let v = std::env::var(name).with_context(|| format!("environment variable {name} is not set"))?;
    // Values end up in config files: a newline would inject extra directives.
    if v.is_empty() || v.contains(['\n', '\r', '"', '\\']) {
        bail!("environment variable {name} is empty or contains forbidden characters");
    }
    Ok(v)
}

/// The group every account belongs to.
const EVERYONE: &str = "everyone";

fn main() -> Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("ldap") => ldap::run(),
        Some("samba") => samba::run(),
        Some("dfree") => dfree::run(),
        Some("scanner") => scanner::run(),
        Some("infected") => infected::run(),
        Some("scanner-import") => scanner::import(),
        Some("scanner-version") => scanner::daemon_version(),
        _ => bail!("usage: qh-init <ldap|samba|dfree|scanner|scanner-import|scanner-version|infected>"),
    }
}
