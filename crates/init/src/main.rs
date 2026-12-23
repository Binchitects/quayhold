//! Container entrypoint for the OpenLDAP and Samba services.
mod dfree;
mod ldap;
mod samba;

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
        _ => bail!("usage: qh-init <ldap|samba|dfree>"),
    }
}
