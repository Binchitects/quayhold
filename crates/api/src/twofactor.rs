//! A second sign-in step for the web app: time-based one-time codes (RFC 6238) with single-use
//! recovery codes. Network drives sign in with the password alone, as SMB has no place for a code.
use crate::App;
use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Mutex;

const FILE: &str = "twofactor.json";
const STEP: i64 = 30;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Serialize, Deserialize, Default, Clone)]
struct Entry {
    secret: String,
    /// SHA-256 of each unused recovery code.
    recovery: Vec<String>,
    /// The time step of the last accepted code, so one code cannot be used twice.
    last_step: i64,
    since: i64,
}

#[derive(Default)]
pub struct TwoFactor {
    lock: Mutex<()>,
    /// Secrets shown to a user who has not yet proved their app produces codes from it.
    pending: Mutex<BTreeMap<String, (String, i64)>>,
}

fn read(app: &App) -> Result<BTreeMap<String, Entry>> {
    match std::fs::read(app.state.join(FILE)) {
        Ok(b) => serde_json::from_slice(&b).context("the two-factor file is damaged"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e).context("read the two-factor file"),
    }
}

fn write(app: &App, all: &BTreeMap<String, Entry>) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = app.state.join(format!("{FILE}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(&serde_json::to_vec_pretty(all)?)?;
    f.sync_all()?;
    std::fs::rename(&tmp, app.state.join(FILE))?;
    Ok(())
}

fn base32(data: &[u8]) -> String {
    let (mut out, mut bits, mut acc) = (String::new(), 0u32, 0u32);
    for b in data {
        acc = (acc << 8) | *b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[(acc >> bits) as usize & 31] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[(acc << (5 - bits)) as usize & 31] as char);
    }
    out
}

fn unbase32(text: &str) -> Vec<u8> {
    let (mut out, mut bits, mut acc) = (Vec::new(), 0u32, 0u32);
    for c in text.bytes() {
        let Some(v) = ALPHABET.iter().position(|a| *a == c) else { continue };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

fn code_at(secret: &[u8], step: i64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("hmac takes any key length");
    mac.update(&(step as u64).to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0x0f) as usize;
    let v = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    format!("{:06}", v % 1_000_000)
}

/// The step a code belongs to, allowing one step of clock difference either way.
fn matching_step(secret: &str, code: &str, now: i64, after: i64) -> Option<i64> {
    let key = unbase32(secret);
    let current = now / STEP;
    (current - 1..=current + 1).filter(|s| *s > after).find(|s| code_at(&key, *s) == code)
}

fn digest(code: &str) -> String {
    Sha256::digest(code.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// A code as typed: spaces and hyphens do not matter.
fn tidy(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase()
}

pub struct Status {
    pub since: i64,
    pub recovery_left: usize,
}

impl TwoFactor {
    pub fn status(&self, app: &App, uid: &str) -> Result<Option<Status>> {
        Ok(read(app)?.get(uid).map(|e| Status { since: e.since, recovery_left: e.recovery.len() }))
    }

    pub fn enrolled(&self, app: &App) -> Result<Vec<String>> {
        Ok(read(app)?.into_keys().collect())
    }

    /// Checks a sign-in code or a recovery code; each works once.
    pub fn verify(&self, app: &App, uid: &str, code: &str) -> Result<bool> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = read(app)?;
        let Some(entry) = all.get_mut(uid) else { return Ok(false) };
        let code = tidy(code);
        if let Some(step) = matching_step(&entry.secret, &code, chrono::Utc::now().timestamp(), entry.last_step) {
            entry.last_step = step;
        } else {
            let hash = digest(&code);
            let Some(i) = entry.recovery.iter().position(|h| *h == hash) else { return Ok(false) };
            entry.recovery.remove(i);
        }
        write(app, &all)?;
        Ok(true)
    }

    /// A new secret for the user's authenticator app; nothing changes until `confirm`.
    pub fn start(&self, uid: &str) -> String {
        let mut bytes = [0u8; 20];
        rand::thread_rng().fill_bytes(&mut bytes);
        let secret = base32(&bytes);
        let now = chrono::Utc::now().timestamp();
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        pending.retain(|_, (_, t)| now - *t < 900);
        pending.insert(uid.to_string(), (secret.clone(), now));
        secret
    }

    /// Turns the second step on and returns the recovery codes, which are shown only now.
    pub fn confirm(&self, app: &App, uid: &str, code: &str) -> Result<Option<Vec<String>>> {
        let now = chrono::Utc::now().timestamp();
        let secret = self.pending.lock().unwrap_or_else(|e| e.into_inner()).get(uid).filter(|(_, t)| now - *t < 900).map(|(s, _)| s.clone());
        let Some(secret) = secret else { return Ok(None) };
        let Some(step) = matching_step(&secret, &tidy(code), now, 0) else { return Ok(None) };
        let codes: Vec<String> = (0..10)
            .map(|_| {
                let mut b = [0u8; 7];
                rand::thread_rng().fill_bytes(&mut b);
                base32(&b)[..10].to_string()
            })
            .collect();
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = read(app)?;
        all.insert(uid.to_string(), Entry { secret, recovery: codes.iter().map(|c| digest(c)).collect(), last_step: step, since: now });
        write(app, &all)?;
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).remove(uid);
        Ok(Some(codes.iter().map(|c| format!("{}-{}", &c[..5], &c[5..])).collect()))
    }

    pub fn remove(&self, app: &App, uid: &str) -> Result<bool> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut all = read(app)?;
        let was = all.remove(uid).is_some();
        if was {
            write(app, &all)?;
        }
        Ok(was)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6238_vectors() {
        let secret = base32(b"12345678901234567890");
        assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(unbase32(&secret), b"12345678901234567890");
        // The RFC lists eight digits; six-digit codes are their last six.
        for (time, code) in [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")] {
            assert_eq!(code_at(&unbase32(&secret), time / STEP), code);
        }
        assert_eq!(matching_step(&secret, "287082", 59, 0), Some(1));
        assert_eq!(matching_step(&secret, "287082", 59, 1), None, "a used code is refused");
    }
}
