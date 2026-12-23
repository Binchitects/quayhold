//! Encryption of everything written to the backup folder, which is the copy that leaves the
//! server's disk. Files are XChaCha20-Poly1305 streams under the installation's recovery key, and
//! content is named by a keyed hash, so the folder does not reveal which files are in it.
use anyhow::{anyhow, ensure, Context, Result};
use chacha20poly1305::aead::stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::XChaCha20Poly1305;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const MAGIC: &[u8; 4] = b"QHE1";
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
/// The stream construction takes the rest of XChaCha's 24 bytes for its counter and final flag.
const NONCE: usize = 19;

pub struct Sealer {
    key: [u8; 32],
}

/// Fills `buf` as far as the input goes.
fn fill(from: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match from.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

impl Sealer {
    pub fn new(hex: &str) -> Result<Sealer> {
        let hex = hex.trim();
        ensure!(hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()), "BACKUP_KEY must be 64 hexadecimal digits");
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)?;
        }
        Ok(Sealer { key })
    }

    /// Where content with this hash is kept in the backup folder.
    pub fn object(&self, sha: &str) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.key).expect("hmac takes any key length");
        mac.update(sha.as_bytes());
        let name: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
        format!("objects/{}/{name}", &name[..2])
    }

    fn seal(&self, mut from: impl Read, mut to: impl Write) -> Result<()> {
        let mut nonce = [0u8; NONCE];
        rand::thread_rng().fill_bytes(&mut nonce);
        to.write_all(MAGIC)?;
        to.write_all(&nonce)?;
        let mut stream = EncryptorBE32::from_aead(XChaCha20Poly1305::new(&self.key.into()), &nonce.into());
        let (mut buf, mut next) = (vec![0u8; CHUNK], vec![0u8; CHUNK]);
        let mut n = fill(&mut from, &mut buf)?;
        loop {
            // The last chunk is marked as such, so a shortened file does not open.
            let m = if n == CHUNK { fill(&mut from, &mut next)? } else { 0 };
            if m == 0 {
                to.write_all(&stream.encrypt_last(&buf[..n]).map_err(|_| anyhow!("encryption failed"))?)?;
                return Ok(());
            }
            to.write_all(&stream.encrypt_next(&buf[..n]).map_err(|_| anyhow!("encryption failed"))?)?;
            std::mem::swap(&mut buf, &mut next);
            n = m;
        }
    }

    fn open(&self, mut from: impl Read, mut to: impl Write) -> Result<()> {
        let damaged = || anyhow!("this file was not written with this recovery key, or it is damaged");
        let mut head = [0u8; 4 + NONCE];
        from.read_exact(&mut head).map_err(|_| damaged())?;
        ensure!(&head[..4] == MAGIC, "not an encrypted backup file");
        let nonce: [u8; NONCE] = head[4..].try_into()?;
        let mut stream = DecryptorBE32::from_aead(XChaCha20Poly1305::new(&self.key.into()), &nonce.into());
        let (mut buf, mut next) = (vec![0u8; CHUNK + TAG], vec![0u8; CHUNK + TAG]);
        let mut n = fill(&mut from, &mut buf)?;
        loop {
            let m = if n == CHUNK + TAG { fill(&mut from, &mut next)? } else { 0 };
            if m == 0 {
                to.write_all(&stream.decrypt_last(&buf[..n]).map_err(|_| damaged())?)?;
                return Ok(());
            }
            to.write_all(&stream.decrypt_next(&buf[..n]).map_err(|_| damaged())?)?;
            std::mem::swap(&mut buf, &mut next);
            n = m;
        }
    }

    /// Writes `to` as an encrypted copy of `from`, either complete or not at all.
    pub fn seal_file(&self, from: &Path, to: &Path) -> Result<()> {
        let input = std::fs::File::open(from).with_context(|| format!("open {}", from.display()))?;
        write_whole(to, |out| self.seal(input, out))
    }

    pub fn seal_bytes(&self, data: &[u8], to: &Path) -> Result<()> {
        write_whole(to, |out| self.seal(data, out))
    }

    /// Decrypts `from` into the existing or new file `to`.
    pub fn open_file(&self, from: &Path, to: &Path) -> Result<()> {
        let input = std::fs::File::open(from).with_context(|| format!("open {}", from.display()))?;
        let mut out = std::io::BufWriter::new(std::fs::File::create(to)?);
        self.open(input, &mut out)?;
        out.flush()?;
        Ok(())
    }

    pub fn open_bytes(&self, from: &Path) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.open(std::fs::File::open(from)?, &mut out)?;
        Ok(out)
    }
}

fn write_whole(to: &Path, write: impl FnOnce(&mut std::io::BufWriter<std::fs::File>) -> Result<()>) -> Result<()> {
    let part = to.with_extension("part");
    let _ = std::fs::remove_file(&part);
    let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&part)?;
    let mut out = std::io::BufWriter::new(file);
    write(&mut out)?;
    out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
    std::fs::rename(&part, to)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tampering() {
        let a = Sealer::new(&"11".repeat(32)).unwrap();
        let b = Sealer::new(&"22".repeat(32)).unwrap();
        for size in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut sealed = Vec::new();
            a.seal(&data[..], &mut sealed).unwrap();
            let mut back = Vec::new();
            a.open(&sealed[..], &mut back).unwrap();
            assert_eq!(back, data, "{size}");
            assert!(b.open(&sealed[..], Vec::new()).is_err(), "another key");
            assert!(a.open(&sealed[..sealed.len() - 1], Vec::new()).is_err(), "shortened");
            let mut bad = sealed.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(a.open(&bad[..], Vec::new()).is_err(), "altered");
        }
        assert_ne!(a.object("abc"), b.object("abc"));
        assert!(Sealer::new("short").is_err());
    }
}
