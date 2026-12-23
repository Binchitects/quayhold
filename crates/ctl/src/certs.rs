//! The private CA and the server certificate.
use crate::env::{chmod, write_atomic, Root};
use anyhow::{ensure, Context, Result};
use rcgen::{BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
use std::net::IpAddr;
use x509_parser::pem::{parse_x509_pem, Pem};
use x509_parser::extensions::GeneralName;

pub fn create(root: &Root, domain: &str, ip: IpAddr) -> Result<()> {
    let dir = root.p("certs");
    std::fs::create_dir_all(&dir)?;
    chmod(&dir, 0o700)?;
    let now = time::OffsetDateTime::now_utc();

    let ca_key = KeyPair::generate()?;
    let mut ca = CertificateParams::new(Vec::<String>::new())?;
    ca.distinguished_name.push(DnType::CommonName, format!("{domain} private CA"));
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca.not_before = now - time::Duration::days(1);
    ca.not_after = now + time::Duration::days(3650);
    let expires = ca.not_after;
    let ca_cert = ca.self_signed(&ca_key)?;

    let (server_cert, server_key) = server_certificate(domain, ip, &ca_cert, &ca_key, expires)?;
    write_atomic(&root.p("certs/ca.crt"), ca_cert.pem().as_bytes(), 0o644)?;
    write_atomic(&root.p("certs/server.crt"), server_cert.as_bytes(), 0o644)?;
    write_atomic(&root.p("certs/ca.key"), ca_key.serialize_pem().as_bytes(), 0o600)?;
    write_atomic(&root.p("certs/server.key"), server_key.as_bytes(), 0o600)?;
    Ok(())
}

/// Returns the certificate and private key as PEM. It never outlives the CA.
fn server_certificate(domain: &str, ip: IpAddr, ca_cert: &Certificate, ca_key: &KeyPair, ca_expires: time::OffsetDateTime) -> Result<(String, String)> {
    let now = time::OffsetDateTime::now_utc();
    let key = KeyPair::generate()?;
    let names = vec![domain.to_string(), format!("*.{domain}"), "localhost".into(), ip.to_string()];
    let mut server = CertificateParams::new(names)?;
    server.distinguished_name.push(DnType::CommonName, format!("files.{domain}"));
    server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    server.use_authority_key_identifier_extension = true;
    server.not_before = now - time::Duration::days(1);
    // Some clients reject server certificates valid for longer than this.
    server.not_after = (now + time::Duration::days(825)).min(ca_expires);
    let cert = server.signed_by(&key, ca_cert, ca_key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Replaces the server certificate; the CA stays, so clients need no changes.
pub fn renew(root: &Root) -> Result<(String, IpAddr)> {
    let env = root.env()?;
    let domain = env.need("DOMAIN")?.to_string();
    let ip: IpAddr = env.need("LAN_IP")?.parse().context("LAN_IP in .env is not an IP address")?;

    let ca_pem = std::fs::read_to_string(root.p("certs/ca.crt")).context("read certs/ca.crt")?;
    let ca_key = KeyPair::from_pem(&std::fs::read_to_string(root.p("certs/ca.key")).context("read certs/ca.key")?)?;
    let ca = CertificateParams::from_ca_cert_pem(&ca_pem)?;
    let expires = ca.not_after;
    ensure!(expires > time::OffsetDateTime::now_utc(), "the CA expired on {}; see README.md", expires.date());
    // Rebuilds the issuer (same name and key) for signing; certs/ca.crt is left untouched.
    let ca_cert = ca.self_signed(&ca_key)?;
    let (cert, key) = server_certificate(&domain, ip, &ca_cert, &ca_key, expires)?;

    for f in ["certs/server.crt", "certs/server.key"] {
        let path = root.p(f);
        if path.exists() {
            std::fs::copy(&path, root.p(&format!("{f}.old"))).with_context(|| format!("back up {f}"))?;
        }
    }
    chmod(&root.p("certs/server.key.old"), 0o600).ok();
    write_atomic(&root.p("certs/server.key"), key.as_bytes(), 0o600)?;
    write_atomic(&root.p("certs/server.crt"), cert.as_bytes(), 0o644)?;
    Ok((domain, ip))
}

pub struct Info {
    pub server_expires: time::OffsetDateTime,
    pub ca_expires: time::OffsetDateTime,
    pub problems: Vec<String>,
}

fn parse(pem: &str) -> Result<(Pem, ())> {
    let (_, p) = parse_x509_pem(pem.as_bytes()).context("not a PEM certificate")?;
    Ok((p, ()))
}

/// Reads the certificates and reports anything wrong with them (not time-dependent beyond expiry).
pub fn inspect(root: &Root) -> Result<Info> {
    let env = root.env()?;
    let domain = env.need("DOMAIN")?.to_string();
    let ip: IpAddr = env.need("LAN_IP")?.parse().context("LAN_IP in .env is not an IP address")?;
    let ca_pem = std::fs::read_to_string(root.p("certs/ca.crt")).context("read certs/ca.crt")?;
    let server_pem = std::fs::read_to_string(root.p("certs/server.crt")).context("read certs/server.crt")?;
    let key_pem = std::fs::read_to_string(root.p("certs/server.key")).context("read certs/server.key")?;
    let (ca_p, _) = parse(&ca_pem)?;
    let (srv_p, _) = parse(&server_pem)?;
    let ca = ca_p.parse_x509()?;
    let srv = srv_p.parse_x509()?;
    let now = time::OffsetDateTime::now_utc();
    let mut problems = vec![];

    let server_expires = srv.validity().not_after.to_datetime();
    let ca_expires = ca.validity().not_after.to_datetime();
    if server_expires <= now {
        problems.push(format!("the server certificate expired on {}", server_expires.date()));
    }
    if ca_expires <= now {
        problems.push(format!("the CA expired on {}", ca_expires.date()));
    }
    if srv.verify_signature(Some(ca.public_key())).is_err() {
        problems.push("the server certificate was not issued by certs/ca.crt".into());
    }
    match KeyPair::from_pem(&key_pem) {
        Ok(k) if k.public_key_der() == srv.public_key().raw => {}
        _ => problems.push("certs/server.key does not match certs/server.crt".into()),
    }
    let mut has_ip = false;
    let mut has_domain = false;
    if let Ok(Some(san)) = srv.subject_alternative_name() {
        for n in &san.value.general_names {
            match n {
                GeneralName::DNSName(d) if *d == domain || *d == format!("*.{domain}") => has_domain = true,
                GeneralName::IPAddress(b) => {
                    let found = match (ip, b.len()) {
                        (IpAddr::V4(v4), 4) => v4.octets() == **b,
                        (IpAddr::V6(v6), 16) => v6.octets() == **b,
                        _ => false,
                    };
                    has_ip |= found;
                }
                _ => {}
            }
        }
    }
    if !has_domain || !has_ip {
        problems.push(format!("the server certificate does not cover {domain} and {ip} from .env"));
    }
    Ok(Info { server_expires, ca_expires, problems })
}

pub fn ca_present(root: &Root) -> bool {
    root.p("certs/ca.crt").exists() && root.p("certs/ca.key").exists()
}
