use crate::env;
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::RngCore;
use sha1::{Digest, Sha1};
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

const CONF: &str = "/etc/ldap/qh-slapd.conf";
const DB: &str = "/var/lib/ldap";

fn ssha(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let mut hash = Sha1::new().chain_update(password).chain_update(salt).finalize().to_vec();
    hash.extend_from_slice(&salt);
    format!("{{SSHA}}{}", B64.encode(hash))
}

pub fn run() -> Result<()> {
    let base = env("LDAP_BASE_DN")?;
    let password = env("LDAP_ADMIN_PASSWORD")?;
    let dc = base
        .split(',')
        .next()
        .and_then(|p| p.strip_prefix("dc="))
        .context("LDAP_BASE_DN must start with dc=")?;

    let conf = format!(
        r#"include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/nis.schema
include /etc/ldap/schema/inetorgperson.schema
include /etc/ldap/qh/samba.schema
modulepath /usr/lib/ldap
moduleload back_mdb
moduleload ppolicy
moduleload lastbind
pidfile /tmp/slapd.pid
sizelimit 10000

database mdb
maxsize 1073741824
suffix "{base}"
rootdn "cn=admin,{base}"
rootpw {hash}
directory {DB}
index objectClass,uid,uidNumber,gidNumber,memberUid,sambaSID,sambaDomainName eq
index cn,sn eq,sub
index pwdAccountLockedTime eq

overlay ppolicy
ppolicy_default "cn=default,ou=policies,{base}"
ppolicy_use_lockout

overlay lastbind
lastbind-precision 60

access to attrs=userPassword,sambaNTPassword,sambaLMPassword
  by anonymous auth
  by * none
access to attrs=pwdHistory,pwdFailureTime,pwdGraceUseTime
  by * none
access to *
  by users read
  by * none
"#,
        hash = ssha(&password)
    );
    std::fs::write(CONF, conf)?;
    ensure!(Command::new("chown").args(["root:openldap", CONF]).status()?.success(), "chown conf");
    ensure!(Command::new("chmod").args(["640", CONF]).status()?.success(), "chmod conf");

    if !std::path::Path::new(DB).join("data.mdb").exists() {
        let everyone = crate::EVERYONE;
        let ldif = format!(
            "dn: {base}\nobjectClass: dcObject\nobjectClass: organization\ndc: {dc}\no: {dc}\n\n\
             dn: ou=people,{base}\nobjectClass: organizationalUnit\nou: people\n\n\
             dn: ou=groups,{base}\nobjectClass: organizationalUnit\nou: groups\n\n\
             dn: cn={everyone},ou=groups,{base}\nobjectClass: posixGroup\ncn: {everyone}\ngidNumber: 10000\n\n\
             dn: cn=admins,ou=groups,{base}\nobjectClass: posixGroup\ncn: admins\ngidNumber: 10001\n"
        );
        let mut child = Command::new("slapadd")
            .args(["-f", CONF])
            .stdin(Stdio::piped())
            .spawn()?;
        child.stdin.take().context("slapadd stdin")?.write_all(ldif.as_bytes())?;
        ensure!(child.wait()?.success(), "slapadd failed");
    }
    ensure!(Command::new("chown").args(["-R", "openldap:openldap", DB]).status()?.success(), "chown db");

    let err = Command::new("slapd")
        .args(["-f", CONF, "-h", "ldap:///", "-u", "openldap", "-g", "openldap", "-d", "none"])
        .exec();
    Err(err).context("exec slapd")
}
