//! All LDAP access.
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ldap3::{dn_escape, ldap_escape, Ldap, LdapConnAsync, Mod, Scope, SearchEntry};
use md4::{Digest, Md4};
use rand::RngCore;
use std::collections::{BTreeMap, HashSet};

pub const USERS_GID: u32 = 10000;
pub const ADMIN_GROUP: &str = "admins";
pub const USERS_GROUP: &str = "everyone";

pub struct Directory {
    url: String,
    pub base: String,
    password: String,
}

#[derive(Clone, Default)]
pub struct User {
    pub dn: String,
    pub uid: String,
    pub name: String,
    pub uid_number: u32,
    pub disabled: bool,
    pub flags: String,
    pub never_expires: bool,
    pub cannot_change: bool,
    pub mail: String,
    pub phone: String,
    pub title: String,
    pub department: String,
    pub office: String,
    pub description: String,
    /// DN of the manager, if any.
    pub manager: String,
    /// Account expiry, Unix time.
    pub expires: Option<i64>,
    /// The password must be changed at the next sign-in.
    pub must_change: bool,
    /// Locked administratively (disabled or expired), as opposed to by failed sign-ins.
    pub admin_lock: bool,
    /// When the lockout from failed sign-ins began.
    pub locked_at: Option<i64>,
    pub failures: usize,
    pub last_login: Option<i64>,
    pub created: Option<i64>,
    pub password_set: Option<i64>,
}

#[derive(Clone)]
pub struct Group {
    pub dn: String,
    pub cn: String,
    pub gid: u32,
    pub members: Vec<String>,
    pub description: String,
}

/// Editable details of an account.
#[derive(Default, Clone)]
pub struct Profile {
    pub name: String,
    pub mail: String,
    pub phone: String,
    pub title: String,
    pub department: String,
    pub office: String,
    pub description: String,
    /// User name of the manager; empty for none.
    pub manager: String,
}

pub struct OuInfo {
    pub dn: String,
    pub name: String,
    pub description: String,
    pub users: usize,
}

/// Attributes that are never shown or exported.
pub const SECRET: &[&str] = &["userpassword", "sambantpassword", "sambalmpassword", "pwdhistory"];
const LOCK_SENTINEL: &str = "000001010000Z";
/// sambaPwdCanChange far in the future: the user may not change their own password.
const NEVER: i64 = 4_102_444_800;

fn first(e: &SearchEntry, key: &str) -> String {
    e.attrs.get(key).and_then(|v| v.first()).cloned().unwrap_or_default()
}

fn set<const N: usize>(values: [&str; N]) -> HashSet<String> {
    values.iter().map(|s| s.to_string()).collect()
}

fn nt_hash(password: &str) -> String {
    let utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    Md4::digest(utf16).iter().map(|b| format!("{b:02X}")).collect()
}

pub fn ssha_matches(stored: &str, password: &str) -> bool {
    let Some(raw) = stored.strip_prefix("{SSHA}").and_then(|s| B64.decode(s).ok()) else { return false };
    if raw.len() <= 20 {
        return false;
    }
    let hash = sha1::Sha1::new().chain_update(password).chain_update(&raw[20..]).finalize();
    hash.as_slice() == &raw[..20]
}

pub fn ssha(password: &str) -> String {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let mut hash = sha1::Sha1::new().chain_update(password).chain_update(salt).finalize().to_vec();
    hash.extend_from_slice(&salt);
    format!("{{SSHA}}{}", B64.encode(hash))
}

/// Names become Unix, Samba and path names, so keep them strict.
pub fn valid_name(name: &str) -> bool {
    const RESERVED: &[&str] = &[
        "root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy",
        "www-data", "backup", "list", "irc", "nobody", "nogroup", "nslcd", "messagebus", "openldap",
        "sshd", "users", "staff", "adm", "sudo", "tty", "disk", "shadow", "utmp", "sambashare", "home",
        "global", "printers", "homes",
    ];
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && name.len() <= 32
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "._-".contains(c))
        && !name.ends_with('.')
        && !RESERVED.contains(&name)
}

/// LDAP generalized time ("20261217101010Z", fraction optional) to Unix time.
pub fn ldap_time(s: &str) -> Option<i64> {
    let digits: String = s.chars().take(14).collect();
    chrono::NaiveDateTime::parse_from_str(&digits, "%Y%m%d%H%M%S").ok().map(|t| t.and_utc().timestamp())
}

fn user_from(e: SearchEntry) -> Option<User> {
    let lock = first(&e, "pwdAccountLockedTime");
    let flags = first(&e, "sambaAcctFlags");
    Some(User {
        uid: first(&e, "uid"),
        name: first(&e, "cn"),
        uid_number: first(&e, "uidNumber").parse().ok()?,
        disabled: flags.contains('D'),
        never_expires: flags.contains('X'),
        cannot_change: first(&e, "sambaPwdCanChange").parse::<i64>().is_ok_and(|t| t >= NEVER),
        mail: first(&e, "mail"),
        phone: first(&e, "telephoneNumber"),
        title: first(&e, "title"),
        department: first(&e, "departmentNumber"),
        office: first(&e, "physicalDeliveryOfficeName"),
        description: first(&e, "description"),
        manager: first(&e, "manager"),
        expires: first(&e, "sambaKickoffTime").parse().ok().filter(|t: &i64| *t > 0 && *t < 2_000_000_000),
        must_change: first(&e, "pwdReset").eq_ignore_ascii_case("TRUE"),
        admin_lock: lock == LOCK_SENTINEL,
        locked_at: if lock.is_empty() || lock == LOCK_SENTINEL { None } else { ldap_time(&lock) },
        failures: e.attrs.get("pwdFailureTime").map_or(0, |v| v.len()),
        last_login: ldap_time(&first(&e, "authTimestamp")),
        created: ldap_time(&first(&e, "createTimestamp")),
        password_set: first(&e, "sambaPwdLastSet").parse().ok().filter(|t: &i64| *t > 0),
        flags,
        dn: e.dn,
    })
}

const USER_ATTRS: &[&str] = &[
    "uid", "cn", "uidNumber", "sambaAcctFlags", "mail", "telephoneNumber", "title", "departmentNumber",
    "physicalDeliveryOfficeName", "description", "manager", "sambaKickoffTime", "pwdReset", "pwdAccountLockedTime",
    "pwdFailureTime", "authTimestamp", "createTimestamp", "sambaPwdLastSet", "sambaPwdCanChange",
];

fn opt(v: &str) -> HashSet<String> {
    let v = v.trim();
    if v.is_empty() { HashSet::new() } else { HashSet::from([v.to_string()]) }
}

impl Directory {
    pub fn new(url: String, base: String, password: String) -> Self {
        Self { url, base, password }
    }

    async fn connect(&self) -> Result<Ldap> {
        let (conn, ldap) = LdapConnAsync::new(&self.url).await?;
        tokio::spawn(async move {
            let _ = conn.drive().await;
        });
        Ok(ldap)
    }

    async fn admin(&self) -> Result<Ldap> {
        let mut ldap = self.connect().await?;
        ldap.simple_bind(&format!("cn=admin,{}", self.base), &self.password).await?.success()?;
        Ok(ldap)
    }

    async fn search(&self, base: &str, filter: &str, attrs: &[&str]) -> Result<Vec<SearchEntry>> {
        let mut ldap = self.admin().await?;
        let (rs, _) = ldap.search(base, Scope::Subtree, filter, attrs.to_vec()).await?.success()?;
        Ok(rs.into_iter().map(SearchEntry::construct).collect())
    }

    pub fn people(&self) -> String {
        format!("ou=people,{}", self.base)
    }

    async fn find_users(&self, filter: &str) -> Result<Vec<User>> {
        let mut users: Vec<User> =
            self.search(&self.people(), filter, USER_ATTRS).await?.into_iter().filter_map(user_from).collect();
        users.sort_by(|a, b| a.uid.cmp(&b.uid));
        Ok(users)
    }

    pub async fn users(&self) -> Result<Vec<User>> {
        self.find_users("(objectClass=posixAccount)").await
    }

    pub async fn user(&self, uid: &str) -> Result<Option<User>> {
        let filter = format!("(&(objectClass=posixAccount)(uid={}))", ldap_escape(uid));
        Ok(self.find_users(&filter).await?.into_iter().next())
    }

    pub async fn authenticate(&self, uid: &str, password: &str) -> Result<Option<User>> {
        // An empty password would be an anonymous bind, which "succeeds".
        if password.is_empty() || !valid_name(uid) {
            return Ok(None);
        }
        let Some(user) = self.user(uid).await? else { return Ok(None) };
        if user.disabled || user.admin_lock || user.expires.is_some_and(|t| t <= chrono::Utc::now().timestamp()) {
            return Ok(None);
        }
        let mut ldap = self.connect().await?;
        let ok = ldap.simple_bind(&user.dn, password).await?.rc == 0;
        Ok(ok.then_some(user))
    }

    pub async fn groups(&self) -> Result<Vec<Group>> {
        let base = format!("ou=groups,{}", self.base);
        let mut groups: Vec<Group> = self
            .search(&base, "(objectClass=posixGroup)", &["cn", "gidNumber", "memberUid", "description"])
            .await?
            .into_iter()
            .filter_map(|e| {
                Some(Group {
                    cn: first(&e, "cn"),
                    gid: first(&e, "gidNumber").parse().ok()?,
                    members: e.attrs.get("memberUid").cloned().unwrap_or_default(),
                    description: first(&e, "description"),
                    dn: e.dn,
                })
            })
            .collect();
        groups.sort_by(|a, b| a.cn.cmp(&b.cn));
        Ok(groups)
    }

    pub async fn group(&self, cn: &str) -> Result<Option<Group>> {
        Ok(self.groups().await?.into_iter().find(|g| g.cn == cn))
    }

    /// The Samba domain SID; present once the Samba container has started.
    async fn sid(&self) -> Result<String> {
        self.search(&self.base, "(objectClass=sambaDomain)", &["sambaSID"])
            .await?
            .first()
            .map(|e| first(e, "sambaSID"))
            .context("Samba has not registered its domain in LDAP yet")
    }

    pub async fn add_user(&self, uid: &str, name: &str, password: &str, ou: &str, id: u32) -> Result<()> {
        let sid = format!("{}-{}", self.sid().await?, 2 * id + 1000);
        let dn = format!("uid={},{ou}", dn_escape(uid));
        let now = chrono::Utc::now().timestamp().to_string();
        let id_s = id.to_string();
        let gid = USERS_GID.to_string();
        let home = format!("/data/homes/{uid}");
        let attrs: Vec<(String, HashSet<String>)> = vec![
            ("objectClass".into(), set(["inetOrgPerson", "posixAccount", "sambaSamAccount"])),
            ("uid".into(), set([uid])),
            ("cn".into(), set([name])),
            ("sn".into(), set([name])),
            ("uidNumber".into(), set([&id_s])),
            ("gidNumber".into(), set([&gid])),
            ("homeDirectory".into(), set([&home])),
            ("loginShell".into(), set(["/usr/sbin/nologin"])),
            ("userPassword".into(), set([&ssha(password)])),
            ("sambaSID".into(), set([&sid])),
            ("sambaNTPassword".into(), set([&nt_hash(password)])),
            ("sambaAcctFlags".into(), set(["[U          ]"])),
            ("sambaPwdLastSet".into(), set([&now])),
        ];
        self.admin().await?.add(&dn, attrs).await?.success().map_err(|e| anyhow!("add user: {e}"))?;
        Ok(())
    }

    async fn modify(&self, dn: &str, mods: Vec<Mod<String>>) -> Result<()> {
        // The relax-rules control lets the directory manager write operational attributes
        // such as pwdAccountLockedTime and pwdFailureTime, which ppolicy otherwise owns.
        self.admin().await?.with_controls(ldap3::controls::RelaxRules).modify(dn, mods).await?.success()?;
        Ok(())
    }

    /// Sets a password everywhere it matters: LDAP bind, SMB and the expiry bookkeeping.
    /// `force_change` makes the user choose a new one at the next sign-in; Samba treats a
    /// password-last-set time of zero as "must change", and ppolicy's pwdReset marks it for LDAP.
    pub async fn set_password(&self, user: &User, password: &str, force_change: bool) -> Result<()> {
        let now = chrono::Utc::now().timestamp();
        let last = if force_change { 0 } else { now };
        self.modify(
            &user.dn,
            vec![
                Mod::Replace("userPassword".into(), set([&ssha(password)])),
                Mod::Replace("sambaNTPassword".into(), set([&nt_hash(password)])),
                Mod::Replace("sambaPwdLastSet".into(), set([&last.to_string()])),
                Mod::Replace("pwdReset".into(), if force_change { set(["TRUE"]) } else { HashSet::new() }),
                Mod::Replace("pwdFailureTime".into(), HashSet::new()),
            ],
        )
        .await
    }

    /// The one place account state is written, so LDAP, SMB and the web always agree:
    /// disabled or expired accounts are locked in LDAP (ppolicy) and flagged for Samba.
    pub async fn set_state(&self, user: &User, disabled: bool, expires: Option<i64>) -> Result<()> {
        let expired = expires.is_some_and(|t| t <= chrono::Utc::now().timestamp());
        let mut flags: Vec<char> = user.flags.trim_matches(['[', ']']).chars().filter(|c| c.is_ascii_uppercase()).collect();
        flags.retain(|c| *c != 'D');
        if disabled {
            flags.push('D');
        }
        let flags = format!("[{:<11}]", flags.into_iter().collect::<String>());
        let mut mods = vec![
            Mod::Replace("sambaAcctFlags".into(), set([&flags])),
            Mod::Replace("sambaKickoffTime".into(), opt(&expires.map(|t| t.to_string()).unwrap_or_default())),
        ];
        if disabled || expired {
            mods.push(Mod::Replace("pwdAccountLockedTime".into(), set([LOCK_SENTINEL])));
        } else if user.admin_lock {
            mods.push(Mod::Replace("pwdAccountLockedTime".into(), HashSet::new()));
        }
        self.modify(&user.dn, mods).await
    }

    /// Mirrors a lockout between LDAP (ppolicy) and Samba, which each count failures on their own.
    pub async fn set_samba_lock(&self, user: &User, locked: bool) -> Result<()> {
        let mut flags: Vec<char> = user.flags.trim_matches(['[', ']']).chars().filter(|c| c.is_ascii_uppercase() && *c != 'L').collect();
        if locked {
            flags.push('L');
        }
        let flags = format!("[{:<11}]", flags.into_iter().collect::<String>());
        self.modify(&user.dn, vec![Mod::Replace("sambaAcctFlags".into(), set([&flags]))]).await
    }

    pub async fn lock_ldap_now(&self, user: &User) -> Result<()> {
        let now = chrono::Utc::now().format("%Y%m%d%H%M%SZ").to_string();
        self.modify(&user.dn, vec![Mod::Replace("pwdAccountLockedTime".into(), set([&now]))]).await
    }

    /// The "password never expires" and "cannot change password" account options.
    pub async fn set_options(&self, user: &User, never_expires: bool, cannot_change: bool) -> Result<()> {
        let mut flags: Vec<char> = user.flags.trim_matches(['[', ']']).chars().filter(|c| c.is_ascii_uppercase() && *c != 'X').collect();
        if never_expires {
            flags.push('X');
        }
        let flags = format!("[{:<11}]", flags.into_iter().collect::<String>());
        let can = if cannot_change { set([&NEVER.to_string()]) } else { HashSet::new() };
        self.modify(&user.dn, vec![Mod::Replace("sambaAcctFlags".into(), set([&flags])), Mod::Replace("sambaPwdCanChange".into(), can)]).await
    }

    /// Clears a lockout caused by failed sign-ins.
    pub async fn unlock(&self, user: &User) -> Result<()> {
        let flags: String = user.flags.trim_matches(['[', ']']).chars().filter(|c| c.is_ascii_uppercase() && *c != 'L').collect();
        let mut mods = vec![
            Mod::Replace("pwdFailureTime".into(), HashSet::new()),
            Mod::Replace("sambaAcctFlags".into(), set([&format!("[{flags:<11}]")])),
            Mod::Replace("sambaBadPasswordCount".into(), set(["0"])),
        ];
        if !user.admin_lock {
            mods.push(Mod::Replace("pwdAccountLockedTime".into(), HashSet::new()));
        }
        self.modify(&user.dn, mods).await
    }

    pub async fn require_change(&self, user: &User, required: bool) -> Result<()> {
        let last = if required { 0 } else { chrono::Utc::now().timestamp() };
        self.modify(
            &user.dn,
            vec![
                Mod::Replace("pwdReset".into(), if required { set(["TRUE"]) } else { HashSet::new() }),
                Mod::Replace("sambaPwdLastSet".into(), set([&last.to_string()])),
            ],
        )
        .await
    }

    pub async fn update_profile(&self, user: &User, p: &Profile) -> Result<()> {
        let manager = if p.manager.is_empty() {
            String::new()
        } else {
            self.user(&p.manager).await?.map(|m| m.dn).context("unknown manager")?
        };
        self.modify(
            &user.dn,
            vec![
                Mod::Replace("cn".into(), opt(&p.name)),
                Mod::Replace("sn".into(), opt(&p.name)),
                Mod::Replace("displayName".into(), opt(&p.name)),
                Mod::Replace("mail".into(), opt(&p.mail)),
                Mod::Replace("telephoneNumber".into(), opt(&p.phone)),
                Mod::Replace("title".into(), opt(&p.title)),
                Mod::Replace("departmentNumber".into(), opt(&p.department)),
                Mod::Replace("physicalDeliveryOfficeName".into(), opt(&p.office)),
                Mod::Replace("description".into(), opt(&p.description)),
                Mod::Replace("manager".into(), opt(&manager)),
            ],
        )
        .await
    }

    /// Moves an account to another OU. Group membership is by user name, so it is unaffected.
    pub async fn move_user(&self, user: &User, ou: &str) -> Result<()> {
        let rdn = format!("uid={}", dn_escape(&user.uid));
        self.admin().await?.modifydn(&user.dn, &rdn, true, Some(ou)).await?.success()?;
        Ok(())
    }

    pub async fn set_group_description(&self, group: &Group, text: &str) -> Result<()> {
        self.modify(&group.dn, vec![Mod::Replace("description".into(), opt(text))]).await
    }

    pub async fn set_ou_description(&self, dn: &str, text: &str) -> Result<()> {
        self.modify(dn, vec![Mod::Replace("description".into(), opt(text))]).await
    }

    /// Creates the password policy entry if needed and writes the settings into LDAP (ppolicy)
    /// and into Samba's domain policy, so all three ways of signing in follow the same rules.
    pub async fn apply_policy(&self, s: &crate::settings::Settings) -> Result<()> {
        let mut ldap = self.admin().await?;
        let ou = format!("ou=policies,{}", self.base);
        let _ = ldap
            .add(&ou, vec![("objectClass".to_string(), set(["organizationalUnit"])), ("ou".to_string(), set(["policies"]))])
            .await?;
        let dn = format!("cn=default,{ou}");
        let _ = ldap
            .add(
                &dn,
                vec![
                    ("objectClass".to_string(), set(["device", "pwdPolicy"])),
                    ("cn".to_string(), set(["default"])),
                    ("pwdAttribute".to_string(), set(["userPassword"])),
                ],
            )
            .await?;
        let n = |v: u32| set([&v.to_string()]);
        let window = (s.lockout_window * 60).to_string();
        ldap.modify(
            &dn,
            vec![
                Mod::Replace("pwdLockout".to_string(), set([if s.lockout_threshold > 0 { "TRUE" } else { "FALSE" }])),
                Mod::Replace("pwdMaxFailure".to_string(), n(s.lockout_threshold.max(1))),
                Mod::Replace("pwdLockoutDuration".to_string(), n(s.lockout_minutes * 60)),
                Mod::Replace("pwdFailureCountInterval".to_string(), set([&window])),
                Mod::Replace("pwdMinLength".to_string(), n(s.min_length)),
                // With pwdReset set, a bound session may do nothing but change its password.
                Mod::Replace("pwdMustChange".to_string(), set(["TRUE"])),
                Mod::Replace("pwdAllowUserChange".to_string(), set(["TRUE"])),
            ],
        )
        .await?
        .success()
        .context("password policy")?;
        if let Ok((rs, _)) = ldap.search(&self.base, Scope::Subtree, "(objectClass=sambaDomain)", vec!["sambaSID"]).await?.success() {
            if let Some(domain) = rs.into_iter().next().map(|e| SearchEntry::construct(e).dn) {
                let minutes = if s.lockout_minutes == 0 { "-1".to_string() } else { s.lockout_minutes.to_string() };
                ldap.modify(
                    &domain,
                    vec![
                        Mod::Replace("sambaLockoutThreshold".to_string(), n(s.lockout_threshold)),
                        Mod::Replace("sambaLockoutDuration".to_string(), set([&minutes])),
                        Mod::Replace("sambaLockoutObservationWindow".to_string(), n(s.lockout_window)),
                        Mod::Replace("sambaMinPwdLength".to_string(), n(s.min_length)),
                        Mod::Replace("sambaMaxPwdAge".to_string(), set([&if s.max_age_days == 0 { "-1".to_string() } else { (s.max_age_days as u64 * 86400).to_string() }])),
                    ],
                )
                .await?
                .success()
                .context("samba domain policy")?;
            }
        }
        Ok(())
    }

    // ----- directory browsing -----

    pub fn contains(&self, dn: &str) -> bool {
        let (dn, base) = (dn.to_lowercase(), self.base.to_lowercase());
        dn == base || dn.ends_with(&format!(",{base}"))
    }

    pub async fn children(&self, dn: &str) -> Result<Vec<SearchEntry>> {
        let mut ldap = self.admin().await?;
        let (rs, _) = ldap.search(dn, Scope::OneLevel, "(objectClass=*)", vec!["objectClass", "cn", "ou", "uid", "dc"]).await?.success()?;
        let mut v: Vec<SearchEntry> = rs.into_iter().map(SearchEntry::construct).collect();
        v.sort_by(|a, b| a.dn.to_lowercase().cmp(&b.dn.to_lowercase()));
        Ok(v)
    }

    pub async fn entry(&self, dn: &str) -> Result<Option<SearchEntry>> {
        let mut ldap = self.admin().await?;
        let (rs, _) = ldap.search(dn, Scope::Base, "(objectClass=*)", vec!["*", "+"]).await?.success()?;
        Ok(rs.into_iter().next().map(SearchEntry::construct))
    }

    pub async fn subtree(&self, dn: &str) -> Result<Vec<SearchEntry>> {
        let mut ldap = self.admin().await?;
        let (rs, _) = ldap.search(dn, Scope::Subtree, "(objectClass=*)", vec!["*"]).await?.success()?;
        Ok(rs.into_iter().map(SearchEntry::construct).collect())
    }

    /// Every entry below the base with all that is needed to create it again, password hashes
    /// included. The result is a secret.
    pub async fn export(&self) -> Result<Vec<BTreeMap<String, Vec<Vec<u8>>>>> {
        let mut ldap = self.admin().await?;
        let (rs, _) = ldap.search(&self.base, Scope::Subtree, "(objectClass=*)", vec!["*", "pwdAccountLockedTime", "pwdReset"]).await?.success()?;
        Ok(rs
            .into_iter()
            .map(SearchEntry::construct)
            .filter(|e| !e.dn.eq_ignore_ascii_case(&self.base))
            .map(|e| {
                let mut entry: BTreeMap<String, Vec<Vec<u8>>> = e.attrs.into_iter().map(|(k, v)| (k, v.into_iter().map(String::into_bytes).collect())).collect();
                entry.extend(e.bin_attrs);
                entry.insert("dn".into(), vec![e.dn.into_bytes()]);
                entry
            })
            .collect())
    }

    /// Replaces everything below the base with an export. When that fails half way, what was
    /// there before is put back.
    pub async fn import_all(&self, entries: Vec<BTreeMap<String, Vec<Vec<u8>>>>) -> Result<()> {
        // Refuse an export without accounts before anything is removed.
        if !entries.iter().any(|e| e.contains_key("userPassword")) {
            bail!("the backup holds no accounts");
        }
        let before = self.export().await?;
        if let Err(e) = self.replace(entries).await {
            self.replace(before).await.context("the directory could not be put back either")?;
            return Err(e.context("nothing was changed"));
        }
        Ok(())
    }

    async fn replace(&self, entries: Vec<BTreeMap<String, Vec<Vec<u8>>>>) -> Result<()> {
        let dn_of = |e: &BTreeMap<String, Vec<Vec<u8>>>| e.get("dn").and_then(|v| v.first()).map(|v| String::from_utf8_lossy(v).into_owned());
        let depth = |dn: &str| dn.split(',').count();
        let mut wanted: Vec<(String, BTreeMap<String, Vec<Vec<u8>>>)> = entries.into_iter().filter_map(|e| Some((dn_of(&e)?, e))).filter(|(dn, _)| self.contains(dn)).collect();
        wanted.sort_by_key(|(dn, _)| depth(dn));
        let mut ldap = self.admin().await?;
        let (rs, _) = ldap.search(&self.base, Scope::Subtree, "(objectClass=*)", vec!["1.1"]).await?.success()?;
        let mut old: Vec<String> = rs.into_iter().map(|e| SearchEntry::construct(e).dn).filter(|dn| !dn.eq_ignore_ascii_case(&self.base)).collect();
        old.sort_by_key(|dn| std::cmp::Reverse(depth(dn)));
        for dn in old {
            ldap.delete(&dn).await?.success().with_context(|| format!("remove {dn}"))?;
        }
        for (dn, mut entry) in wanted {
            entry.remove("dn");
            let attrs: Vec<(Vec<u8>, HashSet<Vec<u8>>)> = entry.into_iter().map(|(k, v)| (k.into_bytes(), v.into_iter().collect())).collect();
            ldap.add(&dn, attrs).await?.success().with_context(|| format!("create {dn}"))?;
        }
        Ok(())
    }

    pub async fn ou_infos(&self) -> Result<Vec<OuInfo>> {
        let all = self.search(&self.people(), "(|(objectClass=organizationalUnit)(objectClass=posixAccount))", &["ou", "description", "objectClass"]).await?;
        let users: Vec<String> = all.iter().filter(|e| e.attrs.get("objectClass").is_some_and(|c| c.iter().any(|c| c == "posixAccount"))).map(|e| e.dn.to_lowercase()).collect();
        let mut ous: Vec<OuInfo> = all
            .iter()
            .filter(|e| e.attrs.get("objectClass").is_some_and(|c| c.iter().any(|c| c == "organizationalUnit")))
            .map(|e| OuInfo {
                dn: e.dn.clone(),
                name: first(e, "ou"),
                description: first(e, "description"),
                users: users.iter().filter(|u| u.split_once(',').is_some_and(|(_, parent)| parent == e.dn.to_lowercase())).count(),
            })
            .collect();
        ous.sort_by_key(|o| o.dn.rsplit(',').map(str::to_lowercase).collect::<Vec<_>>());
        Ok(ous)
    }

    pub async fn set_member(&self, group: &Group, uid: &str, member: bool) -> Result<()> {
        if group.members.iter().any(|m| m == uid) == member {
            return Ok(());
        }
        let values = set([uid]);
        let m = if member { Mod::Add("memberUid".to_string(), values) } else { Mod::Delete("memberUid".to_string(), values) };
        self.modify(&group.dn, vec![m]).await
    }

    /// Changes many groups' members over one connection: automatic groups all change together.
    pub async fn change_members(&self, changes: Vec<(String, Vec<String>, Vec<String>)>) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        let mut ldap = self.admin().await?;
        for (dn, out, inn) in changes {
            let mut mods = Vec::new();
            if !out.is_empty() {
                mods.push(Mod::Delete("memberUid".to_string(), out.into_iter().collect::<HashSet<String>>()));
            }
            if !inn.is_empty() {
                mods.push(Mod::Add("memberUid".to_string(), inn.into_iter().collect::<HashSet<String>>()));
            }
            ldap.with_controls(ldap3::controls::RelaxRules).modify(&dn, mods).await?.success()?;
        }
        Ok(())
    }

    /// The groups a user is in. The directory finds them by its index, without sending every
    /// group's member list; `members` of each holds only that user.
    pub async fn groups_of(&self, uid: &str) -> Result<Vec<Group>> {
        let base = format!("ou=groups,{}", self.base);
        let filter = format!("(&(objectClass=posixGroup)(memberUid={}))", ldap3::ldap_escape(uid));
        let mut groups: Vec<Group> = self
            .search(&base, &filter, &["cn", "gidNumber"])
            .await?
            .into_iter()
            .filter_map(|e| Some(Group { cn: first(&e, "cn"), gid: first(&e, "gidNumber").parse().ok()?, members: vec![uid.to_string()], description: String::new(), dn: e.dn }))
            .collect();
        groups.sort_by(|a, b| a.cn.cmp(&b.cn));
        Ok(groups)
    }

    pub async fn add_group(&self, cn: &str, gid: u32) -> Result<()> {
        let dn = format!("cn={},ou=groups,{}", dn_escape(cn), self.base);
        let gid = gid.to_string();
        let attrs: Vec<(String, HashSet<String>)> = vec![
            ("objectClass".into(), set(["posixGroup"])),
            ("cn".into(), set([cn])),
            ("gidNumber".into(), set([&gid])),
        ];
        self.admin().await?.add(&dn, attrs).await?.success().map_err(|e| anyhow!("add group: {e}"))?;
        Ok(())
    }

    /// Organisational units under ou=people, including ou=people itself.
    pub async fn ous(&self) -> Result<Vec<String>> {
        let mut ous: Vec<String> = self
            .search(&self.people(), "(objectClass=organizationalUnit)", &["ou"])
            .await?
            .into_iter()
            .map(|e| e.dn)
            .collect();
        ous.sort_by_key(|dn| dn.rsplit(',').map(str::to_lowercase).collect::<Vec<_>>());
        Ok(ous)
    }

    pub async fn add_ou(&self, name: &str, parent: &str) -> Result<()> {
        let dn = format!("ou={},{parent}", dn_escape(name));
        let attrs: Vec<(String, HashSet<String>)> =
            vec![("objectClass".into(), set(["organizationalUnit"])), ("ou".into(), set([name]))];
        self.admin().await?.add(&dn, attrs).await?.success().map_err(|e| anyhow!("add OU: {e}"))?;
        Ok(())
    }

    /// LDAP refuses to delete a non-leaf entry, so this only removes empty OUs.
    pub async fn delete(&self, dn: &str) -> Result<()> {
        let rc = self.admin().await?.delete(dn).await?;
        if rc.rc == 66 {
            bail!("not empty");
        }
        rc.success()?;
        Ok(())
    }

    /// Highest numeric ID in use for an attribute.
    pub async fn max_id(&self, attr: &str) -> Result<u32> {
        Ok(self
            .search(&self.base, &format!("({attr}=*)"), &[attr])
            .await?
            .iter()
            .filter_map(|e| first(e, attr).parse().ok())
            .max()
            .unwrap_or(0))
    }
}
