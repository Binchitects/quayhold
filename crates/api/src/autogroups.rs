//! Automatic groups: "everyone except …". Each is an ordinary LDAP group, so that the web, SMB
//! and the apps all see it, and its members are rewritten whenever accounts or groups change.
//! A "no access" rule cannot do this: on disk, what any of a person's groups allows is allowed.
use crate::api::directory::next_id;
use crate::directory::{valid_name, Group, User, ADMIN_GROUP, USERS_GROUP};
use crate::{shares, App, Error, Res};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const FILE: &str = "auto-groups.json";

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
pub struct Except {
    #[serde(default)]
    pub users: BTreeSet<String>,
    #[serde(default)]
    pub groups: BTreeSet<String>,
}

impl Except {
    /// "Everyone except alice, group devs"
    pub fn label(&self) -> String {
        let out: Vec<String> = self.users.iter().cloned().chain(self.groups.iter().map(|g| format!("group {g}"))).collect();
        if out.is_empty() { "Everyone except nobody".into() } else { format!("Everyone except {}", out.join(", ")) }
    }

    /// Who belongs. None when an excluded group is gone: then nobody can say who was meant to be
    /// kept out, and the group must be left as it is.
    pub fn members(&self, users: &[String], groups: &[Group]) -> Option<BTreeSet<String>> {
        let mut out = self.users.clone();
        for name in &self.groups {
            out.extend(groups.iter().find(|g| &g.cn == name)?.members.iter().cloned());
        }
        Some(users.iter().filter(|u| !out.contains(*u)).cloned().collect())
    }
}

pub type All = BTreeMap<String, Except>;

/// A damaged file is an error, never an empty list: saving would forget who is kept out.
pub fn load(app: &App) -> Res<All> {
    match std::fs::read(app.state.join(FILE)) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| anyhow::anyhow!("{FILE} is damaged: {e}").into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(All::new()),
        Err(e) => Err(e.into()),
    }
}

fn save(app: &App, all: &All) -> Res<()> {
    let tmp = app.state.join("auto-groups.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(all).map_err(anyhow::Error::from)?)?;
    std::fs::rename(tmp, app.state.join(FILE))?;
    Ok(())
}

/// The automatic group a name is free for: readable, and short enough to be a group name.
fn free_name(except: &Except, taken: &[Group]) -> String {
    let parts: Vec<&str> = except.users.iter().chain(&except.groups).map(String::as_str).collect();
    let first = parts.first().copied().unwrap_or("nobody");
    let mut wanted = vec![format!("everyone-except-{}", parts.join("-")), format!("except-{}", parts.join("-"))];
    let short: String = first.chars().take(20).collect();
    wanted.extend((1..1000).map(|n| format!("except-{}-{n}", short.trim_end_matches('.'))));
    wanted.into_iter().find(|n| valid_name(n) && !taken.iter().any(|g| &g.cn == n)).unwrap_or_default()
}

/// Returns the automatic group for these exclusions, creating it if there is none.
/// The caller must hold `write_lock`.
pub async fn ensure(app: &App, except: Except) -> Res<(String, bool)> {
    if except.users.is_empty() && except.groups.is_empty() {
        return Err(Error::bad("Choose who to leave out, or share with everyone."));
    }
    let mut all = load(app)?;
    let groups = app.dir.groups().await?;
    if let Some((name, _)) = all.iter().find(|(n, e)| **e == except && groups.iter().any(|g| &g.cn == *n)) {
        return Ok((name.clone(), false));
    }
    let users = app.dir.users().await?;
    if let Some(u) = except.users.iter().find(|u| !users.iter().any(|x| &x.uid == *u)) {
        return Err(Error::bad(format!("There is no user {u}.")));
    }
    for g in &except.groups {
        if g == USERS_GROUP || all.contains_key(g) {
            return Err(Error::bad(format!("{g} cannot be left out of an automatic group.")));
        }
        if !groups.iter().any(|x| &x.cn == g) {
            return Err(Error::bad(format!("There is no group {g}.")));
        }
    }
    let name = free_name(&except, &groups);
    if name.is_empty() {
        return Err(Error::bad("No group name is free for this."));
    }
    let gid = next_id(app, "gidNumber", 30000).await?;
    app.dir.add_group(&name, gid).await?;
    // Saved before anyone is a member, so that nobody can edit the new group by hand.
    all.insert(name.clone(), except);
    save(app, &all)?;
    sync(app).await?;
    Ok((name, true))
}

/// Refuses to remove a group that others are defined by: without it they would let its members in.
pub fn check_delete(app: &App, group: &str) -> Res<()> {
    match load(app)?.iter().find(|(_, e)| e.groups.contains(group)) {
        Some((name, _)) => Err(Error::bad(format!("The automatic group {name} leaves out {group}. Delete {name} first."))),
        None => Ok(()),
    }
}

pub fn forget_group(app: &App, name: &str) -> Res<()> {
    let mut all = load(app)?;
    if all.remove(name).is_some() {
        save(app, &all)?;
    }
    Ok(())
}

/// A deleted account's name may be given to someone new, who has no reason to be left out.
pub fn forget_user(app: &App, uid: &str) -> Res<()> {
    let mut all = load(app)?;
    let mut changed = false;
    for e in all.values_mut() {
        changed |= e.users.remove(uid);
    }
    if changed {
        save(app, &all)?;
    }
    Ok(())
}

/// Makes every automatic group's members what its rule says. The caller must hold `write_lock`.
pub async fn sync(app: &App) -> Res<()> {
    let all = load(app)?;
    if all.is_empty() {
        return Ok(());
    }
    let users: Vec<String> = app.dir.users().await?.into_iter().map(|u: User| u.uid).collect();
    let groups = app.dir.groups().await?;
    let mut changed: BTreeSet<String> = BTreeSet::new();
    for (name, except) in &all {
        let (Some(group), Some(wanted)) = (groups.iter().find(|g| &g.cn == name), except.members(&users, &groups)) else { continue };
        if name == ADMIN_GROUP || name == USERS_GROUP {
            continue;
        }
        let have: BTreeSet<String> = group.members.iter().cloned().collect();
        // Removals first: a failure half way never leaves someone in who should be out.
        for uid in have.difference(&wanted) {
            app.dir.set_member(group, uid, false).await?;
            changed.insert(uid.clone());
        }
        for uid in wanted.difference(&have) {
            app.dir.set_member(group, uid, true).await?;
            changed.insert(uid.clone());
        }
    }
    shares::kick(app, &changed.into_iter().collect::<Vec<_>>());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(cn: &str, members: &[&str]) -> Group {
        Group { dn: String::new(), cn: cn.into(), gid: 1, members: members.iter().map(|m| m.to_string()).collect(), description: String::new() }
    }

    #[test]
    fn leaves_out_people_and_groups() {
        let users: Vec<String> = ["alice", "bob", "carol"].map(String::from).into();
        let e = Except { users: ["alice".to_string()].into(), groups: ["devs".to_string()].into() };
        assert_eq!(e.members(&users, &[group("devs", &["bob"])]), Some(["carol".to_string()].into()));
        // A missing excluded group never lets anyone in.
        assert_eq!(e.members(&users, &[]), None);
        assert_eq!(e.label(), "Everyone except alice, group devs");
    }

    #[test]
    fn names_fit() {
        let one = Except { users: ["alice".to_string()].into(), ..Default::default() };
        assert_eq!(free_name(&one, &[]), "everyone-except-alice");
        let long = Except { users: ["a-very-long-user-name-indeed".to_string()].into(), ..Default::default() };
        let name = free_name(&long, &[]);
        assert!(valid_name(&name), "{name}");
        assert!(free_name(&one, &[group("everyone-except-alice", &[])]) == "except-alice");
    }
}
