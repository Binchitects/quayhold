//! Automatic groups: "everyone except …". There is one for every user and every group, named
//! `everyone-except-<name>`, and an administrator may ask for others that leave out several.
//! Each is an ordinary LDAP group, so that the web, SMB, the apps and other LDAP programs all
//! see it, and its members are rewritten whenever accounts or groups change.
//! A "no access" rule cannot do this: on disk, what any of a person's groups allows is allowed.
use crate::api::directory::{next_id, remove_shares};
use crate::directory::{valid_name, Group, User, ADMIN_GROUP, USERS_GROUP};
use crate::{shares, App, Error, Res};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const FILE: &str = "auto-groups.json";
/// Names that start like this belong to the server.
pub const PREFIX: &str = "everyone-except-";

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

/// Whether this is one of the groups the server keeps for a single user or group.
pub fn standard(name: &str, e: &Except) -> bool {
    let only = match (e.users.len(), e.groups.len()) {
        (1, 0) => e.users.first(),
        (0, 1) => e.groups.first(),
        _ => None,
    };
    only.is_some_and(|x| name.strip_prefix(PREFIX).is_some_and(|rest| rest == x || (e.users.is_empty() && rest.strip_prefix("group-") == Some(x))))
}

/// The group every user and group should have. A group that shares its name with a user (possible
/// only on older servers) gets `everyone-except-group-<name>`.
fn wanted(users: &[String], groups: &[Group], all: &All) -> All {
    let mut out = All::new();
    for u in users {
        out.insert(format!("{PREFIX}{u}"), Except { users: [u.clone()].into(), ..Default::default() });
    }
    for g in groups.iter().filter(|g| g.cn != USERS_GROUP && !g.cn.starts_with(PREFIX) && !all.contains_key(&g.cn)) {
        let middle = if users.contains(&g.cn) { "group-" } else { "" };
        out.entry(format!("{PREFIX}{middle}{}", g.cn)).or_insert_with(|| Except { groups: [g.cn.clone()].into(), ..Default::default() });
    }
    out
}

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

/// A free name for a group that leaves out several: readable, and short enough to be a group name.
fn free_name(except: &Except, taken: &[Group]) -> String {
    let parts: Vec<&str> = except.users.iter().chain(&except.groups).map(String::as_str).collect();
    let first = parts.first().copied().unwrap_or("nobody");
    let short: String = first.chars().take(20).collect();
    let mut wanted = vec![format!("except-{}", parts.join("-"))];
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

/// Removes an automatic group and the access given to it.
async fn remove(app: &App, name: &str) -> Res<()> {
    if let Some(g) = app.dir.group(name).await? {
        remove_shares(app, |s| s.kind == "g" && s.id == g.gid).await?;
        app.dir.delete(&g.dn).await?;
        shares::kick(app, &g.members);
    }
    forget_group(app, name)
}

/// After a restore: a group made since the backup is still in the directory but its rule is not in
/// the restored file. The prefix is the server's, so such a group gets its rule back.
pub async fn adopt(app: &App) -> Res<()> {
    let mut all = load(app)?;
    let users: Vec<String> = app.dir.users().await?.into_iter().map(|u| u.uid).collect();
    let groups = app.dir.groups().await?;
    for (name, except) in wanted(&users, &groups, &all) {
        if !all.contains_key(&name) && groups.iter().any(|g| g.cn == name) {
            all.insert(name, except);
        }
    }
    save(app, &all)?;
    sync(app).await
}

/// Removes the server's own group for a user (`users`) or group that is about to be deleted.
pub async fn retire(app: &App, subject: &str, users: bool) -> Res<()> {
    for (name, e) in load(app)? {
        let of = if users { &e.users } else { &e.groups };
        if standard(&name, &e) && of.contains(subject) {
            remove(app, &name).await?;
        }
    }
    Ok(())
}

/// Refuses to remove a group that others are defined by: without it they would let its members in.
pub fn check_delete(app: &App, group: &str) -> Res<()> {
    let all = load(app)?;
    if all.get(group).is_some_and(|e| standard(group, e)) {
        return Err(Error::bad(format!("{group} is managed by the server. It goes when its user or group is deleted.")));
    }
    match all.iter().find(|(n, e)| e.groups.contains(group) && !standard(n, e)) {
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

/// Creates and removes the per-user and per-group groups, then makes every automatic group's
/// members what its rule says. The caller must hold `write_lock`.
pub async fn sync(app: &App) -> Res<()> {
    let mut all = load(app)?;
    let users: Vec<String> = app.dir.users().await?.into_iter().map(|u: User| u.uid).collect();
    if users.is_empty() {
        return Ok(());
    }
    let mut groups = app.dir.groups().await?;
    let exists = |groups: &[Group], n: &str| groups.iter().any(|g| g.cn == n);

    let gone: Vec<String> = all
        .iter()
        .filter(|(n, e)| standard(n, e) && !(e.users.iter().all(|u| users.contains(u)) && e.groups.iter().all(|g| exists(&groups, g))))
        .map(|(n, _)| n.clone())
        .collect();
    for name in &gone {
        remove(app, name).await?;
        app.record("system", "", "group-delete", name, true);
    }
    if !gone.is_empty() {
        all = load(app)?;
        groups = app.dir.groups().await?;
    }

    // A name already used by a group someone made by hand is left alone.
    let mut added = false;
    for (name, except) in wanted(&users, &groups, &all) {
        if !all.contains_key(&name) && !exists(&groups, &name) {
            all.insert(name, except);
            added = true;
        }
    }
    // Rules are saved first: a group that is half made is then finished on the next run.
    if added {
        save(app, &all)?;
    }
    let missing: Vec<&String> = all.iter().filter(|(n, e)| standard(n, e) && !exists(&groups, n)).map(|(n, _)| n).collect();
    if !missing.is_empty() {
        let mut gid = next_id(app, "gidNumber", 30000).await?;
        for name in &missing {
            app.dir.add_group(name, gid).await?;
            app.record("system", "", "group-create", name, true);
            gid += 1;
        }
        // Remember the last number given out, so that it is not used again.
        std::fs::write(app.state.join("last-gidNumber"), (gid - 1).to_string())?;
        groups = app.dir.groups().await?;
    }

    let granted: BTreeSet<u32> = shares::load(app)?.iter().filter(|s| s.kind == "g").map(|s| s.id).collect();
    let mut changed: BTreeSet<String> = BTreeSet::new();
    let mut changes = Vec::new();
    for (name, except) in &all {
        let (Some(group), Some(wanted)) = (groups.iter().find(|g| &g.cn == name), except.members(&users, &groups)) else { continue };
        if name == ADMIN_GROUP || name == USERS_GROUP {
            continue;
        }
        let have: BTreeSet<String> = group.members.iter().cloned().collect();
        let out: Vec<String> = have.difference(&wanted).cloned().collect();
        let inn: Vec<String> = wanted.difference(&have).cloned().collect();
        // Only access that exists can change, so others stay connected.
        if granted.contains(&group.gid) {
            changed.extend(out.iter().chain(&inn).cloned());
        }
        if !out.is_empty() || !inn.is_empty() {
            changes.push((group.dn.clone(), out, inn));
        }
    }
    app.dir.change_members(changes).await?;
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
        assert_eq!(free_name(&one, &[]), "except-alice");
        let long = Except { users: ["a-very-long-user-name-indeed".to_string()].into(), ..Default::default() };
        let name = free_name(&long, &[]);
        assert!(valid_name(&name), "{name}");
        assert_eq!(free_name(&one, &[group("except-alice", &[])]), "except-alice-1");
    }

    #[test]
    fn one_for_every_user_and_group() {
        let users: Vec<String> = ["alice", "devs"].map(String::from).into();
        let groups = [group("everyone", &[]), group("admins", &[]), group("devs", &[])];
        let all = wanted(&users, &groups, &All::new());
        let names: Vec<&str> = all.keys().map(String::as_str).collect();
        assert_eq!(names, ["everyone-except-admins", "everyone-except-alice", "everyone-except-devs", "everyone-except-group-devs"]);
        assert!(all.iter().all(|(n, e)| standard(n, e)));
        assert!(!standard("except-alice", &Except { users: ["alice".to_string()].into(), ..Default::default() }));
        assert!(!standard("everyone-except-bob", &Except { users: ["alice".to_string()].into(), ..Default::default() }));
    }
}
