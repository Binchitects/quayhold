//! Automatic groups. Each is an ordinary LDAP group, so that the web, SMB, the apps and other LDAP
//! programs all see it, and its members are rewritten whenever accounts or groups change.
//! There are two kinds: "everyone except X", which an administrator switches on for a user or a
//! group (`everyone-except-<name>`), and groups made from chosen groups with some people left out.
//! A "no access" rule cannot do this: on disk, what any of a person's groups allows is allowed.
use crate::api::directory::{next_id, remove_shares};
use crate::directory::{valid_name, Group, User, ADMIN_GROUP, USERS_GROUP};
use crate::{shares, App, Error, Res};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const FILE: &str = "auto-groups.json";
/// Names that start like this belong to the server.
pub const PREFIX: &str = "everyone-except-";
/// Written once groups are chosen per user and group. Without it, the groups that 0.6.0 made for
/// everybody are still there.
pub const OPT_IN: &str = "auto-groups-optin";

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
pub struct Except {
    /// The groups whose members make up this one. Empty means everyone with an account.
    #[serde(default)]
    pub include: BTreeSet<String>,
    #[serde(default)]
    pub users: BTreeSet<String>,
    #[serde(default)]
    pub groups: BTreeSet<String>,
}

impl Except {
    /// "Everyone except alice, group devs", "devs and ops except alice"
    pub fn label(&self) -> String {
        let out: Vec<String> = self.users.iter().cloned().chain(self.groups.iter().map(|g| format!("group {g}"))).collect();
        let from = if self.include.is_empty() { "Everyone".to_string() } else { self.include.iter().cloned().collect::<Vec<_>>().join(" and ") };
        match (out.is_empty(), self.include.is_empty()) {
            (false, _) => format!("{from} except {}", out.join(", ")),
            (true, true) => "Everyone except nobody".into(),
            (true, false) => from,
        }
    }

    /// Who belongs. None when a named group is gone: then nobody can say who was meant to be in or
    /// out, and the group must be left as it is.
    pub fn members(&self, users: &[String], groups: &[Group]) -> Option<BTreeSet<String>> {
        let of = |name: &String| groups.iter().find(|g| &g.cn == name).map(|g| g.members.iter().cloned());
        let mut out = self.users.clone();
        for name in &self.groups {
            out.extend(of(name)?);
        }
        let mut from = BTreeSet::new();
        for name in &self.include {
            from.extend(of(name)?);
        }
        Some(users.iter().filter(|u| (self.include.is_empty() || from.contains(*u)) && !out.contains(*u)).cloned().collect())
    }
}

pub type All = BTreeMap<String, Except>;

/// Whether this is one of the groups the server keeps for a single user or group.
pub fn standard(name: &str, e: &Except) -> bool {
    if !e.include.is_empty() {
        return false;
    }
    let only = match (e.users.len(), e.groups.len()) {
        (1, 0) => e.users.first(),
        (0, 1) => e.groups.first(),
        _ => None,
    };
    only.is_some_and(|x| name.strip_prefix(PREFIX).is_some_and(|rest| rest == x || (e.users.is_empty() && rest.strip_prefix("group-") == Some(x))))
}

/// The per-user and per-group group each could have. A group that shares its name with a user (possible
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

/// A free name for a group made from several: readable, and short enough to be a group name.
fn free_name(except: &Except, taken: &[Group]) -> String {
    let join = |i: &mut dyn Iterator<Item = &String>| i.map(String::as_str).collect::<Vec<_>>().join("-");
    let from = join(&mut except.include.iter());
    let out = join(&mut except.users.iter().chain(&except.groups));
    let full = match (from.is_empty(), out.is_empty()) {
        (true, _) => format!("except-{out}"),
        (false, true) => from.clone(),
        (false, false) => format!("{from}-except-{out}"),
    };
    let first = except.include.iter().chain(&except.users).chain(&except.groups).next().map_or("nobody", String::as_str);
    let short: String = first.chars().take(20).collect();
    let mut wanted = vec![full];
    wanted.extend((1..1000).map(|n| format!("mix-{}-{n}", short.trim_end_matches('.'))));
    wanted.into_iter().find(|n| valid_name(n) && !taken.iter().any(|g| &g.cn == n)).unwrap_or_default()
}

/// Switches "everyone except <subject>" on or off for a user (`users`) or a group. Returns its name
/// and whether anything changed. The caller must hold `write_lock`.
pub async fn set(app: &App, subject: &str, users: bool, on: bool) -> Res<(String, bool)> {
    // First, so that the one-time clean-up cannot take away what is switched on here.
    sync(app).await?;
    let mut all = load(app)?;
    let mine = |e: &Except| if users { e.users.contains(subject) } else { e.groups.contains(subject) };
    let current = all.iter().find(|(n, e)| standard(n, e) && mine(e)).map(|(n, _)| n.clone());
    if !on {
        let had = current.is_some();
        retire(app, subject, users).await?;
        return Ok((current.unwrap_or_default(), had));
    }
    if let Some(name) = current {
        return Ok((name, false));
    }
    let accounts = app.dir.users().await?;
    let groups = app.dir.groups().await?;
    let known = |n: &str| accounts.iter().any(|u| u.uid == n);
    if users && !known(subject) {
        return Err(Error::bad(format!("There is no user {subject}.")));
    }
    if !users && (subject == USERS_GROUP || all.contains_key(subject) || !groups.iter().any(|g| g.cn == subject)) {
        return Err(Error::bad(format!("{subject} cannot be left out of an automatic group.")));
    }
    let middle = if !users && known(subject) { "group-" } else { "" };
    let name = format!("{PREFIX}{middle}{subject}");
    if all.contains_key(&name) || groups.iter().any(|g| g.cn == name) {
        return Err(Error::bad(format!("A group called {name} already exists.")));
    }
    let only: BTreeSet<String> = [subject.to_string()].into();
    let except = if users { Except { users: only, ..Default::default() } } else { Except { groups: only, ..Default::default() } };
    all.insert(name.clone(), except);
    save(app, &all)?;
    sync(app).await?;
    Ok((name, true))
}

/// Returns the automatic group for this rule, creating it if there is none.
/// The caller must hold `write_lock`.
pub async fn ensure(app: &App, except: Except) -> Res<(String, bool)> {
    let left_out = except.users.len() + except.groups.len();
    if left_out == 0 && except.include.len() < 2 {
        return Err(Error::bad("Choose who to leave out, or at least two groups to combine."));
    }
    // Leaving out just one from everyone is that user's or group's own group.
    if except.include.is_empty() && left_out == 1 {
        return match except.users.first() {
            Some(u) => set(app, u, true, true).await,
            None => set(app, except.groups.first().map_or("", String::as_str), false, true).await,
        };
    }
    sync(app).await?;
    let mut all = load(app)?;
    let groups = app.dir.groups().await?;
    if let Some((name, _)) = all.iter().find(|(n, e)| **e == except && groups.iter().any(|g| &g.cn == *n)) {
        return Ok((name.clone(), false));
    }
    let users = app.dir.users().await?;
    if let Some(u) = except.users.iter().find(|u| !users.iter().any(|x| &x.uid == *u)) {
        return Err(Error::bad(format!("There is no user {u}.")));
    }
    for g in except.include.iter().chain(&except.groups) {
        if g == USERS_GROUP || all.contains_key(g) {
            return Err(Error::bad(format!("{g} cannot be used in an automatic group.")));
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

/// 0.6.0 made a group for every user and group. Once, those that give no access and that no app is
/// limited to are removed; the rest count as switched on.
async fn prune(app: &App) -> Res<()> {
    let marker = app.state.join(OPT_IN);
    if marker.exists() {
        return Ok(());
    }
    let shared: BTreeSet<u32> = shares::load(app)?.iter().filter(|s| s.kind == "g").map(|s| s.id).collect();
    let apps = crate::apps::load(app)?;
    for (name, e) in load(app)? {
        if !standard(&name, &e) || apps.iter().any(|a| a.groups.contains(&name)) {
            continue;
        }
        if app.dir.group(&name).await?.is_none_or(|g| !shared.contains(&g.gid)) {
            remove(app, &name).await?;
            app.record("system", "", "group-delete", &name, true);
        }
    }
    std::fs::write(marker, b"1")?;
    Ok(())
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
    match all.iter().find(|(n, e)| (e.groups.contains(group) || e.include.contains(group)) && !standard(n, e)) {
        Some((name, _)) => Err(Error::bad(format!("The automatic group {name} is made from {group}. Delete {name} first."))),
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

/// Removes the groups of deleted users and groups, then makes every automatic group's members what
/// its rule says. The caller must hold `write_lock`.
pub async fn sync(app: &App) -> Res<()> {
    prune(app).await?;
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
        let e = Except { users: ["alice".to_string()].into(), groups: ["devs".to_string()].into(), ..Default::default() };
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
        assert_eq!(free_name(&one, &[group("except-alice", &[])]), "mix-alice-1");
    }

    #[test]
    fn one_for_each_user_or_group() {
        let users: Vec<String> = ["alice", "devs"].map(String::from).into();
        let groups = [group("everyone", &[]), group("admins", &[]), group("devs", &[])];
        let all = wanted(&users, &groups, &All::new());
        let names: Vec<&str> = all.keys().map(String::as_str).collect();
        assert_eq!(names, ["everyone-except-admins", "everyone-except-alice", "everyone-except-devs", "everyone-except-group-devs"]);
        assert!(all.iter().all(|(n, e)| standard(n, e)));
        assert!(!standard("except-alice", &Except { users: ["alice".to_string()].into(), ..Default::default() }));
        assert!(!standard("everyone-except-bob", &Except { users: ["alice".to_string()].into(), ..Default::default() }));
    }

    #[test]
    fn combines_groups_and_leaves_people_out() {
        let users: Vec<String> = ["alice", "bob", "carol", "dave"].map(String::from).into();
        let groups = [group("devs", &["alice", "bob"]), group("ops", &["bob", "carol"])];
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
        let e = Except { include: set(&["devs", "ops"]), users: set(&["alice", "bob"]), ..Default::default() };
        assert_eq!(e.members(&users, &groups), Some(set(&["carol"])));
        assert_eq!(e.members(&users, &groups[..1]), None);
        assert_eq!(e.label(), "devs and ops except alice, bob");
        assert_eq!(free_name(&e, &[]), "devs-ops-except-alice-bob");
        let both = Except { include: set(&["devs", "ops"]), ..Default::default() };
        assert_eq!(both.members(&users, &groups), Some(set(&["alice", "bob", "carol"])));
        assert_eq!(both.label(), "devs and ops");
        assert!(!standard("everyone-except-alice", &Except { include: set(&["devs"]), users: set(&["alice"]), ..Default::default() }));
    }
}
