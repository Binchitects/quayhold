//! "Users and Computers": accounts, groups and organisational units.
use crate::audit;
use crate::auth::Auth;
use crate::directory::{valid_name, User, ADMIN_GROUP, SECRET, USERS_GROUP};
use crate::settings::{self, Settings};
use crate::shares::{self, Share};
use crate::{App, Error, Res, Shared};
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::Rng;
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;

pub async fn remove_shares(app: &App, matches: impl Fn(&Share) -> bool) -> Res<()> {
    for s in shares::load(app)?.into_iter().filter(matches) {
        shares::set(app, s, None).await?;
    }
    Ok(())
}

/// Network shares and storage limits of a folder which is being removed go with it.
fn remove_share_defs(app: &App, folder: &str) -> Res<()> {
    crate::links::remove_under(app, folder)?;
    let mut quota = crate::quota::config(app)?;
    let limits = quota.folders.len();
    quota.folders.retain(|p, _| !shares::within(p, folder));
    if quota.folders.len() != limits {
        crate::quota::save(app, &quota)?;
    }
    let mut defs = shares::defs(app)?;
    let before = defs.len();
    defs.retain(|d| !shares::within(&d.folder(), folder));
    if defs.len() != before {
        shares::save_defs(app, &defs)?;
    }
    Ok(())
}

async fn existing(app: &App, uid: &str) -> Res<User> {
    app.dir.user(uid).await?.ok_or_else(|| Error::not_found("No such user."))
}

pub fn is_locked(u: &User, s: &Settings) -> bool {
    let now = chrono::Utc::now().timestamp();
    u.locked_at.is_some_and(|t| s.lockout_minutes == 0 || now < t + s.lockout_minutes as i64 * 60)
}


fn state_of(u: &User, s: &Settings) -> &'static str {
    let now = chrono::Utc::now().timestamp();
    if u.disabled {
        "disabled"
    } else if u.expires.is_some_and(|t| t <= now) {
        "expired"
    } else if is_locked(u, s) {
        "locked"
    } else if u.must_change {
        "mustChange"
    } else {
        "active"
    }
}

fn parent_of(dn: &str) -> &str {
    dn.split_once(',').map_or("", |(_, p)| p)
}

fn manager_uid(dn: &str) -> &str {
    dn.split(',').next().and_then(|r| r.strip_prefix("uid=")).unwrap_or("")
}

/// Accounts that are not simply usable, for the overview page.
pub fn needing_attention(users: &[User], s: &Settings) -> Vec<Value> {
    users.iter().filter(|u| state_of(u, s) != "active").map(|u| json!({ "uid": u.uid, "name": u.name, "state": state_of(u, s) })).collect()
}

pub async fn all(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    auth.require_admin()?;
    let s = app.settings();
    let users = app.dir.users().await?;
    let groups = app.dir.groups().await?;
    let root = app.dir.people();
    let ous: Vec<Value> = app
        .dir
        .ou_infos()
        .await?
        .iter()
        .map(|o| {
            let top = o.dn.eq_ignore_ascii_case(&root);
            json!({ "dn": o.dn, "name": if top { "Users" } else { &o.name }, "parent": if top { None } else { Some(parent_of(&o.dn)) }, "description": o.description })
        })
        .collect();
    let list: Vec<Value> = users
        .iter()
        .map(|u| {
            json!({
                "uid": u.uid, "name": u.name, "dn": u.dn, "ou": parent_of(&u.dn), "state": state_of(u, &s),
                "mail": u.mail, "phone": u.phone, "title": u.title, "department": u.department, "office": u.office,
                "description": u.description, "manager": manager_uid(&u.manager),
                "disabled": u.disabled, "locked": is_locked(u, &s), "mustChange": u.must_change,
                "cannotChange": u.cannot_change, "neverExpires": u.never_expires,
                "expires": u.expires, "created": u.created, "lastLogin": u.last_login, "passwordSet": u.password_set,
                "uidNumber": u.uid_number,
                "groups": groups.iter().filter(|g| g.members.contains(&u.uid)).map(|g| &g.cn).collect::<Vec<_>>(),
            })
        })
        .collect();
    let auto = crate::autogroups::load(&app)?;
    let groups: Vec<Value> = groups
        .iter()
        .map(|g| {
            json!({
                "name": g.cn, "dn": g.dn, "description": g.description, "members": g.members,
                "builtin": g.cn == ADMIN_GROUP || g.cn == USERS_GROUP,
                "except": auto.get(&g.cn), "label": auto.get(&g.cn).map(|e| e.label()),
                "managed": auto.get(&g.cn).is_some_and(|e| crate::autogroups::standard(&g.cn, e)),
                "hasFolder": app.data.join("groups").join(&g.cn).is_dir(),
            })
        })
        .collect();
    Ok(Json(json!({ "root": root, "domain": app.domain, "ous": ous, "users": list, "groups": groups, "twoFactor": app.twofactor.enrolled(&app)? })))
}

fn line(v: &str, max: usize) -> Res<String> {
    let v = v.trim();
    if v.len() > max || v.chars().any(char::is_control) {
        return Err(Error::bad("A field is too long or has invalid characters."));
    }
    Ok(v.to_string())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Create {
    uid: String,
    name: String,
    password: String,
    ou: String,
    #[serde(default)]
    mail: String,
    #[serde(default)]
    must_change: bool,
    #[serde(default)]
    admin: bool,
}

pub async fn user_create(State(app): State<Shared>, auth: Auth, Json(f): Json<Create>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let n = NewUser { uid: &f.uid, name: &f.name, password: &f.password, ou: &f.ou, admin: f.admin, mail: &f.mail, force_change: f.must_change };
    create_user(&app, &n).await?;
    app.audit_as(&auth, "user-create", &f.uid);
    Ok(StatusCode::CREATED)
}

/// Tells "not sent" (leave as is) apart from "null" (clear).
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<i64>>, D::Error> {
    Option::<i64>::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Update {
    name: Option<String>,
    mail: Option<String>,
    phone: Option<String>,
    title: Option<String>,
    department: Option<String>,
    office: Option<String>,
    description: Option<String>,
    manager: Option<String>,
    disabled: Option<bool>,
    must_change: Option<bool>,
    cannot_change: Option<bool>,
    never_expires: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    expires: Option<Option<i64>>,
    #[serde(default)]
    unlock: bool,
    ou: Option<String>,
}

pub async fn user_update(State(app): State<Shared>, auth: Auth, Path(uid): Path<String>, Json(f): Json<Update>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let u = existing(&app, &uid).await?;
    let me = u.uid == auth.user.uid;
    let new_disabled = f.disabled.unwrap_or(u.disabled);
    let new_expires = f.expires.unwrap_or(u.expires);
    if me && ((new_disabled && !u.disabled) || (new_expires.is_some() && new_expires != u.expires)) {
        return Err(Error::bad("You cannot disable or expire your own account."));
    }
    // Together these would leave an account that can never be used again.
    if f.must_change.unwrap_or(u.must_change) && f.cannot_change.unwrap_or(u.cannot_change) {
        return Err(Error::bad("A user who cannot change the password cannot be made to change it."));
    }
    let mut changes: Vec<String> = Vec::new();

    let profile = [&f.name, &f.mail, &f.phone, &f.title, &f.department, &f.office, &f.description, &f.manager];
    if profile.iter().any(|v| v.is_some()) {
        let pick = |new: &Option<String>, old: &str, max| line(new.as_deref().unwrap_or(old), max);
        let p = crate::directory::Profile {
            name: line(f.name.as_deref().unwrap_or(&u.name), 128)?,
            mail: pick(&f.mail, &u.mail, 254)?,
            phone: pick(&f.phone, &u.phone, 64)?,
            title: pick(&f.title, &u.title, 128)?,
            department: pick(&f.department, &u.department, 128)?,
            office: pick(&f.office, &u.office, 128)?,
            description: pick(&f.description, &u.description, 512)?,
            manager: pick(&f.manager, manager_uid(&u.manager), 32)?,
        };
        if p.name.is_empty() {
            return Err(Error::bad("Enter a full name."));
        }
        if !p.mail.is_empty() && (!p.mail.contains('@') || p.mail.chars().any(char::is_whitespace)) {
            return Err(Error::bad("That e-mail address is not valid."));
        }
        if p.manager == u.uid {
            return Err(Error::bad("Nobody can be their own manager."));
        }
        if !p.manager.is_empty() && app.dir.user(&p.manager).await?.is_none() {
            return Err(Error::bad("No such manager."));
        }
        let same = p.name == u.name && p.mail == u.mail && p.phone == u.phone && p.title == u.title && p.department == u.department
            && p.office == u.office && p.description == u.description && p.manager == manager_uid(&u.manager);
        if !same {
            app.dir.update_profile(&u, &p).await?;
            changes.push("profile".into());
        }
    }

    let never = f.never_expires.unwrap_or(u.never_expires);
    let cannot = f.cannot_change.unwrap_or(u.cannot_change);
    if never != u.never_expires || cannot != u.cannot_change {
        app.dir.set_options(&existing(&app, &uid).await?, never, cannot).await?;
        changes.push(format!("password never expires={never}, cannot change={cannot}"));
    }
    if new_disabled != u.disabled || new_expires != u.expires {
        app.dir.set_state(&existing(&app, &uid).await?, new_disabled, new_expires).await?;
        if new_disabled != u.disabled {
            changes.push(if new_disabled { "disabled".into() } else { "enabled".into() });
        }
        if new_expires != u.expires {
            changes.push(format!("expires {}", new_expires.map_or("never".into(), |t| t.to_string())));
        }
        if new_disabled || new_expires.is_some_and(|t| t <= chrono::Utc::now().timestamp()) {
            app.sessions.drop_user(&uid);
        }
        shares::kick(&app, std::slice::from_ref(&uid));
    }
    if let Some(must) = f.must_change.filter(|m| *m != u.must_change) {
        if must && never {
            return Err(Error::bad("A password that never expires cannot also need changing."));
        }
        app.dir.require_change(&existing(&app, &uid).await?, must).await?;
        changes.push(if must { "must change password".into() } else { "no longer must change password".into() });
    }
    if f.unlock {
        app.dir.unlock(&existing(&app, &uid).await?).await?;
        changes.push("unlocked".into());
    }
    if let Some(ou) = f.ou.as_deref().filter(|o| *o != parent_of(&u.dn)) {
        if !app.dir.ous().await?.iter().any(|x| x == ou) {
            return Err(Error::bad("Unknown organisational unit."));
        }
        app.dir.move_user(&existing(&app, &uid).await?, ou).await?;
        changes.push(format!("moved to {ou}"));
    }
    if !changes.is_empty() {
        app.audit_as(&auth, "user-change", &format!("{uid}: {}", changes.join("; ")));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewPassword {
    password: String,
    #[serde(default)]
    must_change: bool,
}

pub async fn user_password(State(app): State<Shared>, auth: Auth, Path(uid): Path<String>, Json(f): Json<NewPassword>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let u = existing(&app, &uid).await?;
    if f.must_change && u.cannot_change {
        return Err(Error::bad("This user cannot change the password. Turn that option off first."));
    }
    settings::check_password(&app.settings(), &u.uid, &f.password)?;
    app.dir.set_password(&u, &f.password, f.must_change).await?;
    settings::remember(&app, &u.uid, &f.password);
    if u.uid != auth.user.uid {
        app.sessions.drop_user(&u.uid);
    }
    shares::kick(&app, std::slice::from_ref(&uid));
    app.audit_as(&auth, "password-reset", &format!("{uid}{}", if f.must_change { " (must change at next sign-in)" } else { "" }));
    Ok(StatusCode::NO_CONTENT)
}

/// For someone who has lost both their authenticator and their recovery codes.
pub async fn user_two_factor_off(State(app): State<Shared>, auth: Auth, Path(uid): Path<String>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    existing(&app, &uid).await?;
    if app.twofactor.remove(&app, &uid)? {
        app.sessions.drop_user(&uid);
        app.audit_as(&auth, "two-factor-reset", &uid);
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn user_delete(State(app): State<Shared>, auth: Auth, Path(uid): Path<String>) -> Res<StatusCode> {
    auth.require_admin()?;
    if uid == auth.user.uid {
        return Err(Error::bad("You cannot delete your own account."));
    }
    let _guard = app.write_lock.lock().await;
    let u = existing(&app, &uid).await?;
    let home = format!("homes/{}", u.uid);
    remove_shares(&app, |s| (s.kind == "u" && s.id == u.uid_number) || shares::within(&s.path, &home)).await?;
    remove_share_defs(&app, &home)?;
    crate::autogroups::retire(&app, &u.uid, true).await?;
    let leaving = app.dir.groups_of(&u.uid).await?;
    app.dir.change_members(leaving.into_iter().map(|g| (g.dn, vec![u.uid.clone()], Vec::new())).collect()).await?;
    app.dir.delete(&u.dn).await?;
    crate::autogroups::forget_user(&app, &u.uid)?;
    crate::autogroups::sync(&app).await?;
    settings::forget(&app, &u.uid);
    app.twofactor.remove(&app, &u.uid)?;
    app.sessions.drop_user(&u.uid);
    crate::notices::forget(&app, &u.uid)?;
    shares::kick(&app, std::slice::from_ref(&uid));
    archive(&app, &home)?;
    app.audit_as(&auth, "user-delete", &uid);
    Ok(StatusCode::NO_CONTENT)
}

// ---------- groups ----------

#[derive(Deserialize)]
pub struct NewGroup {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    folder: bool,
    /// Makes an automatic "everyone except …" group; the name is then chosen by the server.
    #[serde(default)]
    except: Option<crate::autogroups::Except>,
}

async fn group_named(app: &App, name: &str) -> Res<crate::directory::Group> {
    app.dir.group(name).await?.ok_or_else(|| Error::not_found("No such group."))
}

pub async fn group_create(State(app): State<Shared>, auth: Auth, Json(f): Json<NewGroup>) -> Res<(StatusCode, Json<Value>)> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    if let Some(except) = f.except {
        let label = except.label();
        let (name, new) = crate::autogroups::ensure(&app, except).await?;
        if new {
            app.audit_as(&auth, "group-create", &format!("{name} ({label})"));
        }
        return Ok((if new { StatusCode::CREATED } else { StatusCode::OK }, Json(json!({ "name": name }))));
    }
    if !valid_name(&f.name) {
        return Err(Error::bad("Group names use a–z, 0–9, dot, dash and underscore, and are not system names."));
    }
    if f.name.starts_with(crate::autogroups::PREFIX) {
        return Err(Error::bad("Names that start with everyone-except- are made by the server."));
    }
    if app.dir.group(&f.name).await?.is_some() {
        return Err(Error::bad("That group already exists."));
    }
    // One name for one of the two, so that everyone-except-<name> says which is left out.
    if app.dir.user(&f.name).await?.is_some() {
        return Err(Error::bad("A user already has that name."));
    }
    let description = line(&f.description, 200)?;
    let gid = next_id(&app, "gidNumber", 30000).await?;
    app.dir.add_group(&f.name, gid).await?;
    if !description.is_empty() {
        app.dir.set_group_description(&group_named(&app, &f.name).await?, &description).await?;
    }
    if f.folder {
        make_group_folder(&app, &f.name, gid).await?;
    }
    app.audit_as(&auth, "group-create", &f.name);
    crate::autogroups::sync(&app).await?;
    Ok((StatusCode::CREATED, Json(json!({ "name": f.name }))))
}

#[derive(Deserialize)]
pub struct Switch {
    on: bool,
}

/// The "everyone except" box in a user's or group's properties.
async fn switch_except(app: &App, auth: &Auth, subject: &str, users: bool, on: bool) -> Res<Json<Value>> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let (name, changed) = crate::autogroups::set(app, subject, users, on).await?;
    if changed {
        app.audit_as(auth, if on { "group-create" } else { "group-delete" }, &name);
    }
    Ok(Json(json!({ "name": name })))
}

pub async fn user_except(State(app): State<Shared>, auth: Auth, Path(uid): Path<String>, Json(f): Json<Switch>) -> Res<Json<Value>> {
    switch_except(&app, &auth, &uid, true, f.on).await
}

pub async fn group_except(State(app): State<Shared>, auth: Auth, Path(name): Path<String>, Json(f): Json<Switch>) -> Res<Json<Value>> {
    switch_except(&app, &auth, &name, false, f.on).await
}

#[derive(Deserialize)]
pub struct Description {
    description: String,
}

pub async fn group_update(State(app): State<Shared>, auth: Auth, Path(name): Path<String>, Json(f): Json<Description>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let g = group_named(&app, &name).await?;
    app.dir.set_group_description(&g, &line(&f.description, 200)?).await?;
    app.audit_as(&auth, "group-change", &name);
    Ok(StatusCode::NO_CONTENT)
}

pub async fn group_delete(State(app): State<Shared>, auth: Auth, Path(name): Path<String>) -> Res<StatusCode> {
    auth.require_admin()?;
    if name == ADMIN_GROUP || name == USERS_GROUP {
        return Err(Error::bad("Built-in groups cannot be deleted."));
    }
    let _guard = app.write_lock.lock().await;
    let g = group_named(&app, &name).await?;
    crate::autogroups::check_delete(&app, &g.cn)?;
    crate::autogroups::retire(&app, &g.cn, false).await?;
    let folder = format!("groups/{}", g.cn);
    remove_shares(&app, |s| (s.kind == "g" && s.id == g.gid) || shares::within(&s.path, &folder)).await?;
    remove_share_defs(&app, &folder)?;
    app.dir.delete(&g.dn).await?;
    crate::autogroups::forget_group(&app, &g.cn)?;
    shares::kick(&app, &g.members);
    crate::autogroups::sync(&app).await?;
    archive(&app, &folder)?;
    app.audit_as(&auth, "group-delete", &name);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct Members {
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

pub async fn group_members(State(app): State<Shared>, auth: Auth, Path(name): Path<String>, Json(f): Json<Members>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    if crate::autogroups::load(&app)?.contains_key(&name) {
        return Err(Error::bad("This group fills itself. Change who it leaves out by choosing another."));
    }
    let done = change_members(&app, &auth, &name, &f).await;
    // Even when a change was refused half way, what was done must show in the automatic groups.
    crate::autogroups::sync(&app).await?;
    done.map(|()| StatusCode::NO_CONTENT)
}

async fn change_members(app: &App, auth: &Auth, name: &str, f: &Members) -> Res<()> {
    for (uid, member) in f.add.iter().map(|u| (u, true)).chain(f.remove.iter().map(|u| (u, false))) {
        let g = group_named(app, name).await?;
        if !member && (g.cn == USERS_GROUP || (g.cn == ADMIN_GROUP && *uid == auth.user.uid)) {
            return Err(Error::bad("That membership cannot be removed."));
        }
        existing(app, uid).await?;
        app.dir.set_member(&g, uid, member).await?;
        shares::kick(app, std::slice::from_ref(uid));
        app.audit_as(auth, if member { "group-add-member" } else { "group-remove-member" }, &format!("{name} {uid}"));
    }
    Ok(())
}

// ---------- organisational units ----------

#[derive(Deserialize)]
pub struct NewOu {
    name: String,
    parent: String,
}

/// Only DNs that the directory itself listed are accepted.
async fn known_ou(app: &App, dn: &str) -> Res<()> {
    if app.dir.ous().await?.iter().any(|o| o == dn) {
        Ok(())
    } else {
        Err(Error::bad("Unknown organisational unit."))
    }
}

pub async fn ou_create(State(app): State<Shared>, auth: Auth, Json(f): Json<NewOu>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    known_ou(&app, &f.parent).await?;
    let name = f.name.trim();
    if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_alphanumeric() || " -_".contains(c)) {
        return Err(Error::bad("Unit names use letters, digits, spaces, dashes and underscores."));
    }
    app.dir.add_ou(name, &f.parent).await?;
    app.audit_as(&auth, "ou-create", &format!("{name} in {}", f.parent));
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
pub struct OuChange {
    dn: String,
    description: String,
}

pub async fn ou_update(State(app): State<Shared>, auth: Auth, Json(f): Json<OuChange>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    known_ou(&app, &f.dn).await?;
    app.dir.set_ou_description(&f.dn, &line(&f.description, 200)?).await?;
    app.audit_as(&auth, "ou-change", &f.dn);
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct DnQuery {
    #[serde(default)]
    dn: String,
}

pub async fn ou_delete(State(app): State<Shared>, auth: Auth, Query(q): Query<DnQuery>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    known_ou(&app, &q.dn).await?;
    if q.dn == app.dir.people() {
        return Err(Error::bad("The Users unit cannot be deleted."));
    }
    app.dir.delete(&q.dn).await.map_err(|_| Error::bad("Only an empty unit can be deleted."))?;
    app.audit_as(&auth, "ou-delete", &q.dn);
    Ok(StatusCode::NO_CONTENT)
}

// ---------- import and export ----------

fn random_password(min: u32) -> String {
    let mut rng = rand::thread_rng();
    let sets: [&[u8]; 4] = [b"abcdefghijkmnpqrstuvwxyz", b"ABCDEFGHJKLMNPQRSTUVWXYZ", b"23456789", b"-_.!#%"];
    let len = (min as usize).max(16);
    let mut chars: Vec<u8> = sets.iter().map(|s| s[rng.gen_range(0..s.len())]).collect();
    while chars.len() < len {
        let s = sets[rng.gen_range(0..3)];
        chars.push(s[rng.gen_range(0..s.len())]);
    }
    for i in (1..chars.len()).rev() {
        chars.swap(i, rng.gen_range(0..=i));
    }
    String::from_utf8(chars).unwrap_or_default()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Import {
    rows: String,
    ou: String,
    #[serde(default)]
    must_change: bool,
}

pub async fn import(State(app): State<Shared>, auth: Auth, Json(f): Json<Import>) -> Res<Json<Value>> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let policy = app.settings();
    let (mut created, mut failed) = (Vec::new(), Vec::new());
    for row in f.rows.lines().map(str::trim).filter(|l| !l.is_empty()).take(500) {
        let cols: Vec<&str> = row.split(',').map(str::trim).collect();
        let (uid, name) = (cols[0], cols.get(1).copied().unwrap_or(""));
        let mail = cols.get(2).copied().unwrap_or("");
        let given = cols.get(3).copied().unwrap_or("");
        let password = if given.is_empty() { random_password(policy.min_length) } else { given.to_string() };
        let n = NewUser { uid, name, password: &password, ou: &f.ou, admin: false, mail, force_change: f.must_change };
        match add_account(&app, &n).await {
            Ok(()) => created.push(json!({ "uid": uid, "password": if given.is_empty() { password.as_str() } else { "" } })),
            Err(e) => failed.push(json!({ "uid": uid, "reason": e.1 })),
        }
    }
    crate::autogroups::sync(&app).await?;
    app.audit_as(&auth, "users-import", &format!("{} created, {} failed", created.len(), failed.len()));
    Ok(Json(json!({ "created": created, "failed": failed })))
}

fn download(name: &str, kind: &str, body: String) -> Response {
    ([(header::CONTENT_TYPE, format!("{kind}; charset=utf-8")), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))], body).into_response()
}

pub async fn users_csv(State(app): State<Shared>, auth: Auth) -> Res<Response> {
    auth.require_admin()?;
    let settings = app.settings();
    let groups = app.dir.groups().await?;
    let mut out = String::from("user,name,email,phone,title,department,unit,state,groups,expires,last_sign_in\n");
    let time = |t: i64| chrono::DateTime::from_timestamp(t, 0).map(|d| d.format("%Y-%m-%d %H:%M").to_string()).unwrap_or_default();
    for u in app.dir.users().await? {
        let gs: Vec<&str> = groups.iter().filter(|g| g.members.contains(&u.uid)).map(|g| g.cn.as_str()).collect();
        let cells = [
            u.uid.clone(), u.name.clone(), u.mail.clone(), u.phone.clone(), u.title.clone(), u.department.clone(),
            parent_of(&u.dn).to_string(), state_of(&u, &settings).to_string(), gs.join(" "),
            u.expires.map(time).unwrap_or_default(), u.last_login.map(time).unwrap_or_default(),
        ];
        out.push_str(&cells.iter().map(|c| audit::csv_cell(c)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    app.audit_as(&auth, "users-export", "");
    Ok(download("quayhold-users.csv", "text/csv", out))
}

/// The "Attribute Editor": every attribute of one entry, passwords hidden.
pub async fn entry(State(app): State<Shared>, auth: Auth, Query(q): Query<DnQuery>) -> Res<Json<Value>> {
    auth.require_admin()?;
    if !app.dir.contains(&q.dn) {
        return Err(Error::bad("That entry is outside the directory."));
    }
    let e = app.dir.entry(&q.dn).await.map_err(|_| Error::not_found("No such entry."))?.ok_or_else(|| Error::not_found("No such entry."))?;
    let mut names: Vec<&String> = e.attrs.keys().collect();
    names.sort_by_key(|n| n.to_lowercase());
    let attrs: Vec<Value> = names
        .iter()
        .map(|n| {
            let secret = SECRET.contains(&n.to_lowercase().as_str());
            json!({ "name": n, "values": if secret { vec!["(hidden)".to_string()] } else { e.attrs[*n].clone() } })
        })
        .collect();
    Ok(Json(json!({ "dn": e.dn, "attributes": attrs })))
}

fn ldif_line(out: &mut String, name: &str, value: &str) {
    let plain = value.chars().all(|c| (' '..='~').contains(&c)) && !value.starts_with([' ', ':', '<']) && !value.ends_with(' ');
    if plain {
        out.push_str(&format!("{name}: {value}\n"));
    } else {
        use base64::Engine;
        out.push_str(&format!("{name}:: {}\n", base64::engine::general_purpose::STANDARD.encode(value)));
    }
}

pub async fn ldif(State(app): State<Shared>, auth: Auth, Query(q): Query<DnQuery>) -> Res<Response> {
    auth.require_admin()?;
    let dn = if q.dn.is_empty() { app.dir.base.clone() } else { q.dn };
    if !app.dir.contains(&dn) {
        return Err(Error::bad("That entry is outside the directory."));
    }
    let mut out = String::new();
    let entries = app.dir.subtree(&dn).await?;
    for e in &entries {
        ldif_line(&mut out, "dn", &e.dn);
        let mut names: Vec<&String> = e.attrs.keys().filter(|k| !SECRET.contains(&k.to_lowercase().as_str())).collect();
        names.sort();
        for n in names {
            for v in &e.attrs[n] {
                ldif_line(&mut out, n, v);
            }
        }
        out.push('\n');
    }
    app.audit_as(&auth, "directory-export", &format!("{dn} ({} entries)", entries.len()));
    Ok(download("quayhold.ldif", "text/plain", out))
}

// ---------- account creation ----------

/// Hands out numeric IDs that are never reused, so old ACL entries cannot match a new account.
pub async fn next_id(app: &App, attr: &str, floor: u32) -> Res<u32> {
    let file = app.state.join(format!("last-{attr}"));
    let last = std::fs::read_to_string(&file).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let id = floor.max(app.dir.max_id(attr).await? + 1).max(last + 1);
    std::fs::write(file, id.to_string())?;
    Ok(id)
}

pub async fn run(program: &str, args: &[&str]) -> Res<()> {
    let out = tokio::process::Command::new(program).args(args).output().await?;
    if !out.status.success() {
        return Err(anyhow::anyhow!("{program} {args:?}: {}", String::from_utf8_lossy(&out.stderr)).into());
    }
    Ok(())
}

pub async fn make_home(app: &App, uid: &str, uid_number: u32) -> Res<()> {
    let path = app.data.join("homes").join(uid);
    std::fs::create_dir_all(&path)?;
    std::os::unix::fs::chown(&path, Some(uid_number), Some(crate::directory::USERS_GID))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
    let acl = format!("g::---,o::---,d:u::rwx,d:u:{uid_number}:rwx,d:g::---,d:o::---,d:m::rwx");
    run("setfacl", &["-m", &acl, "--", &path.to_string_lossy()]).await
}

pub async fn make_group_folder(app: &App, name: &str, gid: u32) -> Res<()> {
    let path = app.data.join("groups").join(name);
    std::fs::create_dir_all(&path)?;
    std::os::unix::fs::chown(&path, Some(0), Some(gid))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o2770))?;
    let acl = format!("g::rwx,o::---,d:u::rwx,d:g::rwx,d:g:{gid}:rwx,d:o::---,d:m::rwx");
    run("setfacl", &["-m", &acl, "--", &path.to_string_lossy()]).await
}

/// Data of removed accounts is kept, readable by root only.
pub fn archive(app: &App, path: &str) -> Res<()> {
    let from = app.data.join(path);
    if !from.is_dir() {
        return Ok(());
    }
    let dir = app.data.join("archive");
    std::fs::create_dir_all(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let name = format!("{}-{}", path.replace('/', "-"), chrono::Utc::now().format("%Y%m%d%H%M%S%f"));
    std::fs::rename(from, dir.join(name))?;
    Ok(())
}

pub struct NewUser<'a> {
    pub uid: &'a str,
    pub name: &'a str,
    pub password: &'a str,
    pub ou: &'a str,
    pub admin: bool,
    pub mail: &'a str,
    pub force_change: bool,
}

pub async fn create_user(app: &App, n: &NewUser<'_>) -> Res<()> {
    add_account(app, n).await?;
    crate::autogroups::sync(app).await
}

/// Makes the account without bringing the automatic groups up to date, so that an import can do
/// that once for all.
async fn add_account(app: &App, n: &NewUser<'_>) -> Res<()> {
    let (uid, name) = (n.uid, n.name.trim());
    if !valid_name(uid) {
        return Err(Error::bad("User names use a–z, 0–9, dot, dash and underscore, start with a letter, and are not system names."));
    }
    let policy = app.settings();
    settings::check_password(&policy, uid, n.password)?;
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return Err(Error::bad("Enter a full name."));
    }
    let mail = n.mail.trim();
    if !mail.is_empty() && (mail.len() > 254 || !mail.contains('@') || mail.chars().any(|c| c.is_control() || c.is_whitespace())) {
        return Err(Error::bad("That e-mail address is not valid."));
    }
    if app.dir.user(uid).await?.is_some() {
        return Err(Error::bad("That user already exists."));
    }
    if app.dir.group(uid).await?.is_some() {
        return Err(Error::bad("A group already has that name."));
    }
    if !app.dir.ous().await?.iter().any(|o| o == n.ou) {
        return Err(Error::bad("Unknown organisational unit."));
    }
    for d in ["homes", "groups"] {
        std::fs::create_dir_all(app.data.join(d))?;
    }
    let id = next_id(app, "uidNumber", 20000).await?;
    app.dir.add_user(uid, name, n.password, n.ou, id).await?;
    make_home(app, uid, id).await?;
    let mut groups = vec![USERS_GROUP];
    if n.admin {
        groups.push(ADMIN_GROUP);
    }
    for g in groups {
        if let Some(g) = app.dir.group(g).await? {
            app.dir.set_member(&g, uid, true).await?;
        }
    }
    let user = app.dir.user(uid).await?.ok_or_else(|| Error::bad("The account was not created."))?;
    if !mail.is_empty() {
        let p = crate::directory::Profile { name: name.to_string(), mail: mail.to_string(), ..Default::default() };
        app.dir.update_profile(&user, &p).await?;
    }
    settings::remember(app, uid, n.password);
    if n.force_change {
        app.dir.set_password(&user, n.password, true).await?;
    }
    Ok(())
}

pub async fn bootstrap(app: &App, user: &str, password: &str) -> anyhow::Result<()> {
    let _guard = app.write_lock.lock().await;
    app.dir.apply_policy(&app.settings()).await?;
    if app.dir.users().await?.is_empty() {
        create_user(app, &NewUser { uid: user, name: "Administrator", password, ou: &app.dir.people(), admin: true, mail: "", force_change: false })
            .await
            .map_err(|e| anyhow::anyhow!(e.1))?;
    }
    Ok(())
}

