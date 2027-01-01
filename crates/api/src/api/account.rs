//! The signed-in user's own details.
use crate::auth::Auth;
use crate::settings;
use crate::{Error, Res, Shared};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

pub async fn me(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    let s = app.settings();
    let two_factor = app.twofactor.status(&app, &auth.user.uid)?.is_some();
    Ok(Json(json!({
        "twoFactor": two_factor, "mustEnrol": !two_factor && s.requires_two_factor(auth.admin),
        "uid": auth.user.uid, "name": auth.user.name, "admin": auth.admin, "mustChange": auth.user.must_change,
        "cannotChange": auth.user.cannot_change, "csrf": auth.csrf, "server": app.smb_host, "domain": app.domain,
        "minLength": s.min_length, "complexity": s.complexity,
    })))
}

pub async fn two_factor(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    let status = app.twofactor.status(&app, &auth.user.uid)?;
    Ok(Json(json!({
        "enabled": status.is_some(),
        "since": status.as_ref().map(|s| s.since),
        "recoveryLeft": status.as_ref().map(|s| s.recovery_left),
        "required": app.settings().requires_two_factor(auth.admin),
    })))
}

#[derive(Deserialize)]
pub struct Confirmed {
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
}

async fn password_is_right(app: &Shared, auth: &Auth, password: &str) -> Res<()> {
    match app.dir.authenticate(&auth.user.uid, password).await? {
        Some(_) => Ok(()),
        None => Err(Error::bad("The password is wrong.")),
    }
}

/// Hands out a new secret, as text and as a QR code for an authenticator app.
pub async fn two_factor_start(State(app): State<Shared>, auth: Auth, Json(f): Json<Confirmed>) -> Res<Json<Value>> {
    password_is_right(&app, &auth, &f.password).await?;
    if app.twofactor.status(&app, &auth.user.uid)?.is_some() {
        return Err(Error::bad("Two-step sign-in is already on. Turn it off first to set it up again."));
    }
    let secret = app.twofactor.start(&auth.user.uid);
    let uri = format!("otpauth://totp/Quayhold:{}%40{}?secret={secret}&issuer=Quayhold", auth.user.uid, app.domain);
    let qr = qrcode::QrCode::new(uri.as_bytes()).map_err(anyhow::Error::from)?.render::<qrcode::render::svg::Color>().min_dimensions(200, 200).build();
    Ok(Json(json!({ "secret": secret, "uri": uri, "qr": qr })))
}

pub async fn two_factor_confirm(State(app): State<Shared>, auth: Auth, Json(f): Json<Confirmed>) -> Res<Json<Value>> {
    let Some(codes) = app.twofactor.confirm(&app, &auth.user.uid, &f.code)? else {
        return Err(Error::bad("That code is not right. Scan the picture again if the setup was started a while ago."));
    };
    app.audit_as(&auth, "two-factor-on", "");
    Ok(Json(json!({ "recoveryCodes": codes })))
}

pub async fn two_factor_off(State(app): State<Shared>, auth: Auth, Json(f): Json<Confirmed>) -> Res<StatusCode> {
    password_is_right(&app, &auth, &f.password).await?;
    if app.settings().requires_two_factor(auth.admin) {
        return Err(Error::bad("The security policy requires two-step sign-in for your account."));
    }
    app.twofactor.remove(&app, &auth.user.uid)?;
    app.audit_as(&auth, "two-factor-off", "");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct Password {
    current: String,
    password: String,
}

pub async fn change_password(State(app): State<Shared>, auth: Auth, Json(f): Json<Password>) -> Res<StatusCode> {
    let s = app.settings();
    if auth.user.cannot_change {
        return Err(Error::bad("Your account is not allowed to change its password. Ask an administrator."));
    }
    if app.dir.authenticate(&auth.user.uid, &f.current).await?.is_none() {
        return Err(Error::bad("The current password is wrong."));
    }
    let young = auth.user.password_set.is_some_and(|t| t + s.min_age_days as i64 * 86400 > chrono::Utc::now().timestamp());
    if s.min_age_days > 0 && !auth.user.must_change && young {
        return Err(Error::bad(format!("A password can be changed once every {} day(s).", s.min_age_days)));
    }
    settings::check_password(&s, &auth.user.uid, &f.password)?;
    if f.password == f.current || settings::reused(&app, &auth.user.uid, &f.password) {
        return Err(Error::bad("Choose a password you have not used before."));
    }
    app.dir.set_password(&auth.user, &f.password, false).await?;
    settings::remember(&app, &auth.user.uid, &f.password);
    app.audit_as(&auth, "password-change", "");
    Ok(StatusCode::NO_CONTENT)
}

/// The users and groups that permissions can be given to.
pub async fn principals(State(app): State<Shared>, _auth: Auth) -> Res<Json<Value>> {
    let users = app.dir.users().await?;
    let groups = app.dir.groups().await?;
    let auto = crate::autogroups::load(&app)?;
    let list: Vec<Value> = users
        .iter()
        .map(|u| json!({ "kind": "u", "name": u.uid, "display": u.name }))
        .chain(groups.iter().map(|g| json!({ "kind": "g", "name": g.cn, "display": auto.get(&g.cn).map_or_else(|| g.cn.clone(), |e| e.label()),
            "managed": auto.get(&g.cn).is_some_and(|e| crate::autogroups::standard(&g.cn, e)) })))
        .collect();
    Ok(Json(json!(list)))
}

/// How much room the signed-in user's folder and group folders have.
pub async fn storage(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    let mine: Vec<String> = app.dir.groups_of(&auth.user.uid).await?.iter().map(|g| format!("groups/{}", g.cn)).collect();
    let home = format!("homes/{}", auth.user.uid);
    let list: Vec<Value> = crate::quota::usage(&app)
        .folders
        .iter()
        .filter(|f| f.path == home || mine.contains(&f.path))
        .map(|f| json!({ "path": f.path, "used": f.used, "limit": f.limit, "state": f.state() }))
        .collect();
    Ok(Json(json!(list)))
}
