//! Single sign-on. The main session cookie never leaves the main address: a signed-in user is
//! handed to an app with a single-use code, and everything an app holds ends with that session.
use crate::apps::{self, Entry};
use crate::auth::{client_ip, Auth};
use crate::directory::{User, ADMIN_GROUP};
use crate::{App, Error, Res, Shared};
use anyhow::Result;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Both live on the app's own host.
const COOKIE: &str = "__Host-qhapp";
const STATE_COOKIE: &str = "__Host-qhstate";
const CODE_LIFE: Duration = Duration::from_secs(60);
pub const TOKEN_LIFE: Duration = Duration::from_secs(3600);
/// How long account state and groups are reused; the proxy asks once for every request.
const PRINCIPAL_LIFE: Duration = Duration::from_secs(10);

pub fn random() -> String {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn digest(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// What a code may be exchanged for.
pub enum Grant {
    /// A session on a protected app, for the browser that holds `state`.
    Proxy { state: String },
    /// Tokens for an OpenID Connect client.
    Oidc { redirect_uri: String, nonce: String, challenge: String },
}

/// Who something was issued to: an app, and the main session it hangs from.
#[derive(Clone)]
pub struct Holder {
    pub app: String,
    pub uid: String,
    pub session: String,
}

struct Held<T> {
    holder: Holder,
    value: T,
    expires: Instant,
}

struct Shelf<T>(Mutex<HashMap<String, Held<T>>>);

impl<T> Default for Shelf<T> {
    fn default() -> Self {
        Shelf(Mutex::default())
    }
}

impl<T> Shelf<T> {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Held<T>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn put(&self, holder: Holder, value: T, life: Duration) -> String {
        let key = random();
        let mut all = self.lock();
        all.retain(|_, h| h.expires > Instant::now());
        all.insert(key.clone(), Held { holder, value, expires: Instant::now() + life });
        key
    }
}

#[derive(Default)]
pub struct Sso {
    codes: Shelf<Grant>,
    /// Sessions on protected apps.
    cookies: Shelf<()>,
    /// OpenID Connect access tokens.
    tokens: Shelf<()>,
    principals: Mutex<HashMap<String, (Instant, Principal)>>,
}

impl Sso {
    pub fn code(&self, holder: Holder, grant: Grant) -> String {
        self.codes.put(holder, grant, CODE_LIFE)
    }

    /// A code is gone once anyone has tried it.
    pub fn redeem(&self, code: &str) -> Option<(Holder, Grant)> {
        let held = self.codes.lock().remove(code)?;
        (held.expires > Instant::now()).then_some((held.holder, held.value))
    }

    pub fn token(&self, holder: Holder) -> String {
        self.tokens.put(holder, (), TOKEN_LIFE)
    }

    pub fn token_holder(&self, token: &str) -> Option<Holder> {
        self.tokens.lock().get(token).filter(|h| h.expires > Instant::now()).map(|h| h.holder.clone())
    }

    pub fn drop_app(&self, app: &str) {
        self.codes.lock().retain(|_, h| h.holder.app != app);
        self.cookies.lock().retain(|_, h| h.holder.app != app);
        self.tokens.lock().retain(|_, h| h.holder.app != app);
    }
}

#[derive(Clone)]
pub struct Principal {
    pub user: User,
    pub groups: Vec<String>,
    pub admin: bool,
}

impl Principal {
    /// The groups told to apps. The server's "everyone except" group of each user and group is
    /// left out: with many accounts the list would not fit in a request header. Apps can ask LDAP
    /// for those, and access rules still see them.
    pub fn listed_groups(&self) -> Vec<&str> {
        self.groups.iter().map(String::as_str).filter(|g| !g.starts_with(crate::autogroups::PREFIX)).collect()
    }
}

/// The account behind a session, or nothing if it may not be used now. The same rules as for the
/// web app: disabled, expired, a pending password change or a missing required second step.
pub async fn principal(app: &App, uid: &str) -> Result<Option<Principal>> {
    let cached = app.sso.principals.lock().unwrap_or_else(|e| e.into_inner()).get(uid).filter(|(t, _)| t.elapsed() < PRINCIPAL_LIFE).map(|(_, p)| p.clone());
    let who = match cached {
        Some(p) => p,
        None => {
            let Some(user) = app.dir.user(uid).await? else { return Ok(None) };
            let groups: Vec<String> = app.dir.groups_of(uid).await?.into_iter().map(|g| g.cn).collect();
            let who = Principal { admin: groups.iter().any(|g| g == ADMIN_GROUP), user, groups };
            app.sso.principals.lock().unwrap_or_else(|e| e.into_inner()).insert(uid.to_string(), (Instant::now(), who.clone()));
            who
        }
    };
    let u = &who.user;
    let now = chrono::Utc::now().timestamp();
    if u.disabled || u.admin_lock || u.must_change || u.expires.is_some_and(|t| t <= now) {
        return Ok(None);
    }
    if app.settings().requires_two_factor(who.admin) && app.twofactor.status(app, uid)?.is_none() {
        return Ok(None);
    }
    Ok(Some(who))
}

/// The account a code or token belongs to, if its session is still open and it may still use the app.
pub async fn holder(app: &App, holder: &Holder) -> Result<Option<(Entry, Principal)>> {
    if app.sessions.owner(&holder.session).as_deref() != Some(holder.uid.as_str()) {
        return Ok(None);
    }
    let Some(entry) = apps::find(app, &holder.app)? else { return Ok(None) };
    Ok(principal(app, &holder.uid).await?.filter(|who| entry.allows(who)).map(|who| (entry, who)))
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|c| c.trim().strip_prefix(name)?.strip_prefix('='))
}

/// A path on the same host; anything else becomes the front page.
fn local_path(path: &str) -> &str {
    let ok = path.starts_with('/') && !path.starts_with("//") && path.len() <= 2000 && !path.chars().any(|c| c == '\\' || c.is_control() || !c.is_ascii());
    if ok {
        path
    } else {
        "/"
    }
}

fn redirect(to: &str, cookies: &[String]) -> Response {
    let mut res = StatusCode::FOUND.into_response();
    let headers = res.headers_mut();
    if let Ok(v) = HeaderValue::from_str(to) {
        headers.insert(header::LOCATION, v);
    }
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            headers.append(header::SET_COOKIE, v);
        }
    }
    res
}

fn encode(pairs: &[(&str, &str)]) -> String {
    let mut url = reqwest::Url::parse("http://x/").expect("a fixed address");
    url.query_pairs_mut().extend_pairs(pairs);
    url.query().unwrap_or_default().to_string()
}

/// Traefik asks this before every request to a protected app. A success lets the request through
/// with the identity headers; anything else is sent to the browser as it is.
pub async fn forward(State(app): State<Shared>, Path(id): Path<String>, headers: HeaderMap) -> Res<Response> {
    let held = cookie(&headers, COOKIE).and_then(|key| app.sso.cookies.lock().get(key).filter(|h| h.expires > Instant::now()).map(|h| h.holder.clone()));
    if let Some(h) = held.filter(|h| h.app == id) {
        if app.sessions.owner(&h.session).as_deref() == Some(h.uid.as_str()) {
            let Some((_, who)) = holder(&app, &h).await? else {
                return Ok((StatusCode::FORBIDDEN, "Your account may not open this app.").into_response());
            };
            let mut res = StatusCode::OK.into_response();
            let groups = who.listed_groups().join(",");
            for (name, value) in [("remote-user", &who.user.uid), ("remote-name", &who.user.name), ("remote-email", &who.user.mail), ("remote-groups", &groups)] {
                if let Ok(v) = HeaderValue::from_bytes(value.as_bytes()) {
                    res.headers_mut().insert(name, v);
                }
            }
            return Ok(res);
        }
    }
    let method = headers.get("x-forwarded-method").and_then(|v| v.to_str().ok()).unwrap_or("GET");
    if method != "GET" && method != "HEAD" {
        return Ok((StatusCode::UNAUTHORIZED, "Sign in again, then repeat what you were doing.").into_response());
    }
    let path = local_path(headers.get("x-forwarded-uri").and_then(|v| v.to_str().ok()).unwrap_or("/"));
    // Kept across the several requests a page makes at once, so their redirects agree.
    let state = cookie(&headers, STATE_COOKIE).filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())).map(str::to_string).unwrap_or_else(random);
    let to = format!("{}/sso?{}", app.origin(), encode(&[("app", &id), ("state", &state), ("rd", path)]));
    Ok(redirect(&to, &[format!("{STATE_COOKIE}={state}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600")]))
}

#[derive(Deserialize)]
pub struct Handover {
    app: String,
    state: String,
    #[serde(default)]
    rd: String,
}

/// Called by the sign-in screen for a signed-in user: where to send the browser back to.
pub async fn authorize(State(app): State<Shared>, auth: Auth, Json(f): Json<Handover>) -> Res<Json<Value>> {
    let entry = apps::find(&app, &f.app)?.filter(|e| e.protect).ok_or_else(|| Error::not_found("No such app."))?;
    let who = principal(&app, &auth.user.uid).await?.ok_or_else(Error::forbidden)?;
    if !entry.allows(&who) {
        app.record(&auth.user.uid, &auth.ip, "app-refused", &entry.id, false);
        return Err(Error(StatusCode::FORBIDDEN, format!("Your account may not open {}. Ask an administrator for access.", entry.name)));
    }
    let holder = Holder { app: entry.id.clone(), uid: auth.user.uid.clone(), session: auth.session.clone() };
    let code = app.sso.code(holder, Grant::Proxy { state: f.state.clone() });
    let query = encode(&[("code", &code), ("state", &f.state), ("rd", local_path(&f.rd))]);
    Ok(Json(json!({ "location": format!("https://{}{}/_quayhold/callback?{query}", entry.host(&app), app.port_suffix()) })))
}

#[derive(Deserialize)]
pub struct Callback {
    code: String,
    state: String,
    #[serde(default)]
    rd: String,
}

/// Reached on the app's own host: exchanges the code for that host's session cookie.
pub async fn callback(State(app): State<Shared>, headers: HeaderMap, Query(q): Query<Callback>) -> Res<Response> {
    let failed = || Error(StatusCode::BAD_REQUEST, "That sign-in link has expired. Open the app again.".into());
    let (holder_, grant) = app.sso.redeem(&q.code).ok_or_else(failed)?;
    let Grant::Proxy { state } = grant else { return Err(failed()) };
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(|h| h.split(':').next().unwrap_or_default().to_ascii_lowercase()).unwrap_or_default();
    let (entry, who) = holder(&app, &holder_).await?.ok_or_else(failed)?;
    // The state cookie ties the code to the browser that asked, so nobody can be signed in as someone else.
    if host != entry.host(&app) || q.state != state || cookie(&headers, STATE_COOKIE) != Some(state.as_str()) {
        return Err(failed());
    }
    let life = Duration::from_secs(3600 * app.settings().session_hours as u64);
    let key = app.sso.cookies.put(holder_, (), life);
    app.record(&who.user.uid, &client_ip(&headers), "app-sign-in", &entry.id, true);
    Ok(redirect(
        local_path(&q.rd),
        &[
            format!("{COOKIE}={key}; Path=/; HttpOnly; Secure; SameSite=Lax"),
            format!("{STATE_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"),
        ],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_paths_stay_on_the_host() {
        assert_eq!(local_path("/a/b?c=d"), "/a/b?c=d");
        for bad in ["//evil.example", "https://evil.example", "/\\evil.example", "/a\r\nX: y", ""] {
            assert_eq!(local_path(bad), "/", "{bad}");
        }
    }

    #[test]
    fn codes_work_once() {
        let sso = Sso::default();
        let code = sso.code(Holder { app: "a".into(), uid: "u".into(), session: "s".into() }, Grant::Proxy { state: "x".into() });
        assert!(sso.redeem(&code).is_some());
        assert!(sso.redeem(&code).is_none());
    }
}
