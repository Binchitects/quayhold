//! Sessions, sign-in throttling and CSRF protection.
use crate::directory::{User, ADMIN_GROUP, USERS_GID};
use crate::fsops::Creds;
use crate::{Error, Res, Shared};
use axum::Json;
use axum::extract::{FromRequestParts, State};
use axum::http::{header, request::Parts, HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use rand::RngCore;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const COOKIE: &str = "__Host-qh";

struct Session {
    uid: String,
    csrf: String,
    expires: Instant,
    /// Identifier safe to show to administrators, unlike the cookie value.
    public: String,
    ip: String,
    started: i64,
    seen: i64,
}

pub struct SessionInfo {
    pub public: String,
    pub uid: String,
    pub ip: String,
    pub started: i64,
    pub seen: i64,
}

/// The client address as reported by the reverse proxy (the last hop it added).
pub fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .map(|v| v.trim().chars().filter(|c| c.is_ascii_hexdigit() || ".:".contains(*c)).take(45).collect())
        .unwrap_or_default()
}

#[derive(Default)]
pub struct Sessions {
    live: Mutex<HashMap<String, Session>>,
    failures: Mutex<HashMap<String, (u32, Instant)>>,
}

impl Sessions {
    pub fn clear(&self) {
        self.live.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub fn drop_user(&self, uid: &str) {
        self.live.lock().unwrap_or_else(|e| e.into_inner()).retain(|_, s| s.uid != uid);
    }
    pub fn list(&self) -> Vec<SessionInfo> {
        let mut v: Vec<SessionInfo> = self
            .live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|s| s.expires > Instant::now())
            .map(|s| SessionInfo { public: s.public.clone(), uid: s.uid.clone(), ip: s.ip.clone(), started: s.started, seen: s.seen })
            .collect();
        v.sort_by(|a, b| b.seen.cmp(&a.seen));
        v
    }
    /// Whose session this is, while it lasts.
    pub fn owner(&self, public: &str) -> Option<String> {
        self.live.lock().unwrap_or_else(|e| e.into_inner()).values().find(|s| s.public == public && s.expires > Instant::now()).map(|s| s.uid.clone())
    }
    pub fn revoke(&self, public: &str) -> bool {
        let mut live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let before = live.len();
        live.retain(|_, s| s.public != public);
        live.len() != before
    }
    pub fn count(&self) -> usize {
        self.live.lock().unwrap_or_else(|e| e.into_inner()).values().filter(|s| s.expires > Instant::now()).count()
    }
}

fn random() -> String {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn cookie_value(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

/// The signed-in user. Account state and groups are re-read on every request, and every request
/// that changes something must carry the session's CSRF token.
pub struct Auth {
    pub user: User,
    pub admin: bool,
    pub creds: Creds,
    pub csrf: String,
    pub ip: String,
    /// The public identifier of this session.
    pub session: String,
}

impl Auth {
    pub fn require_admin(&self) -> Res<()> {
        if self.admin {
            Ok(())
        } else {
            Err(Error::forbidden())
        }
    }
}

fn signed_out() -> Response {
    Error(StatusCode::UNAUTHORIZED, "Sign in to continue.".into()).into_response()
}

impl FromRequestParts<Shared> for Auth {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, app: &Shared) -> Result<Self, Response> {
        let id = cookie_value(&parts.headers).ok_or_else(signed_out)?;
        let ip = client_ip(&parts.headers);
        let (uid, csrf, session) = {
            let mut live = app.sessions.live.lock().unwrap_or_else(|e| e.into_inner());
            let s = live.get_mut(id).filter(|s| s.expires > Instant::now()).ok_or_else(signed_out)?;
            s.seen = chrono::Utc::now().timestamp();
            (s.uid.clone(), s.csrf.clone(), s.public.clone())
        };
        if !matches!(parts.method, Method::GET | Method::HEAD) && parts.headers.get("x-csrf").and_then(|v| v.to_str().ok()) != Some(csrf.as_str()) {
            return Err(Error(StatusCode::FORBIDDEN, "This page has expired. Reload it and try again.".into()).into_response());
        }
        let fail = |e: anyhow::Error| Error::from(e).into_response();
        let now = chrono::Utc::now().timestamp();
        let user = app
            .dir
            .user(&uid)
            .await
            .map_err(fail)?
            .filter(|u| !u.disabled && !u.admin_lock && u.expires.is_none_or(|t| t > now))
            .ok_or_else(signed_out)?;
        // Until a forced password change is done, only these are reachable.
        if user.must_change && !matches!(parts.uri.path(), "/me" | "/password" | "/logout") {
            return Err(Error(StatusCode::FORBIDDEN, "Change your password to continue.".into()).into_response());
        }
        let mine: Vec<_> = app.dir.groups().await.map_err(fail)?.into_iter().filter(|g| g.members.contains(&uid)).collect();
        let admin = mine.iter().any(|g| g.cn == ADMIN_GROUP);
        // Where policy demands two-step sign-in, setting it up comes before anything else.
        if app.settings().requires_two_factor(admin)
            && !matches!(parts.uri.path(), "/me" | "/password" | "/logout" | "/me/two-factor" | "/me/two-factor/start" | "/me/two-factor/confirm")
            && app.twofactor.status(app, &uid).map_err(fail)?.is_none()
        {
            return Err(Error(StatusCode::FORBIDDEN, "Set up two-step sign-in to continue.".into()).into_response());
        }
        let creds = Creds {
            uid: user.uid_number,
            gid: USERS_GID,
            groups: mine.iter().map(|g| g.gid).chain([USERS_GID]).collect(),
        };
        Ok(Auth { user, admin, creds, csrf, ip, session })
    }
}

#[derive(Deserialize)]
pub struct Login {
    username: String,
    password: String,
    /// The one-time or recovery code, for accounts with two-step sign-in.
    #[serde(default)]
    code: String,
}

pub async fn login(State(app): State<Shared>, headers: HeaderMap, Json(f): Json<Login>) -> Res<Response> {
    let name = f.username.trim().to_lowercase();
    let ip = client_ip(&headers);
    let policy = app.settings();
    // Failures are forgotten after the reset window; a reached threshold holds for the lockout duration.
    let window = Duration::from_secs(60 * policy.lockout_window as u64);
    let duration = match policy.lockout_minutes {
        0 => window,
        m => Duration::from_secs(60 * m as u64),
    };
    let locked = policy.lockout_threshold > 0 && {
        let mut failures = app.sessions.failures.lock().unwrap_or_else(|e| e.into_inner());
        let threshold = policy.lockout_threshold;
        failures.retain(|_, (n, t)| t.elapsed() < if *n >= threshold { duration } else { window });
        failures.get(&name).is_some_and(|(n, _)| *n >= threshold)
    };
    if locked {
        app.record(&name, &ip, "login-blocked", "too many failed attempts", false);
        return Err(Error(StatusCode::TOO_MANY_REQUESTS, "Too many failed attempts. Try again later or ask an administrator to unlock the account.".into()));
    }
    let count_failure = || {
        if crate::directory::valid_name(&name) {
            let mut failures = app.sessions.failures.lock().unwrap_or_else(|e| e.into_inner());
            let entry = failures.entry(name.clone()).or_insert((0, Instant::now()));
            *entry = (entry.0 + 1, Instant::now());
        }
    };
    let Some(user) = app.dir.authenticate(&name, &f.password).await? else {
        count_failure();
        app.record(&name, &ip, "login-failed", "", false);
        return Err(Error(StatusCode::UNAUTHORIZED, "Wrong user name or password.".into()));
    };
    // Failures are only forgotten once every step has passed, so codes cannot be guessed freely
    // by someone who has the password.
    if app.twofactor.status(&app, &user.uid)?.is_some() {
        let need = |message: &str| (StatusCode::UNAUTHORIZED, Json(serde_json::json!({ "error": message, "needCode": true }))).into_response();
        if f.code.trim().is_empty() {
            return Ok(need("Enter the code from your authenticator app."));
        }
        if !app.twofactor.verify(&app, &user.uid, &f.code)? {
            count_failure();
            app.record(&name, &ip, "login-failed", "wrong sign-in code", false);
            return Ok(need("That code is not right. Codes change every 30 seconds and work once."));
        }
    }
    app.sessions.failures.lock().unwrap_or_else(|e| e.into_inner()).remove(&name);
    let id = random();
    let csrf = random();
    {
        let mut live = app.sessions.live.lock().unwrap_or_else(|e| e.into_inner());
        live.retain(|_, s| s.expires > Instant::now());
        let now = chrono::Utc::now().timestamp();
        live.insert(
            id.clone(),
            Session {
                uid: user.uid.clone(),
                csrf: csrf.clone(),
                expires: Instant::now() + Duration::from_secs(3600 * policy.session_hours as u64),
                public: random()[..16].to_string(),
                ip: ip.clone(),
                started: now,
                seen: now,
            },
        );
    }
    app.record(&user.uid, &ip, "login", "", true);
    let cookie = format!("{COOKIE}={id}; Path=/; HttpOnly; Secure; SameSite=Strict");
    Ok(([(header::SET_COOKIE, cookie)], Json(serde_json::json!({ "csrf": csrf }))).into_response())
}

pub async fn logout(State(app): State<Shared>, _auth: Auth, headers: HeaderMap) -> Res<Response> {
    if let Some(id) = cookie_value(&headers) {
        app.sessions.live.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    }
    let cookie = format!("{COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0");
    Ok(([(header::SET_COOKIE, cookie)], StatusCode::NO_CONTENT).into_response())
}
