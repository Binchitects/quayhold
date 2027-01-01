//! An OpenID Connect provider for registered apps: authorization code flow, with PKCE, and RS256.
use crate::apps::{self, Entry};
use crate::auth::{client_ip, Auth};
use crate::sso::{self, Grant, Holder, Principal};
use crate::{App, Error, Res, Shared};
use anyhow::{Context, Result};
use axum::extract::{Form, Query, RawQuery, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rsa::RsaPrivateKey;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

const KEY_FILE: &str = "oidc-key.pem";

/// Makes the signing key on first start.
pub fn ensure_key(app: &App) -> Result<()> {
    let path = app.state.join(KEY_FILE);
    if path.exists() {
        return Ok(());
    }
    let key = RsaPrivateKey::new(&mut rand::thread_rng(), 2048)?;
    let pem = key.to_pkcs8_pem(LineEnding::LF)?;
    let tmp = app.state.join("oidc-key.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(pem.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

/// The key and its identifier.
fn key(app: &App) -> Result<(RsaPrivateKey, String)> {
    let pem = std::fs::read_to_string(app.state.join(KEY_FILE)).context("the OpenID Connect key is missing")?;
    let key = RsaPrivateKey::from_pkcs8_pem(&pem).context("the OpenID Connect key is damaged")?;
    let kid = URL_SAFE_NO_PAD.encode(&Sha256::digest(key.n().to_bytes_be())[..12]);
    Ok((key, kid))
}

fn sign(app: &App, claims: &Value) -> Result<String> {
    let (key, kid) = key(app)?;
    let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let body = format!("{}.{}", part(&json!({ "alg": "RS256", "typ": "JWT", "kid": kid })), part(claims));
    // The private-key operation is ring's, which runs in constant time; the `rsa` crate only
    // makes the key and reads its public half (its own signing has an open timing advisory).
    let der = key.to_pkcs8_der()?;
    let pair = RsaKeyPair::from_pkcs8(der.as_bytes()).map_err(|_| anyhow::anyhow!("the OpenID Connect key cannot be used"))?;
    let mut signature = vec![0; pair.public().modulus_len()];
    pair.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), body.as_bytes(), &mut signature).map_err(|_| anyhow::anyhow!("signing failed"))?;
    Ok(format!("{body}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

pub async fn discovery(State(app): State<Shared>) -> Json<Value> {
    let issuer = app.issuer();
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}/jwks"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email", "groups"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "preferred_username", "name", "email", "groups"],
    }))
}

pub async fn jwks(State(app): State<Shared>) -> Res<Json<Value>> {
    let (key, kid) = key(&app)?;
    Ok(Json(json!({ "keys": [{
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
        "n": URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()),
        "e": URL_SAFE_NO_PAD.encode(key.e().to_bytes_be()),
    }] })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Request {
    client_id: String,
    redirect_uri: String,
    response_type: String,
    scope: String,
    state: String,
    nonce: String,
    code_challenge: String,
    code_challenge_method: String,
    prompt: String,
}

fn back(redirect_uri: &str, pairs: &[(&str, &str)]) -> Result<String> {
    let mut url = reqwest::Url::parse(redirect_uri)?;
    url.query_pairs_mut().extend_pairs(pairs.iter().filter(|(_, v)| !v.is_empty()));
    Ok(url.into())
}

/// The request and its app. An unknown client or address is shown to the user and never
/// redirected to; `Err(Ok(address))` reports other mistakes to the client.
fn parse(app: &App, query: &str) -> std::result::Result<(Request, Entry), std::result::Result<String, Error>> {
    let wrong = |m: &str| Err(Error::bad(m));
    let uri: Uri = format!("http://x/?{query}").parse().map_err(|_| wrong("That sign-in request is not valid."))?;
    let Query(r) = Query::<Request>::try_from_uri(&uri).map_err(|_| wrong("That sign-in request is not valid."))?;
    let entry = apps::find(app, &r.client_id).map_err(|e| Err(e.into()))?.ok_or_else(|| wrong("This app is not registered for single sign-on."))?;
    if !entry.redirect_uris.contains(&r.redirect_uri) {
        return Err(wrong("The app asked to return to an address that is not registered for it."));
    }
    let problem = if r.response_type != "code" {
        Some("unsupported_response_type")
    } else if !r.scope.split(' ').any(|s| s == "openid") {
        Some("invalid_scope")
    } else if !r.code_challenge.is_empty() && r.code_challenge_method != "S256" {
        Some("invalid_request")
    } else if r.prompt.split(' ').any(|p| p == "none") {
        Some("login_required")
    } else {
        None
    };
    match problem {
        Some(p) => Err(back(&r.redirect_uri, &[("error", p), ("state", &r.state)]).map_err(|e| e.into())),
        None => Ok((r, entry)),
    }
}

/// Where a client sends the browser. The session cookie is not sent on a visit from elsewhere, so
/// the request goes through the sign-in screen, which continues it from this address.
pub async fn authorize(State(app): State<Shared>, RawQuery(query): RawQuery) -> Res<Response> {
    let query = query.unwrap_or_default();
    let to = match parse(&app, &query) {
        Ok(_) => {
            let mut url = reqwest::Url::parse(&format!("{}/sso", app.origin())).map_err(anyhow::Error::from)?;
            url.query_pairs_mut().append_pair("oidc", &query);
            url.into()
        }
        Err(e) => e?,
    };
    Ok((StatusCode::FOUND, [(header::LOCATION, to)]).into_response())
}

#[derive(Deserialize)]
pub struct Continue {
    query: String,
}

/// Called by the sign-in screen for a signed-in user: where to send the browser back to.
pub async fn resume(State(app): State<Shared>, auth: Auth, Json(f): Json<Continue>) -> Res<Json<Value>> {
    let (r, entry) = match parse(&app, &f.query) {
        Ok(v) => v,
        Err(e) => return Ok(Json(json!({ "location": e? }))),
    };
    let who = sso::principal(&app, &auth.user.uid).await?.ok_or_else(Error::forbidden)?;
    if !entry.allows(&who) {
        app.record(&auth.user.uid, &auth.ip, "app-refused", &entry.id, false);
        return Err(Error(StatusCode::FORBIDDEN, format!("Your account may not open {}. Ask an administrator for access.", entry.name)));
    }
    let holder = Holder { app: entry.id.clone(), uid: auth.user.uid.clone(), session: auth.session.clone() };
    let code = app.sso.code(holder, Grant::Oidc { redirect_uri: r.redirect_uri.clone(), nonce: r.nonce, challenge: r.code_challenge });
    Ok(Json(json!({ "location": back(&r.redirect_uri, &[("code", &code), ("state", &r.state)])? })))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct TokenRequest {
    grant_type: String,
    code: String,
    redirect_uri: String,
    client_id: String,
    client_secret: String,
    code_verifier: String,
}

fn refuse(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({ "error": error }))).into_response()
}

fn basic(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Basic ")?;
    let text = String::from_utf8(STANDARD.decode(value).ok()?).ok()?;
    let (id, secret) = text.split_once(':')?;
    let plain = |s: &str| percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned();
    Some((plain(id), plain(secret)))
}

fn claims(who: &Principal) -> Value {
    let u = &who.user;
    let mut c = json!({ "sub": u.uid, "preferred_username": u.uid, "name": u.name, "groups": who.listed_groups() });
    if !u.mail.is_empty() {
        c["email"] = u.mail.clone().into();
    }
    c
}

pub async fn token(State(app): State<Shared>, headers: HeaderMap, Form(f): Form<TokenRequest>) -> Res<Response> {
    let (id, secret) = basic(&headers).unwrap_or_else(|| (f.client_id.clone(), f.client_secret.clone()));
    // Secrets are long random strings; comparing their hashes reveals nothing usable.
    let Some(entry) = apps::find(&app, &id)?.filter(|e| !e.secret.is_empty() && e.secret == sso::digest(&secret)) else {
        app.record(&id, &client_ip(&headers), "app-sign-in", "wrong client secret", false);
        return Ok(refuse(StatusCode::UNAUTHORIZED, "invalid_client"));
    };
    if f.grant_type != "authorization_code" {
        return Ok(refuse(StatusCode::BAD_REQUEST, "unsupported_grant_type"));
    }
    let invalid = || Ok(refuse(StatusCode::BAD_REQUEST, "invalid_grant"));
    let Some((holder, Grant::Oidc { redirect_uri, nonce, challenge })) = app.sso.redeem(&f.code) else { return invalid() };
    let proven = challenge.is_empty() || URL_SAFE_NO_PAD.encode(Sha256::digest(f.code_verifier.as_bytes())) == challenge;
    if holder.app != entry.id || redirect_uri != f.redirect_uri || !proven {
        return invalid();
    }
    let Some((_, who)) = sso::holder(&app, &holder).await? else { return invalid() };
    let now = chrono::Utc::now().timestamp();
    let life = sso::TOKEN_LIFE.as_secs();
    let mut id_token = claims(&who);
    for (k, v) in [("iss", json!(app.issuer())), ("aud", json!(entry.id)), ("iat", json!(now)), ("exp", json!(now + life as i64))] {
        id_token[k] = v;
    }
    if !nonce.is_empty() {
        id_token["nonce"] = nonce.into();
    }
    let id_token = sign(&app, &id_token)?;
    app.record(&who.user.uid, &client_ip(&headers), "app-sign-in", &entry.id, true);
    let access = app.sso.token(holder);
    Ok(Json(json!({ "access_token": access, "token_type": "Bearer", "expires_in": life, "id_token": id_token })).into_response())
}

pub async fn userinfo(State(app): State<Shared>, headers: HeaderMap) -> Res<Response> {
    let token = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    if let Some(holder) = token.and_then(|t| app.sso.token_holder(t)) {
        if let Some((_, who)) = sso::holder(&app, &holder).await? {
            return Ok(Json(claims(&who)).into_response());
        }
    }
    Ok((StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")]).into_response())
}
