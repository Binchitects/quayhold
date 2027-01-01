//! The team app portal: internal tools registered under their own name, routed by Traefik with
//! the server certificate, and signed in to with the Quayhold account.
use crate::api::admin;
use crate::auth::Auth;
use crate::{sso, App, Error, Res, Shared};
use anyhow::{Context, Result};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;

/// Names the server itself uses under its domain.
const RESERVED: [&str; 5] = ["files", "ldap", "smb", "ns", "www"];
/// Containers of this stack. Traefik can reach them, so no app may point at them.
const INTERNAL: [&str; 8] = ["traefik", "ldap", "samba", "files", "web", "api", "dns", "store"];

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Entry {
    /// The single DNS label of the app, and its OpenID Connect client id.
    pub id: String,
    pub name: String,
    pub description: String,
    /// Where Traefik sends requests. Empty for a tool that has its own address.
    pub upstream: String,
    /// The address of a tool with its own address.
    pub url: String,
    /// Require sign-in at the proxy and pass the user to the tool in headers.
    pub protect: bool,
    pub everyone: bool,
    pub users: Vec<String>,
    pub groups: Vec<String>,
    /// Exact addresses OpenID Connect may return to. Empty turns OpenID Connect off.
    pub redirect_uris: Vec<String>,
    /// SHA-256 of the client secret.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub secret: String,
}

impl Entry {
    /// Administrators may open every app.
    pub fn allows(&self, who: &sso::Principal) -> bool {
        self.everyone || who.admin || self.users.contains(&who.user.uid) || self.groups.iter().any(|g| who.groups.contains(g))
    }

    pub fn host(&self, app: &App) -> String {
        format!("{}.{}", self.id, app.domain)
    }

    pub fn address(&self, app: &App) -> String {
        if self.upstream.is_empty() {
            self.url.clone()
        } else {
            format!("https://{}{}/", self.host(app), app.port_suffix())
        }
    }
}

pub fn load(app: &App) -> Result<Vec<Entry>> {
    match std::fs::read(app.state.join("apps.json")) {
        Ok(b) => serde_json::from_slice(&b).context("apps.json is damaged"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

pub fn find(app: &App, id: &str) -> Result<Option<Entry>> {
    Ok(load(app)?.into_iter().find(|e| e.id == id))
}

fn save(app: &App, all: &[Entry]) -> Result<()> {
    let tmp = app.state.join("apps.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(&serde_json::to_vec_pretty(all)?)?;
    f.sync_all()?;
    std::fs::rename(tmp, app.state.join("apps.json"))?;
    Ok(())
}

// ---------- validation ----------

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-')
        && !RESERVED.contains(&id)
}

/// `http://host:port` or `https://host:port`, and nothing that names this stack or this machine's
/// loopback. Single-label and `_`-suffixed names are how containers find each other, so both are refused.
fn upstream(text: &str) -> Option<String> {
    let url = reqwest::Url::parse(text.trim()).ok()?;
    let bare = matches!(url.scheme(), "http" | "https") && url.path() == "/" && url.query().is_none() && url.fragment().is_none() && url.username().is_empty() && url.password().is_none();
    let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    let safe = match host.trim_matches(['[', ']']).parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(ip) => !ip.is_loopback() && !ip.is_unspecified(),
        Err(_) => {
            let last = host.rsplit('.').next().unwrap_or_default();
            host.contains('.') && !last.contains('_') && last != "localhost" && !INTERNAL.contains(&host.as_str()) && host.bytes().all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
        }
    };
    (bare && safe).then(|| url.as_str().trim_end_matches('/').to_string())
}

/// The IPv4 networks this container is attached to, which are the stack's internal ones.
fn own_networks() -> Vec<(u32, u32)> {
    let table = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    // Columns: interface, destination, gateway, ..., mask; addresses are little-endian hex.
    let word = |s: &str| u32::from_str_radix(s, 16).map(u32::swap_bytes).ok();
    table
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (destination, gateway, mask) = (word(f.get(1)?)?, word(f.get(2)?)?, word(f.get(7)?)?);
            (gateway == 0 && mask != 0).then_some((destination, mask))
        })
        .collect()
}

/// Whether an upstream is, or resolves to, a container of this stack.
async fn reaches_stack(upstream: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(upstream) else { return true };
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']).to_string();
    // Names this server cannot resolve are left to Traefik; containers' names always resolve.
    let Ok(addresses) = tokio::net::lookup_host((host, url.port_or_known_default().unwrap_or(80))).await else { return false };
    let networks = own_networks();
    addresses.map(|a| a.ip().to_canonical()).any(|ip| match ip {
        IpAddr::V4(v4) => ip.is_loopback() || networks.iter().any(|(net, mask)| u32::from(v4) & mask == *net),
        IpAddr::V6(_) => ip.is_loopback(),
    })
}

fn web_address(text: &str) -> bool {
    text.len() <= 500 && !text.chars().any(|c| c.is_whitespace() || c.is_control()) && reqwest::Url::parse(text).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some() && u.fragment().is_none())
}

async fn check(e: &mut Entry) -> Res<()> {
    e.name = e.name.trim().to_string();
    e.description = e.description.trim().to_string();
    if e.name.is_empty() || e.name.len() > 60 || e.description.len() > 200 {
        return Err(Error::bad("Give the app a name of up to 60 characters and a description of up to 200."));
    }
    if e.upstream.trim().is_empty() {
        e.upstream.clear();
        e.protect = false;
        e.url = e.url.trim().to_string();
        if !web_address(&e.url) {
            return Err(Error::bad("Enter the address of the tool, starting with http:// or https://."));
        }
    } else {
        e.upstream = upstream(&e.upstream).ok_or_else(|| Error::bad("Enter where the tool runs as http://host:port, using an IP address or a full host name. This server's own services cannot be published."))?;
        if reaches_stack(&e.upstream).await {
            return Err(Error::bad("That address belongs to this server's own services, which cannot be published."));
        }
        e.url.clear();
    }
    e.redirect_uris = e.redirect_uris.iter().map(|u| u.trim().to_string()).filter(|u| !u.is_empty()).collect();
    if e.redirect_uris.len() > 10 || !e.redirect_uris.iter().all(|u| web_address(u)) {
        return Err(Error::bad("Redirect addresses start with http:// or https:// and have no # part; at most ten."));
    }
    if e.everyone {
        e.users.clear();
        e.groups.clear();
    }
    Ok(())
}

// ---------- Traefik ----------

const IDENTITY: [&str; 4] = ["Remote-User", "Remote-Name", "Remote-Email", "Remote-Groups"];

/// Traefik polls this for the routes of the registered apps. It is reachable only inside the stack.
pub async fn routes(State(app): State<Shared>) -> Res<Json<Value>> {
    let mut routers = Map::new();
    let mut middlewares = Map::new();
    let mut services = Map::new();
    services.insert("sso".into(), json!({ "loadBalancer": { "servers": [{ "url": "http://api:8080" }] } }));
    for e in load(&app)?.into_iter().filter(|e| !e.upstream.is_empty()) {
        let host = e.host(&app);
        let name = format!("app-{}", e.id);
        // Either way, identity headers sent by the browser never reach the tool. Both spellings,
        // because many tools read "-" and "_" in header names as the same thing.
        let blank: std::collections::BTreeMap<String, &str> = IDENTITY.iter().flat_map(|h| [h.to_string(), h.replace('-', "_")]).map(|h| (h, "")).collect();
        let strip = format!("strip-{}", e.id);
        middlewares.insert(strip.clone(), json!({ "headers": { "customRequestHeaders": blank } }));
        let mut chain = vec![strip];
        if e.protect {
            middlewares.insert(name.clone(), json!({ "forwardAuth": { "address": format!("http://api:8080/sso/forward/{}", e.id), "authResponseHeaders": IDENTITY } }));
            chain.push(name.clone());
        }
        routers.insert(name.clone(), json!({ "entryPoints": ["https"], "rule": format!("Host(`{host}`)"), "service": name, "priority": 1000, "tls": {}, "middlewares": chain }));
        routers.insert(format!("sso-{}", e.id), json!({ "entryPoints": ["https"], "rule": format!("Host(`{host}`) && PathPrefix(`/_quayhold/`)"), "service": "sso", "priority": 2000, "tls": {} }));
        services.insert(name, json!({ "loadBalancer": { "servers": [{ "url": e.upstream }] } }));
    }
    let mut http = Map::new();
    http.insert("services".into(), services.into());
    // Traefik rejects empty sections.
    if !routers.is_empty() {
        http.insert("routers".into(), routers.into());
        http.insert("middlewares".into(), middlewares.into());
    }
    Ok(Json(json!({ "http": http })))
}

// ---------- API ----------

/// The apps the signed-in user may open.
pub async fn portal(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    let Some(who) = sso::principal(&app, &auth.user.uid).await? else { return Err(Error::forbidden()) };
    let mut list: Vec<Entry> = load(&app)?.into_iter().filter(|e| e.allows(&who)).collect();
    list.sort_by_key(|e| e.name.to_lowercase());
    let list: Vec<Value> = list.iter().map(|e| json!({ "id": e.id, "name": e.name, "description": e.description, "address": e.address(&app) })).collect();
    Ok(Json(json!(list)))
}

fn view(app: &App, e: &Entry) -> Value {
    let mut v = json!(e);
    let o = v.as_object_mut().expect("an entry is an object");
    o.remove("secret");
    o.insert("address".into(), e.address(app).into());
    v
}

pub async fn list(State(app): State<Shared>, auth: Auth) -> Res<Json<Value>> {
    auth.require_admin()?;
    let apps: Vec<Value> = load(&app)?.iter().map(|e| view(&app, e)).collect();
    Ok(Json(json!({ "apps": apps, "domain": app.domain, "issuer": app.issuer() })))
}

/// Sign-in return addresses that name a host under the old domain get the new one.
pub fn domain_changed(app: &App, old: &str, new: &str) -> Result<()> {
    let mut all = load(app)?;
    let mut changed = false;
    for uri in all.iter_mut().flat_map(|e| &mut e.redirect_uris) {
        let Some((scheme, rest)) = uri.split_once("://") else { continue };
        let end = rest.find([':', '/', '?']).unwrap_or(rest.len());
        let (host, tail) = rest.split_at(end);
        let Some(label) = host.strip_suffix(old).filter(|l| l.is_empty() || l.ends_with('.')) else { continue };
        *uri = format!("{scheme}://{label}{new}{tail}");
        changed = true;
    }
    if changed {
        save(app, &all)?;
    }
    Ok(())
}

/// The record that gives the app its name.
fn name_app(app: &App, e: &Entry) -> Res<()> {
    let mut zone = admin::load_zone(app);
    let host = e.host(app);
    zone.records.retain(|r| !(r.name == host && r.kind == "A" && r.value == app.smb_host));
    if !e.upstream.is_empty() {
        if zone.records.iter().any(|r| r.name == host) {
            return Err(Error::bad(format!("{host} already has a DNS record. Delete it first or choose another name.")));
        }
        zone.records.push(admin::Record { name: host, kind: "A".into(), value: app.smb_host.clone(), ttl: None });
    }
    admin::save_zone(app, &zone)
}

pub async fn create(State(app): State<Shared>, auth: Auth, Json(mut e): Json<Entry>) -> Res<(StatusCode, Json<Value>)> {
    auth.require_admin()?;
    check(&mut e).await?;
    e.id = e.id.trim().to_lowercase();
    if !valid_id(&e.id) {
        return Err(Error::bad("The short name uses small letters, digits and hyphens, up to 32 of them, and cannot be one the server uses itself."));
    }
    let _guard = app.write_lock.lock().await;
    let mut all = load(&app)?;
    if all.iter().any(|a| a.id == e.id) {
        return Err(Error::bad("An app with that short name already exists."));
    }
    let secret = (!e.redirect_uris.is_empty()).then(sso::random);
    e.secret = secret.as_deref().map(sso::digest).unwrap_or_default();
    name_app(&app, &e)?;
    app.audit_as(&auth, "app-add", &format!("{} {}", e.id, e.address(&app)));
    let body = json!({ "app": view(&app, &e), "secret": secret });
    all.push(e);
    save(&app, &all)?;
    Ok((StatusCode::CREATED, Json(body)))
}

pub async fn update(State(app): State<Shared>, auth: Auth, Path(id): Path<String>, Json(mut e): Json<Entry>) -> Res<Json<Value>> {
    auth.require_admin()?;
    check(&mut e).await?;
    let _guard = app.write_lock.lock().await;
    let mut all = load(&app)?;
    let slot = all.iter_mut().find(|a| a.id == id).ok_or_else(|| Error::not_found("No such app."))?;
    e.id = id;
    // A secret is made when OpenID Connect is first turned on, and dropped when it is turned off.
    let secret = (!e.redirect_uris.is_empty() && slot.secret.is_empty()).then(sso::random);
    e.secret = match &secret {
        _ if e.redirect_uris.is_empty() => String::new(),
        Some(s) => sso::digest(s),
        None => slot.secret.clone(),
    };
    name_app(&app, &e)?;
    app.audit_as(&auth, "app-change", &format!("{} {}", e.id, e.address(&app)));
    let body = json!({ "app": view(&app, &e), "secret": secret });
    *slot = e;
    save(&app, &all)?;
    Ok(Json(body))
}

pub async fn delete(State(app): State<Shared>, auth: Auth, Path(id): Path<String>) -> Res<StatusCode> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let mut all = load(&app)?;
    let i = all.iter().position(|a| a.id == id).ok_or_else(|| Error::not_found("No such app."))?;
    let gone = all.remove(i);
    name_app(&app, &Entry { id: gone.id.clone(), ..Default::default() })?;
    save(&app, &all)?;
    app.sso.drop_app(&id);
    app.audit_as(&auth, "app-delete", &id);
    Ok(StatusCode::NO_CONTENT)
}

pub async fn new_secret(State(app): State<Shared>, auth: Auth, Path(id): Path<String>) -> Res<Json<Value>> {
    auth.require_admin()?;
    let _guard = app.write_lock.lock().await;
    let mut all = load(&app)?;
    let e = all.iter_mut().find(|a| a.id == id).ok_or_else(|| Error::not_found("No such app."))?;
    if e.redirect_uris.is_empty() {
        return Err(Error::bad("OpenID Connect is not turned on for this app."));
    }
    let secret = sso::random();
    e.secret = sso::digest(&secret);
    save(&app, &all)?;
    app.audit_as(&auth, "app-secret", &id);
    Ok(Json(json!({ "secret": secret })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstreams_cannot_reach_the_stack() {
        for ok in ["http://192.168.1.20:3000", "https://wiki.lan.example:8443", "http://10.0.0.5", "http://echo.test:80/"] {
            assert!(upstream(ok).is_some(), "{ok}");
        }
        for bad in [
            "http://store:3900", "http://ldap", "http://api:8080", "http://quayhold-store-1:3903", "http://store.quayhold_backend:3900", "http://store.:3900",
            "http://127.0.0.1:80", "http://[::1]", "http://0.0.0.0", "http://localhost:3000", "http://x.localhost", "ftp://10.0.0.5", "http://u:p@10.0.0.5",
            "http://[::ffff:127.0.0.1]", "http://10.0.0.5/path", "10.0.0.5:80", "http://a.b`)||Host(`c",
        ] {
            assert!(upstream(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn short_names() {
        assert!(valid_id("wiki") && valid_id("ci-2"));
        for bad in ["", "Files", "files", "-a", "a-", "a.b", "a_b", "a`b"] {
            assert!(!valid_id(bad), "{bad}");
        }
    }
}
