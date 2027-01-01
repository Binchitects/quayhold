//! JSON API for the web app: files and permissions, directory, and server administration.
//! Runs behind Traefik, which terminates TLS.
mod activity;
mod api;
mod apps;
mod audit;
mod auth;
mod autogroups;
mod backup;
mod directory;
mod fsops;
mod links;
mod notices;
mod maintenance;
mod metrics;
mod oidc;
mod quota;
mod scan;
mod seal;
mod search;
mod settings;
mod shares;
mod sso;
mod store;
mod twofactor;
mod versions;

use anyhow::Result;
use axum::extract::DefaultBodyLimit;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub struct App {
    pub dir: directory::Directory,
    pub data: PathBuf,
    pub state: PathBuf,
    pub dns: PathBuf,
    pub domain: String,
    pub smb_host: String,
    /// The port browsers use for HTTPS.
    pub https_port: u16,
    pub sso: sso::Sso,
    pub search: search::Search,
    pub notices_lock: std::sync::Mutex<()>,
    pub sessions: auth::Sessions,
    /// Serialises account, share and DNS changes.
    pub write_lock: tokio::sync::Mutex<()>,
    pub settings: std::sync::RwLock<settings::Settings>,
    pub audit_lock: std::sync::Mutex<()>,
    pub activity_lock: std::sync::Mutex<()>,
    /// The latest storage measurement, and a way to ask for a new one.
    pub usage: std::sync::Mutex<quota::Usage>,
    pub rescan: tokio::sync::Notify,
    pub scan_lock: tokio::sync::Mutex<()>,
    pub links_lock: std::sync::Mutex<()>,
    pub history: std::sync::Mutex<metrics::History>,
    pub store: store::Store,
    pub versions: versions::Versions,
    pub twofactor: twofactor::TwoFactor,
    pub sealer: seal::Sealer,
    pub link_gate: links::Gate,
    pub backups: backup::Backups,
    pub last_reconcile: std::sync::Mutex<Option<shares::Report>>,
    /// Set once the directory is reachable and the first administrator exists.
    pub ready: std::sync::atomic::AtomicBool,
}

pub type Shared = Arc<App>;

impl App {
    /// ":port" for addresses, or nothing for the usual one.
    pub fn port_suffix(&self) -> String {
        match self.https_port {
            443 => String::new(),
            p => format!(":{p}"),
        }
    }
    /// The main web address.
    pub fn origin(&self) -> String {
        format!("https://{}{}", self.domain, self.port_suffix())
    }
    pub fn issuer(&self) -> String {
        format!("{}/api/oidc", self.origin())
    }
}

/// An error that is safe to show to the signed-in user.
#[derive(Debug)]
pub struct Error(pub StatusCode, pub String);
pub type Res<T> = std::result::Result<T, Error>;

impl Error {
    pub fn bad(msg: impl Into<String>) -> Self {
        Error(StatusCode::BAD_REQUEST, msg.into())
    }
    pub fn forbidden() -> Self {
        Error(StatusCode::FORBIDDEN, "You do not have access to this.".into())
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        Error(StatusCode::NOT_FOUND, msg.into())
    }
}

impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return io_error(io);
        }
        eprintln!("error: {e:#}");
        Error(StatusCode::INTERNAL_SERVER_ERROR, "The operation failed. See the server log.".into())
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        io_error(&e)
    }
}

fn io_error(e: &std::io::Error) -> Error {
    use std::io::ErrorKind as K;
    match e.kind() {
        K::PermissionDenied => Error::forbidden(),
        K::NotFound => Error::not_found("Not found."),
        K::AlreadyExists => Error::bad("Something with that name already exists."),
        _ => {
            eprintln!("io error: {e}");
            Error::bad("The file operation failed.")
        }
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

async fn headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000"));
    h.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    res
}

fn env(name: &str) -> Result<String> {
    std::env::var(name).map_err(|_| anyhow::anyhow!("environment variable {name} is not set"))
}

fn routes() -> Router<Shared> {
    use api::{admin, account, directory, files, history};
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/login", post(auth::login))
        .route("/logout", post(auth::logout))
        .route("/me", get(account::me))
        .route("/password", post(account::change_password))
        .route("/me/two-factor", get(account::two_factor).delete(account::two_factor_off))
        .route("/me/two-factor/start", post(account::two_factor_start))
        .route("/me/two-factor/confirm", post(account::two_factor_confirm))
        .route("/admin/users/{uid}/two-factor", axum::routing::delete(directory::user_two_factor_off))
        .route("/apps", get(crate::apps::portal))
        .route("/admin/apps", get(crate::apps::list).post(crate::apps::create))
        .route("/admin/apps/{id}", put(crate::apps::update).delete(crate::apps::delete))
        .route("/admin/apps/{id}/secret", post(crate::apps::new_secret))
        .route("/sso/authorize", post(crate::sso::authorize))
        .route("/oidc/.well-known/openid-configuration", get(crate::oidc::discovery))
        .route("/oidc/jwks", get(crate::oidc::jwks))
        .route("/oidc/authorize", get(crate::oidc::authorize))
        .route("/oidc/continue", post(crate::oidc::resume))
        .route("/oidc/token", post(crate::oidc::token))
        .route("/oidc/userinfo", get(crate::oidc::userinfo).post(crate::oidc::userinfo))
        .route("/search", post(crate::search::search))
        .route("/notices", get(crate::notices::list).delete(crate::notices::clear))
        .route("/notices/read", post(crate::notices::read))
        .route("/watch", put(crate::notices::watch))
        .route("/public/{token}/request", get(crate::links::open_request))
        .route("/public/{token}/upload", post(crate::links::upload).layer(DefaultBodyLimit::disable()))
        .route("/principals", get(account::principals))
        .route("/shared", get(files::shared_with_me))
        .route("/storage", get(account::storage))
        .route("/links", get(crate::links::list).post(crate::links::create))
        .route("/links/{id}", axum::routing::delete(crate::links::delete))
        .route("/admin/links", get(crate::links::all))
        .route("/public/{token}", get(crate::links::open_public))
        .route("/public/{token}/unlock", post(crate::links::unlock))
        .route("/public/{token}/download", get(crate::links::download_public))
        .route("/admin/metrics", get(admin::metrics))
        .route("/admin/storage", get(admin::storage).put(admin::set_storage))
        .route("/admin/storage/folder", put(admin::set_folder_limit))
        .route("/fs", get(files::list))
        .route("/fs/download", get(files::download))
        .route("/fs/upload", post(files::upload).layer(DefaultBodyLimit::disable()))
        .route("/fs/mkdir", post(files::mkdir))
        .route("/fs/rename", post(files::rename))
        .route("/fs/delete", post(files::delete))
        .route("/fs/security", get(files::security).put(files::set_security))
        .route("/fs/effective", get(files::effective))
        .route("/admin/overview", get(admin::overview))
        .route("/admin/shares", get(admin::shares_page).post(admin::share_create))
        .route("/admin/shares/{name}", put(admin::share_update).delete(admin::share_delete))
        .route("/versions", get(history::list))
        .route("/versions/download", get(history::download))
        .route("/versions/restore", post(history::restore))
        .route("/versions/deleted", get(history::deleted))
        .route("/admin/antivirus", get(api::admin::antivirus))
        .route("/admin/versions", get(history::status).put(history::set_config).delete(history::purge))
        .route("/admin/backups", get(history::backups).put(history::backup_config).post(history::backup_now))
        .route("/admin/backups/{id}", get(history::backup_contents).delete(history::backup_delete))
        .route("/admin/backups/{id}/restore", post(history::backup_restore))
        .route("/admin/reconcile", post(admin::reconcile))
        .route("/admin/sessions", get(admin::sessions).post(admin::session_action))
        .route("/admin/policy", get(admin::policy).put(admin::set_policy))
        .route("/admin/events", get(audit::events))
        .route("/admin/events.csv", get(audit::csv))
        .route("/admin/dns", get(admin::dns).post(admin::dns_add).delete(admin::dns_delete))
        .route("/admin/dns/zones", post(admin::zone_add))
        .route("/admin/dns/zones/{name}", axum::routing::delete(admin::zone_delete))
        .route("/admin/directory", get(directory::all))
        .route("/admin/directory.ldif", get(directory::ldif))
        .route("/admin/entry", get(directory::entry))
        .route("/admin/users", post(directory::user_create))
        .route("/admin/users.csv", get(directory::users_csv))
        .route("/admin/users/{uid}", patch(directory::user_update).delete(directory::user_delete))
        .route("/admin/users/{uid}/password", post(directory::user_password))
        .route("/admin/import", post(directory::import))
        .route("/admin/groups", post(directory::group_create))
        .route("/admin/groups/{name}", patch(directory::group_update).delete(directory::group_delete))
        .route("/admin/groups/{name}/members", put(directory::group_members))
        .route("/admin/users/{uid}/except", put(directory::user_except))
        .route("/admin/groups/{name}/except", put(directory::group_except))
        .route("/admin/ous", post(directory::ou_create).patch(directory::ou_update).delete(directory::ou_delete))
}

#[tokio::main]
async fn main() -> Result<()> {
    // Group-writable, nothing for "other". Default ACLs take precedence where set.
    // SAFETY: umask has no memory effects.
    unsafe { libc::umask(0o007) };

    let state: PathBuf = std::env::var("STATE_DIR").unwrap_or_else(|_| "/state".into()).into();
    let app: Shared = Arc::new(App {
        dir: crate::directory::Directory::new(env("LDAP_URL")?, env("LDAP_BASE_DN")?, env("LDAP_ADMIN_PASSWORD")?),
        data: std::env::var("DATA_DIR").unwrap_or_else(|_| "/data".into()).into(),
        state: state.clone(),
        dns: std::env::var("DNS_DIR").unwrap_or_else(|_| "/dns".into()).into(),
        domain: env("DOMAIN")?,
        smb_host: env("LAN_IP")?,
        https_port: env("HTTPS_PORT")?.parse()?,
        sso: Default::default(),
        search: Default::default(),
        notices_lock: Default::default(),
        sessions: Default::default(),
        write_lock: Default::default(),
        settings: std::sync::RwLock::new(settings::Settings::load(&state)),
        audit_lock: Default::default(),
        activity_lock: Default::default(),
        usage: Default::default(),
        rescan: Default::default(),
        scan_lock: Default::default(),
        links_lock: Default::default(),
        history: Default::default(),
        store: store::Store::from_env()?,
        versions: Default::default(),
        twofactor: Default::default(),
        sealer: seal::Sealer::new(&env("BACKUP_KEY")?)?,
        link_gate: Default::default(),
        backups: Default::default(),
        last_reconcile: Default::default(),
        ready: Default::default(),
    });
    audit::migrate(&app);
    api::admin::seed_dns(&app)?;
    api::admin::adopt_domain(&app)?;
    oidc::ensure_key(&app)?;
    tokio::spawn(maintenance::run(app.clone()));
    tokio::spawn(quota::run(app.clone()));
    tokio::spawn(metrics::run(app.clone()));
    tokio::spawn(versions::run(app.clone()));
    tokio::spawn(search::run(app.clone()));
    tokio::spawn(notices::run(app.clone()));
    tokio::spawn(scan::run(app.clone()));
    let (data, started) = (app.data.clone(), std::time::SystemTime::now());
    tokio::task::spawn_blocking(move || links::sweep(&data, started));
    tokio::spawn(backup::run(app.clone()));
    let store = app.clone();
    tokio::spawn(async move {
        while let Err(e) = store.store.bootstrap().await {
            eprintln!("waiting for the object store: {e:#}");
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    });

    let boot = app.clone();
    let admin_user = env("ADMIN_USER")?;
    let admin_password = env("ADMIN_PASSWORD")?;
    tokio::spawn(async move {
        loop {
            match api::directory::bootstrap(&boot, &admin_user, &admin_password).await {
                Ok(()) => {
                    boot.ready.store(true, std::sync::atomic::Ordering::Relaxed);
                    break println!("bootstrap complete");
                }
                Err(e) => eprintln!("waiting for directory services: {e:#}"),
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    });

    let router = Router::new()
        .nest("/api", routes())
        // Not under /api, so the main address never serves them: Traefik's own requests, and the
        // callback on each app's host.
        .route("/internal/routes", get(apps::routes))
        .route("/sso/forward/{id}", axum::routing::any(sso::forward))
        .route("/_quayhold/callback", get(sso::callback))
        .fallback(|| async { Error::not_found("Not found.") })
        .layer(axum::middleware::from_fn(headers))
        .with_state(app);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            term.recv().await;
        })
        .await?;
    Ok(())
}
