//! Serves the built web app. It holds no data and no secrets: everything goes through /api.
use axum::http::{header, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

type Files = Arc<HashMap<String, (&'static str, Vec<u8>)>>;

fn kind(name: &str) -> &'static str {
    match name.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

/// The whole app is small, so it is read once; only files found here can ever be served.
fn load(root: &Path, dir: &Path, into: &mut HashMap<String, (&'static str, Vec<u8>)>) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            load(root, &path, into)?;
        } else {
            let name = format!("/{}", path.strip_prefix(root)?.to_string_lossy());
            into.insert(name.clone(), (kind(&name), std::fs::read(&path)?));
        }
    }
    Ok(())
}

async fn serve(files: Files, method: Method, uri: Uri) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let path = uri.path();
    // Any other address is a screen of the app, which reads the URL itself.
    let (found, asset) = match files.get(path) {
        Some(f) => (f, path.starts_with("/assets/")),
        None if path.starts_with("/assets/") => return StatusCode::NOT_FOUND.into_response(),
        None => match files.get("/index.html") {
            Some(f) => (f, false),
            None => return StatusCode::NOT_FOUND.into_response(),
        },
    };
    let mut res = found.1.clone().into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(found.0));
    // Asset names contain a hash of their content.
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(if asset { "public, max-age=31536000, immutable" } else { "no-cache" }));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=31536000"));
    res
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let root = std::env::var("WEB_ROOT").unwrap_or_else(|_| "/srv".into());
    let mut files = HashMap::new();
    load(Path::new(&root), Path::new(&root), &mut files)?;
    anyhow::ensure!(files.contains_key("/index.html"), "{root} has no index.html");
    let files: Files = Arc::new(files);
    let app = axum::Router::new().fallback(move |method: Method, uri: Uri| serve(files.clone(), method, uri));
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            term.recv().await;
        })
        .await?;
    Ok(())
}
