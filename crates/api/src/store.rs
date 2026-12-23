//! The internal object store (Garage): first-start setup through its admin API and a small S3
//! client (signature v4) for the few calls used by versions and backups. Keys are generated here
//! and only ever contain `a-z A-Z 0-9 / - . _`, so they need no URI encoding.
use anyhow::{bail, ensure, Context, Result};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const REGION: &str = "quayhold";
const BUCKET: &str = "quayhold";
const UNSIGNED: &str = "UNSIGNED-PAYLOAD";
/// For requests that carry no file content.
const QUICK: std::time::Duration = std::time::Duration::from_secs(60);

pub struct Store {
    http: reqwest::Client,
    s3: String,
    admin: String,
    token: String,
    key_id: String,
    secret: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn mac(key: &[u8], data: &str) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(data.as_bytes());
    m.finalize().into_bytes().to_vec()
}

fn encode(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}

/// The `Authorization` header for a request with the signed headers host and x-amz-*.
fn authorization(key_id: &str, secret: &str, method: &str, host: &str, path: &str, query: &str, date: &str) -> String {
    let day = &date[..8];
    let signed = "host;x-amz-content-sha256;x-amz-date";
    let canonical = format!("{method}\n{path}\n{query}\nhost:{host}\nx-amz-content-sha256:{UNSIGNED}\nx-amz-date:{date}\n\n{signed}\n{UNSIGNED}");
    let scope = format!("{day}/{REGION}/s3/aws4_request");
    let to_sign = format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}", hex(&Sha256::digest(canonical.as_bytes())));
    let key = [day, REGION, "s3", "aws4_request"].iter().fold(format!("AWS4{secret}").into_bytes(), |k, part| mac(&k, part));
    format!("AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={}", hex(&mac(&key, &to_sign)))
}

fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let start = xml.find(&format!("<{name}>"))? + name.len() + 2;
    let end = start + xml[start..].find(&format!("</{name}>"))?;
    Some(&xml[start..end])
}

impl Store {
    pub fn from_env() -> Result<Store> {
        let var = |n: &str| std::env::var(n).with_context(|| format!("environment variable {n} is not set"));
        Ok(Store {
            // No general timeout: a large upload or download takes as long as it takes, and a read
            // timeout would run while the body is still being sent.
            http: reqwest::Client::builder().connect_timeout(std::time::Duration::from_secs(5)).build()?,
            s3: var("STORE_URL")?,
            admin: var("STORE_ADMIN_URL")?,
            token: var("STORE_ADMIN_TOKEN")?,
            key_id: var("STORE_KEY_ID")?,
            secret: var("STORE_SECRET")?,
        })
    }

    async fn admin(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<(u16, Value)> {
        let mut r = self.http.request(method, format!("{}{path}", self.admin)).bearer_auth(&self.token).timeout(std::time::Duration::from_secs(20));
        if let Some(b) = body {
            r = r.json(&b);
        }
        let res = r.send().await.context("the object store is not reachable")?;
        let status = res.status().as_u16();
        Ok((status, res.json().await.unwrap_or(Value::Null)))
    }

    async fn admin_ok(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<Value> {
        let (status, v) = self.admin(method, path, body).await?;
        ensure!((200..300).contains(&status), "object store {path}: {status} {}", v["message"].as_str().unwrap_or(""));
        Ok(v)
    }

    /// Creates the single-node layout, the access key and the bucket. Safe to repeat.
    pub async fn bootstrap(&self) -> Result<()> {
        use reqwest::Method as M;
        let status = self.admin_ok(M::GET, "/v2/GetClusterStatus", None).await?;
        if status["layoutVersion"].as_u64() == Some(0) {
            let node = status["nodes"][0]["id"].as_str().context("the object store reports no node")?;
            // The capacity only weighs nodes against each other; with one node any value will do.
            let roles = json!({ "roles": [{ "id": node, "zone": "home", "capacity": 1_000_000_000_000u64, "tags": [] }] });
            self.admin_ok(M::POST, "/v2/UpdateClusterLayout", Some(roles)).await?;
            self.admin_ok(M::POST, "/v2/ApplyClusterLayout", Some(json!({ "version": 1 }))).await?;
        }
        if self.admin(M::GET, &format!("/v2/GetKeyInfo?id={}", self.key_id), None).await?.0 != 200 {
            self.admin_ok(M::POST, "/v2/ImportKey", Some(json!({ "accessKeyId": self.key_id, "secretAccessKey": self.secret, "name": "quayhold" }))).await?;
        }
        let (code, bucket) = self.admin(M::GET, &format!("/v2/GetBucketInfo?globalAlias={}", BUCKET), None).await?;
        let bucket = if code == 200 { bucket } else { self.admin_ok(M::POST, "/v2/CreateBucket", Some(json!({ "globalAlias": BUCKET }))).await? };
        let id = bucket["id"].as_str().context("the object store returned no bucket id")?;
        self.admin_ok(M::POST, "/v2/AllowBucketKey", Some(json!({ "bucketId": id, "accessKeyId": self.key_id, "permissions": { "read": true, "write": true, "owner": true } }))).await?;
        Ok(())
    }

    /// Health and size of the store, for the administration page.
    pub async fn status(&self) -> Result<Value> {
        use reqwest::Method as M;
        let health = self.admin_ok(M::GET, "/v2/GetClusterHealth", None).await?;
        let bucket = self.admin_ok(M::GET, &format!("/v2/GetBucketInfo?globalAlias={}", BUCKET), None).await?;
        Ok(json!({ "status": health["status"], "objects": bucket["objects"], "bytes": bucket["bytes"] }))
    }

    fn request(&self, method: reqwest::Method, key: &str, query: &str) -> reqwest::RequestBuilder {
        let path = if key.is_empty() { format!("/{}", BUCKET) } else { format!("/{}/{key}", BUCKET) };
        let host = self.s3.split_once("://").map_or(self.s3.as_str(), |(_, h)| h);
        let date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let auth = authorization(&self.key_id, &self.secret, method.as_str(), host, &path, query, &date);
        let url = if query.is_empty() { format!("{}{path}", self.s3) } else { format!("{}{path}?{query}", self.s3) };
        self.http.request(method, url).header("authorization", auth).header("x-amz-date", date).header("x-amz-content-sha256", UNSIGNED)
    }

    /// Uploads exactly `len` bytes of `body` as `key`.
    pub async fn put(&self, key: &str, body: impl Into<reqwest::Body>, len: u64) -> Result<()> {
        let res = self.request(reqwest::Method::PUT, key, "").header("content-length", len).body(body).send().await?;
        ensure!(res.status().is_success(), "storing {key}: {}", res.status());
        Ok(())
    }

    pub async fn put_file(&self, key: &str, path: &std::path::Path, len: u64) -> Result<()> {
        let file = tokio::fs::File::open(path).await?;
        let stream = tokio_util::io::ReaderStream::with_capacity(tokio::io::AsyncReadExt::take(file, len), 1 << 18);
        self.put(key, reqwest::Body::wrap_stream(stream), len).await
    }

    /// Writes an object to `path` and returns the hash of what arrived.
    pub async fn download(&self, key: &str, path: &std::path::Path) -> Result<String> {
        let mut res = self.get(key).await?;
        let mut out = tokio::fs::File::create(path).await?;
        let mut hash = Sha256::new();
        while let Some(chunk) = res.chunk().await? {
            hash.update(&chunk);
            tokio::io::AsyncWriteExt::write_all(&mut out, &chunk).await?;
        }
        tokio::io::AsyncWriteExt::flush(&mut out).await?;
        Ok(hex(&hash.finalize()))
    }

    pub async fn get(&self, key: &str) -> Result<reqwest::Response> {
        let res = self.request(reqwest::Method::GET, key, "").send().await?;
        ensure!(res.status().is_success(), "reading {key}: {}", res.status());
        Ok(res)
    }

    pub async fn get_bytes(&self, key: &str) -> Result<Vec<u8>> {
        Ok(self.get(key).await?.bytes().await?.to_vec())
    }

    /// The size of an object, or `None` when it does not exist.
    pub async fn size(&self, key: &str) -> Result<Option<u64>> {
        let res = self.request(reqwest::Method::HEAD, key, "").timeout(QUICK).send().await?;
        match res.status().as_u16() {
            404 => Ok(None),
            200 => Ok(res.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok())),
            s => bail!("checking {key}: {s}"),
        }
    }

    pub async fn delete(&self, key: &str) -> Result<()> {
        let res = self.request(reqwest::Method::DELETE, key, "").timeout(QUICK).send().await?;
        ensure!(res.status().is_success() || res.status().as_u16() == 404, "removing {key}: {}", res.status());
        Ok(())
    }

    /// Every key under `prefix` with its size.
    pub async fn list(&self, prefix: &str) -> Result<Vec<(String, u64)>> {
        let mut out = vec![];
        let mut token: Option<String> = None;
        loop {
            let mut query = vec![("list-type", "2".to_string()), ("prefix", prefix.to_string())];
            if let Some(t) = &token {
                query.push(("continuation-token", t.clone()));
            }
            query.sort();
            let query = query.iter().map(|(k, v)| format!("{k}={}", encode(v))).collect::<Vec<_>>().join("&");
            let res = self.request(reqwest::Method::GET, "", &query).timeout(QUICK).send().await?;
            ensure!(res.status().is_success(), "listing {prefix}: {}", res.status());
            let xml = res.text().await?;
            for item in xml.split("<Contents>").skip(1) {
                if let (Some(k), Some(n)) = (tag(item, "Key"), tag(item, "Size").and_then(|n| n.parse().ok())) {
                    out.push((k.to_string(), n));
                }
            }
            match tag(&xml, "NextContinuationToken") {
                Some(t) if tag(&xml, "IsTruncated") == Some("true") => token = Some(t.to_string()),
                _ => return Ok(out),
            }
        }
    }
}
