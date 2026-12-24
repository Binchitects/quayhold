//! Search across file names and contents. The indexer runs with full rights and therefore never
//! decides who sees anything: every hit is checked at query time with the searcher's own kernel
//! credentials, exactly as opening the file would be.
use crate::api::files::{act, note_admin_access};
use crate::auth::Auth;
use crate::{App, Error, Res, Shared};
use anyhow::{Context, Result};
use axum::extract::State;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tantivy::collector::TopDocs;
use tantivy::directory::MmapDirectory;
use tantivy::query::{BooleanQuery, FuzzyTermQuery, Occur, Query};
use tantivy::schema::{Field, IndexRecordOption, Schema, TextFieldIndexing, TextOptions, Value as _, FAST, STORED, STRING};
use tantivy::tokenizer::{AsciiFoldingFilter, LowerCaser, RemoveLongFilter, SimpleTokenizer, TextAnalyzer};
use tantivy::{DocAddress, Index, IndexReader, IndexWriter, ReloadPolicy, Searcher, TantivyDocument, Term};

/// Files larger than this are found by name only.
const MAX_FILE: u64 = 25 << 20;
/// Text kept from one file.
const MAX_TEXT: usize = 1 << 20;
/// XML unpacked from one office document.
const MAX_UNPACKED: u64 = 8 << 20;
const RESULTS: usize = 100;
/// Matches looked at for one query before permissions are applied.
const CANDIDATES: usize = 20_000;
const MAX_TERMS: usize = 8;
const AREAS: [&str; 3] = ["homes", "groups", "shares"];

/// One file or folder, for matching names.
struct Node {
    path: String,
    lower: String,
    dir: bool,
    modified: i64,
    /// Changes whenever the contents may have.
    stamp: String,
}

struct Contents {
    index: Index,
    reader: IndexReader,
    path: Field,
    stamp: Field,
    body: Field,
}

#[derive(Default)]
pub struct Search {
    nodes: RwLock<Arc<Vec<Node>>>,
    contents: OnceLock<Contents>,
    /// Set once every file has been looked at since the server started.
    complete: AtomicBool,
}

fn analyzer() -> TextAnalyzer {
    TextAnalyzer::builder(SimpleTokenizer::default()).filter(RemoveLongFilter::limit(40)).filter(LowerCaser).filter(AsciiFoldingFilter).build()
}

/// The words of a text as the index sees them, with where each one is.
fn words(text: &str, mut each: impl FnMut(&str, usize, usize) -> bool) {
    let mut analyzer = analyzer();
    let mut stream = analyzer.token_stream(text);
    while let Some(t) = tantivy::tokenizer::TokenStream::next(&mut stream) {
        if !each(&t.text, t.offset_from, t.offset_to) {
            break;
        }
    }
}

fn open(dir: &Path) -> Result<Contents> {
    let mut schema = Schema::builder();
    let path = schema.add_text_field("path", STRING | STORED | FAST);
    let stamp = schema.add_text_field("stamp", STRING | STORED | FAST);
    let indexing = TextFieldIndexing::default().set_tokenizer("words").set_index_option(IndexRecordOption::Basic);
    let body = schema.add_text_field("body", TextOptions::default().set_indexing_options(indexing).set_stored());
    std::fs::create_dir_all(dir)?;
    // The index holds the text of everyone's files.
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let index = Index::open_or_create(MmapDirectory::open(dir)?, schema.build())?;
    index.tokenizers().register("words", analyzer());
    let reader = index.reader_builder().reload_policy(ReloadPolicy::Manual).try_into()?;
    Ok(Contents { index, reader, path, stamp, body })
}

/// Every file and folder inside the three areas. Links are not followed.
fn walk(data: &Path) -> Vec<Node> {
    let mut out = vec![];
    let mut stack: Vec<String> = AREAS.iter().map(|a| a.to_string()).collect();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(data.join(&dir)) else { continue };
        for e in entries.flatten() {
            let (Ok(name), Ok(m)) = (e.file_name().into_string(), e.metadata()) else { continue };
            let path = format!("{dir}/{name}");
            if (!m.is_dir() && !m.is_file()) || crate::versions::excluded(&path) {
                continue;
            }
            if m.is_dir() {
                stack.push(path.clone());
            }
            out.push(Node { lower: name.to_lowercase(), path, dir: m.is_dir(), modified: m.mtime(), stamp: stamp(&m) });
        }
    }
    out
}

fn stamp(m: &std::fs::Metadata) -> String {
    format!("{}:{}:{}:{}", m.len(), m.mtime(), m.mtime_nsec(), m.ino())
}

// ---------- text extraction ----------

fn cut(mut text: String) -> String {
    let mut end = text.len().min(MAX_TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text
}

/// The text of a plain file, or nothing if it looks binary.
fn plain(bytes: &[u8]) -> String {
    let utf16 = |big: bool| {
        let units = bytes[2..].chunks_exact(2).map(|c| if big { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) });
        char::decode_utf16(units).map(|c| c.unwrap_or('\u{fffd}')).collect()
    };
    match bytes {
        [0xff, 0xfe, ..] => utf16(false),
        [0xfe, 0xff, ..] => utf16(true),
        _ if bytes.iter().take(8192).any(|b| *b == 0) => String::new(),
        _ => match std::str::from_utf8(bytes) {
            Ok(t) => t.to_string(),
            // Cut in the middle of a character at the end is fine; anything else is not text.
            Err(e) if e.error_len().is_none() => String::from_utf8_lossy(&bytes[..e.valid_up_to()]).into_owned(),
            Err(_) => String::new(),
        },
    }
}

/// The visible text of office XML. Only the ends of paragraphs and cells separate words, because
/// one word is often split across several runs.
fn xml_text(xml: &str, out: &mut String) {
    const BREAKS: [&str; 10] = ["/w:p", "w:tab", "w:br", "/si", "/a:p", "/text:p", "/text:h", "text:s", "text:tab", "/table:table-cell"];
    let mut rest = xml;
    while !rest.is_empty() && out.len() < MAX_TEXT {
        let Some(open) = rest.find('<') else { break };
        decode(&rest[..open], out);
        let Some(close) = rest[open..].find('>') else { break };
        let tag = rest[open + 1..open + close].split([' ', '\t', '\n', '\r']).next().unwrap_or("").trim_end_matches('/');
        if BREAKS.contains(&tag) {
            out.push('\n');
        }
        rest = &rest[open + close + 1..];
    }
}

fn decode(text: &str, out: &mut String) {
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let name = &rest[1..end];
        let c = match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => name.strip_prefix("#x").and_then(|n| u32::from_str_radix(n, 16).ok()).or_else(|| name.strip_prefix('#').and_then(|n| n.parse().ok())).and_then(char::from_u32),
        };
        out.extend(c);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
}

/// Word, Excel, PowerPoint and OpenDocument files: a zip of XML.
fn office(file: std::fs::File, kind: &str) -> Result<String> {
    let mut zip = zip::ZipArchive::new(file)?;
    let wanted = |name: &str| match kind {
        "docx" => name.starts_with("word/") && ["document", "header", "footer", "footnotes"].iter().any(|p| name[5..].starts_with(p)) && name.ends_with(".xml"),
        "xlsx" => name == "xl/sharedStrings.xml",
        "pptx" => (name.starts_with("ppt/slides/slide") || name.starts_with("ppt/notesSlides/")) && name.ends_with(".xml"),
        _ => name == "content.xml",
    };
    let names: Vec<String> = zip.file_names().filter_map(|n| n.ok()).filter(|n| wanted(n)).map(|n| n.into_owned()).take(500).collect();
    let mut out = String::new();
    let mut budget = MAX_UNPACKED;
    for name in names {
        let mut xml = Vec::new();
        zip.by_name(&name)?.take(budget).read_to_end(&mut xml)?;
        budget -= xml.len() as u64;
        xml_text(&String::from_utf8_lossy(&xml), &mut out);
        out.push('\n');
        if budget == 0 || out.len() >= MAX_TEXT {
            break;
        }
    }
    Ok(out)
}

/// PDFs are read by `pdftotext`, as an unprivileged user with limited memory and time: it parses
/// whatever people put on the server.
async fn pdf(file: std::fs::File) -> Result<String> {
    use tokio::io::AsyncReadExt;
    let mut command = tokio::process::Command::new("pdftotext");
    command.args(["-q", "-enc", "UTF-8", "-", "-"]).env_clear().stdin(file).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).kill_on_drop(true);
    command.uid(65534).gid(65534);
    // SAFETY: only async-signal-safe system calls between fork and exec.
    unsafe {
        command.pre_exec(|| {
            for (what, limit) in [(libc::RLIMIT_AS, 512 << 20), (libc::RLIMIT_CPU, 20)] {
                let r = libc::rlimit { rlim_cur: limit, rlim_max: limit };
                if libc::setrlimit(what, &r) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command.spawn().context("start pdftotext")?;
    let mut out = Vec::new();
    let mut stdout = child.stdout.take().context("no output")?.take(MAX_TEXT as u64);
    let read = stdout.read_to_end(&mut out);
    tokio::time::timeout(Duration::from_secs(30), read).await??;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// The searchable text of a file, empty if it has none. Nothing if the file stopped being the one
/// that was seen, so that text is never filed under another file's stamp.
async fn extract(app: &App, node: &Node) -> Option<String> {
    let path = node.path.as_str();
    let unchanged = || crate::versions::open_data(&app.data, path).ok().filter(|(_, m)| stamp(m) == node.stamp);
    let (file, meta) = unchanged()?;
    if meta.len() > MAX_FILE {
        return Some(String::new());
    }
    let kind = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    let text = if kind == "pdf" {
        pdf(file).await
    } else {
        // A damaged file must not take the indexer with it.
        tokio::task::spawn_blocking(move || -> Result<String> {
            if ["docx", "xlsx", "pptx", "odt", "ods", "odp"].contains(&kind.as_str()) {
                return office(file, &kind);
            }
            let mut bytes = Vec::new();
            file.take(MAX_TEXT as u64).read_to_end(&mut bytes)?;
            Ok(plain(&bytes))
        })
        .await
        .map_err(anyhow::Error::from)
        .and_then(|r| r)
    };
    unchanged()?;
    Some(cut(text.unwrap_or_default()))
}

// ---------- indexing ----------

/// The path and stamp of documents, read from columns so that no text has to be loaded.
fn keys(searcher: &Searcher, addresses: impl IntoIterator<Item = DocAddress>) -> Result<Vec<(String, String, DocAddress)>> {
    let mut columns = HashMap::new();
    let mut out = Vec::new();
    for address in addresses {
        let (paths, stamps) = match columns.entry(address.segment_ord) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let fields = searcher.segment_reader(address.segment_ord).fast_fields();
                e.insert((fields.str("path")?.context("the index has no paths")?, fields.str("stamp")?.context("the index has no stamps")?))
            }
        };
        let read = |column: &tantivy::columnar::StrColumn| -> Result<String> {
            let mut text = String::new();
            if let Some(ord) = column.term_ords(address.doc_id).next() {
                column.ord_to_str(ord, &mut text)?;
            }
            Ok(text)
        };
        out.push((read(paths)?, read(stamps)?, address));
    }
    Ok(out)
}

/// What the index already holds: path to stamp.
fn indexed(c: &Contents) -> Result<HashMap<String, String>> {
    let searcher = c.reader.searcher();
    let all = searcher.search(&tantivy::query::AllQuery, &tantivy::collector::DocSetCollector)?;
    Ok(keys(&searcher, all)?.into_iter().map(|(path, stamp, _)| (path, stamp)).collect())
}

fn commit(c: &Contents, writer: &mut IndexWriter) -> Result<()> {
    tokio::task::block_in_place(|| {
        writer.commit()?;
        c.reader.reload()?;
        Ok(())
    })
}

async fn pass(app: &App, c: &Contents, writer: &mut IndexWriter, held: &mut HashMap<String, String>) -> Result<()> {
    let data = app.data.clone();
    let nodes = Arc::new(tokio::task::spawn_blocking(move || walk(&data)).await?);
    *app.search.nodes.write().unwrap_or_else(|e| e.into_inner()) = nodes.clone();

    let present: HashSet<&str> = nodes.iter().filter(|n| !n.dir).map(|n| n.path.as_str()).collect();
    let gone: Vec<String> = held.keys().filter(|p| !present.contains(&p[..])).cloned().collect();
    let changed: Vec<&Node> = nodes.iter().filter(|n| !n.dir && held.get(&n.path) != Some(&n.stamp)).collect();
    if gone.is_empty() && changed.is_empty() {
        return Ok(());
    }
    for path in gone {
        writer.delete_term(Term::from_field_text(c.path, &path));
        held.remove(&path);
    }
    // With the disk nearly full, contents that changed leave the index and wait.
    let full = crate::versions::config(app).is_ok_and(|config| crate::versions::paused(app, &config).is_some());
    for (i, node) in changed.iter().enumerate() {
        writer.delete_term(Term::from_field_text(c.path, &node.path));
        held.remove(&node.path);
        if !full {
            if let Some(text) = extract(app, node).await {
                let mut doc = TantivyDocument::default();
                doc.add_text(c.path, &node.path);
                doc.add_text(c.stamp, &node.stamp);
                doc.add_text(c.body, text);
                writer.add_document(doc)?;
                held.insert(node.path.clone(), node.stamp.clone());
            }
        }
        if i % 200 == 199 {
            commit(c, writer)?;
        }
    }
    commit(c, writer)
}

fn start(app: &App) -> Result<(IndexWriter, HashMap<String, String>)> {
    let dir = app.state.join("search-v1");
    // Everything here can be rebuilt from the files, so a damaged index is simply replaced.
    let ready = |dir: &Path| -> Result<(Contents, IndexWriter, HashMap<String, String>)> {
        let c = open(dir)?;
        let writer = c.index.writer_with_num_threads(1, 50 << 20)?;
        let held = indexed(&c)?;
        Ok((c, writer, held))
    };
    let (c, writer, held) = match ready(&dir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("search index rebuilt: {e:#}");
            std::fs::remove_dir_all(&dir)?;
            ready(&dir)?
        }
    };
    let _ = app.search.contents.set(c);
    Ok((writer, held))
}

pub async fn run(app: Shared) {
    while !app.ready.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let (mut writer, mut held) = loop {
        match start(&app) {
            Ok(v) => break v,
            Err(e) => eprintln!("search: {e:#}"),
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    };
    let Some(c) = app.search.contents.get() else { return };
    loop {
        let started = Instant::now();
        match pass(&app, c, &mut writer, &mut held).await {
            Ok(()) => app.search.complete.store(true, Ordering::Relaxed),
            Err(e) => eprintln!("search: {e:#}"),
        }
        // Never more than a tenth of the time goes into looking for changes.
        tokio::time::sleep(Duration::from_secs(5).max(started.elapsed() * 10)).await;
    }
}

// ---------- searching ----------

/// Files whose contents have a word starting with every term.
fn content_matches(c: &Contents, searcher: &Searcher, terms: &[String]) -> Result<Vec<(String, String, DocAddress)>> {
    let clauses: Vec<(Occur, Box<dyn Query>)> = terms.iter().map(|t| (Occur::Must, Box::new(FuzzyTermQuery::new_prefix(Term::from_field_text(c.body, t), 0, true)) as Box<dyn Query>)).collect();
    let found = searcher.search(&BooleanQuery::new(clauses), &TopDocs::with_limit(CANDIDATES).order_by_score())?;
    keys(searcher, found.into_iter().map(|(_, address)| address))
}

/// A few words either side of the first match, in pieces marked as matching or not.
fn snippet(text: &str, terms: &[String]) -> Vec<Value> {
    let hit = |word: &str| terms.iter().any(|t| word.starts_with(t.as_str()));
    let mut first = None;
    words(text, |w, from, to| {
        if hit(w) {
            first = Some((from, to));
        }
        first.is_none()
    });
    let Some((from, to)) = first else { return vec![] };
    let mut start = from.saturating_sub(60);
    while !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (to + 120).min(text.len());
    while !text.is_char_boundary(end) {
        end += 1;
    }
    let window = &text[start..end];
    let tidy = |s: &str| s.chars().map(|c| if c.is_whitespace() || c.is_control() { ' ' } else { c }).collect::<String>();
    let mut pieces = Vec::new();
    let mut done = 0;
    words(window, |w, from, to| {
        if hit(w) {
            pieces.push(json!({ "text": tidy(&window[done..from]), "hit": false }));
            pieces.push(json!({ "text": tidy(&window[from..to]), "hit": true }));
            done = to;
        }
        true
    });
    pieces.push(json!({ "text": tidy(&window[done..]), "hit": false }));
    pieces
}

struct Hit {
    path: String,
    named: bool,
    /// Where the matching text is in the index, and the stamp of the file it was read from.
    content: Option<(DocAddress, String)>,
}

struct Found {
    path: String,
    /// Set for a content match that still belongs to the file that is there.
    address: Option<DocAddress>,
    dir: bool,
    size: u64,
    modified: i64,
}

/// Keeps what the calling thread's identity may read. Runs under `act`.
fn readable(data: &Path, hits: Vec<Hit>) -> Res<(Vec<Found>, bool)> {
    let root = cap_std::fs::Dir::open_ambient_dir(data, cap_std::ambient_authority())?;
    let mut out = Vec::new();
    for hit in hits {
        let flags = rustix::fs::AtFlags::EACCESS;
        if rustix::fs::accessat(&root, hit.path.as_str(), rustix::fs::Access::READ_OK, flags).is_err() {
            continue;
        }
        // As the same identity, so a folder that may not be entered hides what is in it.
        let Ok(m) = std::fs::symlink_metadata(data.join(&hit.path)) else { continue };
        if !m.is_dir() && !m.is_file() {
            continue;
        }
        // Words of an earlier file at this path say nothing about this one: whoever may read the
        // new file must not learn what the old one held.
        let now = stamp(&m);
        let address = hit.content.and_then(|(address, held)| (held == now).then_some(address));
        if !hit.named && address.is_none() {
            continue;
        }
        if out.len() == RESULTS {
            return Ok((out, true));
        }
        out.push(Found { path: hit.path, address, dir: m.is_dir(), size: m.len(), modified: m.mtime() });
    }
    Ok((out, false))
}

#[derive(Deserialize)]
pub struct Request {
    q: String,
    /// Only look inside this folder.
    #[serde(default, rename = "in")]
    folder: String,
}

/// A POST so that what people look for stays out of the proxy's request log.
pub async fn search(State(app): State<Shared>, auth: Auth, Json(f): Json<Request>) -> Res<Json<Value>> {
    let query = f.q.trim().to_lowercase();
    if query.chars().count() < 2 || query.len() > 200 {
        return Err(Error::bad("Type at least two characters."));
    }
    let folder = f.folder.trim_matches('/').to_string();
    let inside = |path: &str| folder.is_empty() || (path != folder && crate::shares::within(path, &folder));

    let name_terms: Vec<&str> = query.split_whitespace().take(MAX_TERMS).collect();
    let mut terms = Vec::new();
    words(&query, |w, _, _| {
        terms.push(w.to_string());
        terms.len() < MAX_TERMS
    });

    let nodes = app.search.nodes.read().unwrap_or_else(|e| e.into_inner()).clone();
    let mut named: Vec<&Node> = nodes.iter().filter(|n| inside(&n.path) && name_terms.iter().all(|t| n.lower.contains(t))).collect();
    named.sort_by(|a, b| b.modified.cmp(&a.modified).then_with(|| a.path.cmp(&b.path)));
    let mut capped = named.len() > CANDIDATES;
    let mut hits: Vec<Hit> = named.iter().take(CANDIDATES).map(|n| Hit { path: n.path.clone(), named: true, content: None }).collect();

    // One searcher for the whole request, so an address means the same document throughout.
    let contents = app.search.contents.get().map(|c| (c, c.reader.searcher()));
    if let Some((c, searcher)) = contents.as_ref().filter(|_| !terms.is_empty()) {
        let found = tokio::task::block_in_place(|| content_matches(c, searcher, &terms))?;
        capped |= found.len() == CANDIDATES;
        let by_name: HashMap<String, usize> = hits.iter().enumerate().map(|(i, h)| (h.path.clone(), i)).collect();
        for (path, held, address) in found.into_iter().filter(|(p, _, _)| inside(p)) {
            match by_name.get(&path) {
                Some(i) => hits[*i].content = Some((address, held)),
                None => hits.push(Hit { path, named: false, content: Some((address, held)) }),
            }
        }
    }

    let data = app.data.clone();
    let (found, more) = act(&auth, move || readable(&data, hits)).await?;

    // An administrator seeing into personal folders is recorded once for each.
    let mut seen = HashSet::new();
    for item in &found {
        if let Some(rest) = item.path.strip_prefix("homes/") {
            let home = format!("homes/{}", rest.split('/').next().unwrap_or_default());
            if seen.insert(home.clone()) {
                note_admin_access(&app, &auth, "admin-search", &home);
            }
        }
    }

    let results: Vec<Value> = tokio::task::block_in_place(|| {
        found
            .iter()
            .map(|item| {
                let pieces = item.address.zip(contents.as_ref()).and_then(|(address, (c, searcher))| {
                    let doc: TantivyDocument = searcher.doc(address).ok()?;
                    Some(snippet(doc.get_first(c.body)?.as_str()?, &terms))
                });
                let name = item.path.rsplit('/').next().unwrap_or_default();
                json!({ "path": item.path, "name": name, "dir": item.dir, "size": item.size, "modified": item.modified, "snippet": pieces.unwrap_or_default() })
            })
            .collect()
    });
    Ok(Json(json!({ "results": results, "more": more || capped, "indexing": !app.search.complete.load(Ordering::Relaxed) })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn office_text_keeps_split_words_whole() {
        let mut out = String::new();
        xml_text("<w:p><w:r><w:t>bud</w:t></w:r><w:r><w:t>get</w:t></w:r></w:p><w:p><w:t>R&amp;D &#233;t&#xe9;</w:t></w:p>", &mut out);
        assert_eq!(out, "budget\nR&D été\n");
    }

    #[test]
    fn binary_is_not_text() {
        assert_eq!(plain(b"ab\0cd"), "");
        assert_eq!(plain("héllo".as_bytes()), "héllo");
        assert_eq!(plain(&[b'a', 0xc3]), "a");
        assert_eq!(plain(&[0xff, 0xfe, b'h', 0, b'i', 0]), "hi");
    }

    #[test]
    fn snippets_mark_the_match() {
        let pieces = snippet("The Résumé of\nthe quarter", &["resume".to_string()]);
        assert_eq!(pieces[1]["text"], "Résumé");
        assert_eq!(pieces[1]["hit"], true);
        assert_eq!(pieces[2]["text"], " of the quarter");
    }
}
