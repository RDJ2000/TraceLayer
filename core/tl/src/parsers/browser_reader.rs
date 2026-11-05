//! Browser history (`<case>/raw/<Browser>_<Profile>_History.sqlite`: Chrome, Edge, Brave and other Chromium browsers).
//!
//! Read with the SQLite engine already built into the program (rusqlite; no new dependency), on a private COPY of each
//! file, with the connection set to query-only. Only two things are read, on purpose:
//!
//! * **Downloads**: file, where it was saved, when, how big, the page it came from and the final address it was fetched
//!   from, and whether the browser flagged it. This is download provenance: where a program that later ran came from.
//! * **A per-site visit summary**: host, visit count and last visit. Page addresses, titles and search terms are NOT read:
//!   they say what a person looked at, which this tool does not need.

use super::{guarded, Parsed};
use crate::case::Case;
use rusqlite::{Connection, OpenFlags};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const WEBKIT_EPOCH_MS: i64 = 11_644_473_600_000;
const MAX_FILE_BYTES: u64 = 1 << 30;
const MAX_DOWNLOADS: usize = 20_000;
const MAX_URLS: usize = 500_000;
const MAX_SITES_PER_DB: usize = 500;

#[derive(Debug, Clone, PartialEq)]
pub struct Download {
    pub browser: String,
    pub profile: String,
    /// The history file the record came from (used as the citation).
    pub source_file: String,
    pub id: i64,
    pub file: String,
    pub target_path: String,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub bytes: u64,
    /// Chromium danger type (0 = not flagged).
    pub danger: i64,
    pub interrupted: bool,
    /// Final address the file was fetched from.
    pub url: String,
    pub host: String,
    /// The page the person was on when the download started.
    pub page_host: String,
    pub mime: String,
    pub executable_like: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SiteStat {
    pub browser: String,
    pub profile: String,
    pub host: String,
    pub visits: u64,
    pub last_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HistorySource {
    pub browser: String,
    pub profile: String,
    pub file: String,
    pub visits: u64,
    pub first_ms: Option<i64>,
    pub last_ms: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct BrowserFacts {
    pub downloads: Vec<Download>,
    pub sites: Vec<SiteStat>,
    pub sources: Vec<HistorySource>,
}

impl BrowserFacts {
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
}

pub fn read_all(case: &Case, out: &mut Parsed) {
    let files: Vec<PathBuf> = case.files("raw", "sqlite").into_iter().filter(|p| p.file_name().map(|n| n.to_string_lossy().ends_with("_History.sqlite")).unwrap_or(false)).collect();
    if files.is_empty() {
        return;
    }
    let mut facts = BrowserFacts::default();
    for path in files {
        let file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let (browser, profile) = browser_profile(&file);
        let p = path.clone();
        let (f2, b2, pr2) = (file.clone(), browser.clone(), profile.clone());
        match guarded(move || read_history(&p, &f2, &b2, &pr2)) {
            Ok((src, downloads, sites)) => {
                facts.sources.push(src);
                facts.downloads.extend(downloads);
                facts.sites.extend(sites);
            }
            Err(e) => out.problems.push(format!("Browser history {file} could not be read ({e}), so its downloads are not part of these findings.")),
        }
    }
    if facts.is_empty() {
        return;
    }
    out.notes.push(format!("Read browser history: {} databases, {} downloads, {} visited sites.", facts.sources.len(), facts.downloads.len(), facts.sites.len()));
    out.problems.push("Browser history is read only for downloads (with where each file came from) and a per-site visit summary. Page addresses, page titles and search terms are not analyzed, so what a person browsed or searched for cannot be answered from it.".into());
    out.browser = facts;
}

// ------------------------------------------------------------------ decoding

/// Chromium timestamps are microseconds since 1601-01-01 UTC. Returns Unix milliseconds, None for unset or implausible values.
pub fn webkit_ms(us: i64) -> Option<i64> {
    if us <= 0 {
        return None;
    }
    let ms = us / 1000 - WEBKIT_EPOCH_MS;
    (946_684_800_000..4_102_444_800_000).contains(&ms).then_some(ms)
}

/// "https://User@Example.com:8443/path?q" -> "example.com". Empty when there is no host.
pub fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or("");
    let host = if host.starts_with('[') { host.split(']').next().map(|h| format!("{h}]")).unwrap_or_default() } else { host.split(':').next().unwrap_or("").to_string() };
    host.to_ascii_lowercase()
}

/// True for a numeric address host (IPv4 or bracketed IPv6) instead of a name.
pub fn is_ip_host(host: &str) -> bool {
    host.starts_with('[') || (host.split('.').count() == 4 && host.split('.').all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit())))
}

/// "Brave_Default_History.sqlite" -> ("Brave", "Default"); "Edge_Profile_1_History.sqlite" -> ("Edge", "Profile 1").
pub fn browser_profile(file: &str) -> (String, String) {
    let stem = file.trim_end_matches("_History.sqlite");
    match stem.split_once('_') {
        Some((b, p)) => (b.to_string(), p.replace('_', " ")),
        None => (stem.to_string(), "Default".to_string()),
    }
}

pub fn is_executable_like(file: &str) -> bool {
    const EXT: [&str; 22] = ["exe", "msi", "msix", "appx", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "jar", "scr", "dll", "lnk", "hta", "iso", "img", "reg", "com", "cpl"];
    file.rsplit_once('.').map(|(_, e)| EXT.contains(&e.to_ascii_lowercase().as_str())).unwrap_or(false)
}

/// What the browser's own warning means, for the danger types that say the FILE or its SOURCE is bad.
/// Types 4 and 5 ("might be dangerous", "uncommon") are asked of nearly every installer and are not reported.
pub fn danger_text(danger: i64) -> Option<&'static str> {
    match danger {
        1 => Some("a dangerous file type"),
        2 => Some("a known dangerous address"),
        3 => Some("dangerous content"),
        7 => Some("a dangerous host"),
        8 => Some("a potentially unwanted program"),
        _ => None,
    }
}

// ------------------------------------------------------------------ reading

fn read_history(path: &Path, file: &str, browser: &str, profile: &str) -> Result<(HistorySource, Vec<Download>, Vec<SiteStat>), String> {
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if size > MAX_FILE_BYTES {
        return Err(format!("file is {} MB, over the limit", size >> 20));
    }
    // Work on a private copy so the case file is never opened by SQLite (no journal or lock files beside the evidence).
    let scratch = std::env::temp_dir().join(format!("tracelayer_hist_{}_{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0)));
    std::fs::create_dir_all(&scratch).map_err(|e| e.to_string())?;
    let result = (|| {
        let copy = scratch.join("History.sqlite");
        std::fs::copy(path, &copy).map_err(|e| format!("cannot copy the file: {e}"))?;
        let conn = Connection::open_with_flags(&copy, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(|e| e.to_string())?;
        conn.execute_batch("PRAGMA query_only = 1; PRAGMA trusted_schema = 0;").map_err(|e| e.to_string())?;
        read_open(&conn, file, browser, profile)
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    result
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, String> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})")).map_err(|e| e.to_string())?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1)).map_err(|e| e.to_string())?;
    rows.collect::<Result<HashSet<_>, _>>().map_err(|e| e.to_string())
}

fn read_open(conn: &Connection, history_file: &str, browser: &str, profile: &str) -> Result<(HistorySource, Vec<Download>, Vec<SiteStat>), String> {
    let urls = table_columns(conn, "urls")?;
    if urls.is_empty() {
        return Err("it has no urls table: this is not a Chromium history database".into());
    }
    // visit totals (coverage)
    let (visits, first, last): (i64, Option<i64>, Option<i64>) = conn
        .query_row("SELECT COUNT(*), MIN(visit_time), MAX(visit_time) FROM visits", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(|e| e.to_string())?;
    let source = HistorySource { browser: browser.into(), profile: profile.into(), file: history_file.into(), visits: visits.max(0) as u64, first_ms: first.and_then(webkit_ms), last_ms: last.and_then(webkit_ms) };

    // per-site summary: host, visit count, last visit. Full addresses and titles are not kept.
    let mut by_host: HashMap<String, (u64, Option<i64>)> = HashMap::new();
    {
        let mut stmt = conn.prepare(&format!("SELECT url, visit_count, last_visit_time FROM urls LIMIT {MAX_URLS}")).map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?, r.get::<_, Option<i64>>(2)?))).map_err(|e| e.to_string())?;
        for r in rows.flatten() {
            let host = host_of(&r.0);
            if host.is_empty() {
                continue;
            }
            let e = by_host.entry(host).or_insert((0, None));
            e.0 += r.1.unwrap_or(0).max(0) as u64;
            let t = r.2.and_then(webkit_ms);
            e.1 = match (e.1, t) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
        }
    }
    let mut sites: Vec<SiteStat> = by_host.into_iter().map(|(host, (visits, last_ms))| SiteStat { browser: browser.into(), profile: profile.into(), host, visits, last_ms }).collect();
    sites.sort_by(|a, b| b.visits.cmp(&a.visits).then(a.host.cmp(&b.host)));
    sites.truncate(MAX_SITES_PER_DB);

    // downloads (columns differ between browser versions, so only existing ones are selected)
    let cols = table_columns(conn, "downloads")?;
    let mut downloads = Vec::new();
    if !cols.is_empty() {
        let c = |n: &str| if cols.contains(n) { format!("d.{n}") } else { "NULL".to_string() };
        let chain = if table_columns(conn, "downloads_url_chains")?.is_empty() {
            "NULL".to_string()
        } else {
            "(SELECT url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1)".to_string()
        };
        let sql = format!(
            "SELECT d.id, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {chain} FROM downloads d ORDER BY {} LIMIT {MAX_DOWNLOADS}",
            c("target_path"), c("start_time"), c("end_time"), c("received_bytes"), c("total_bytes"), c("danger_type"), c("interrupt_reason"), c("mime_type"), c("tab_url"), c("referrer"),
            if cols.contains("start_time") { "d.start_time" } else { "d.id" }
        );
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<i64>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                    r.get::<_, Option<String>>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, Option<String>>(10)?,
                    r.get::<_, Option<String>>(11)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        for r in rows.flatten() {
            let target = r.1.unwrap_or_default();
            let file = target.rsplit(['\\', '/']).next().unwrap_or("").to_string();
            let url = r.11.unwrap_or_default().chars().take(2000).collect::<String>();
            let bytes = r.5.filter(|b| *b > 0).or(r.4).unwrap_or(0).max(0) as u64;
            downloads.push(Download {
                browser: browser.into(),
                profile: profile.into(),
                source_file: history_file.to_string(),
                id: r.0,
                executable_like: is_executable_like(&file),
                file,
                target_path: target,
                start_ms: r.2.and_then(webkit_ms),
                end_ms: r.3.and_then(webkit_ms),
                bytes,
                danger: r.6.unwrap_or(0),
                interrupted: r.7.unwrap_or(0) != 0,
                host: host_of(&url),
                page_host: host_of(&r.9.unwrap_or_default()),
                mime: r.8.unwrap_or_default().chars().take(100).collect(),
                url,
            });
        }
    }
    Ok((source, downloads, sites))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_hosts_and_names_decode() {
        // 2026-10-10T17:28:51Z as Chromium stores it
        let us = (1_791_653_331_000i64 + WEBKIT_EPOCH_MS) * 1000;
        assert_eq!(webkit_ms(us), Some(1_791_653_331_000));
        assert_eq!(webkit_ms(0), None);
        assert_eq!(webkit_ms(-1), None);
        assert_eq!(webkit_ms(1_000_000), None, "a 1601 date is not a real download time");
        assert_eq!(host_of("https://User:pw@Release-Assets.GitHubUserContent.com:8443/a/b?x=1#f"), "release-assets.githubusercontent.com");
        assert_eq!(host_of("http://203.0.113.7/payload.exe"), "203.0.113.7");
        assert_eq!(host_of("https://[2001:db8::1]:8080/x"), "[2001:db8::1]");
        assert_eq!(host_of("file:///C:/x.exe"), "");
        assert_eq!(host_of("not a url"), "");
        assert!(is_ip_host("203.0.113.7") && is_ip_host("[2001:db8::1]") && !is_ip_host("example.com") && !is_ip_host("1.2.3"));
        assert_eq!(browser_profile("Brave_Default_History.sqlite"), ("Brave".into(), "Default".into()));
        assert_eq!(browser_profile("Edge_Profile_1_History.sqlite"), ("Edge".into(), "Profile 1".into()));
        assert!(is_executable_like("setup.EXE") && is_executable_like("a.ps1") && is_executable_like("disk.iso") && !is_executable_like("movie.mkv") && !is_executable_like("noext"));
        assert_eq!(danger_text(1), Some("a dangerous file type"));
        assert_eq!(danger_text(4), None, "the generic installer prompt is not a warning about the file");
        assert_eq!(danger_text(0), None);
    }

    /// A real SQLite file shaped like a Chromium History database, so the SQL itself is exercised.
    fn make_db(dir: &Path, with_mime: bool) -> PathBuf {
        let p = dir.join("Edge_Default_History.sqlite");
        let c = Connection::open(&p).unwrap();
        let wk = |ms: i64| (ms + WEBKIT_EPOCH_MS) * 1000;
        c.execute_batch(&format!(
            "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);
             CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);
             CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, end_time INTEGER, received_bytes INTEGER, total_bytes INTEGER, danger_type INTEGER, interrupt_reason INTEGER, {} tab_url TEXT, referrer TEXT);
             CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT);",
            if with_mime { "mime_type TEXT," } else { "" }
        ))
        .unwrap();
        c.execute("INSERT INTO urls VALUES(1,'https://github.com/a','secret title',5,?1)", [wk(1_791_653_000_000)]).unwrap();
        c.execute("INSERT INTO urls VALUES(2,'https://github.com/b','another',3,?1)", [wk(1_791_654_000_000)]).unwrap();
        c.execute("INSERT INTO urls VALUES(3,'http://203.0.113.7/x','ip',1,?1)", [wk(1_791_655_000_000)]).unwrap();
        c.execute("INSERT INTO visits VALUES(1,1,?1)", [wk(1_791_653_000_000)]).unwrap();
        c.execute("INSERT INTO visits VALUES(2,3,?1)", [wk(1_791_655_000_000)]).unwrap();
        let ins = if with_mime {
            "INSERT INTO downloads VALUES(7,'C:\\Users\\RDJ\\Downloads\\setup.exe',?1,?2,100,200,4,0,'application/x-msdownload','https://github.com/a','https://github.com/')"
        } else {
            "INSERT INTO downloads VALUES(7,'C:\\Users\\RDJ\\Downloads\\setup.exe',?1,?2,100,200,4,0,'https://github.com/a','https://github.com/')"
        };
        c.execute(ins, [wk(1_791_653_331_000), wk(1_791_653_340_000)]).unwrap();
        c.execute("INSERT INTO downloads_url_chains VALUES(7,0,'https://github.com/a/releases/x')", []).unwrap();
        c.execute("INSERT INTO downloads_url_chains VALUES(7,1,'https://release-assets.githubusercontent.com/setup.exe')", []).unwrap();
        c.execute(&ins.replace("VALUES(7,", "VALUES(8,").replace("setup.exe", "bad.scr"), [wk(1_791_653_400_000), wk(1_791_653_410_000)]).unwrap();
        c.execute("UPDATE downloads SET danger_type = 1 WHERE id = 8", []).unwrap();
        p
    }

    #[test]
    fn a_chromium_history_database_is_read_for_downloads_and_site_summary_only() {
        let dir = std::env::temp_dir().join(format!("tl_browser_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for with_mime in [true, false] {
            let db = make_db(&dir, with_mime);
            let (src, downloads, sites) = guarded(|| read_history(&db, "Edge_Default_History.sqlite", "Edge", "Default")).unwrap();
            assert_eq!((src.visits, src.first_ms, src.last_ms), (2, Some(1_791_653_000_000), Some(1_791_655_000_000)));
            assert_eq!(downloads.len(), 2, "both downloads are read, with or without the mime_type column");
            let d = &downloads[0];
            assert_eq!((d.id, d.file.as_str(), d.host.as_str(), d.page_host.as_str(), d.bytes, d.danger), (7, "setup.exe", "release-assets.githubusercontent.com", "github.com", 200, 4));
            assert!(d.executable_like && !d.interrupted);
            assert_eq!(d.source_file, "Edge_Default_History.sqlite");
            assert_eq!(d.start_ms, Some(1_791_653_331_000));
            assert_eq!(downloads[1].danger, 1);
            // sites: hosts only, visit counts added up, most visited first
            assert_eq!(sites[0], SiteStat { browser: "Edge".into(), profile: "Default".into(), host: "github.com".into(), visits: 8, last_ms: Some(1_791_654_000_000) });
            assert_eq!(sites.len(), 2);
            let _ = std::fs::remove_file(&db);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn something_that_is_not_a_history_database_is_an_error_and_the_case_file_is_left_alone() {
        let dir = std::env::temp_dir().join(format!("tl_browser_bad_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let junk = dir.join("X_Default_History.sqlite");
        std::fs::write(&junk, b"this is not sqlite at all, just text").unwrap();
        assert!(guarded(|| read_history(&junk, "X_Default_History.sqlite", "X", "Default")).is_err());
        let empty = dir.join("Y_Default_History.sqlite");
        Connection::open(&empty).unwrap().execute_batch("CREATE TABLE other(a)").unwrap();
        assert!(guarded(|| read_history(&empty, "Y_Default_History.sqlite", "Y", "Default")).unwrap_err().contains("not a Chromium history database"));
        // no journal, wal or lock files were created beside the evidence
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
