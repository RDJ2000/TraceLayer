//! SRUM (`<case>/raw/SRUDB.dat`): the System Resource Usage Monitor keeps hourly records of how many bytes each program sent
//! and received over the network, for roughly the last 30-60 days. It answers "which program may have uploaded data".
//!
//! The database is an ESE file. It is read with the Windows engine itself (`esent.rs`), never with a third-party parser:
//! the one vetted crate could not read a Windows 11 database (docs/VETTING-parsers.md).
//!
//! The evidence is hostile input, so the read happens in a helper process: the analyzer copies the file to a private scratch
//! folder, starts this same program with `--srum-read <copy> <scratch>`, reads JSON lines from its output, and kills it
//! after a timeout. A fault inside the engine can therefore never take the app down, and the case is never touched.
//!
//! What SRUM proves is limited: how much a program sent and received per hour, not where it went or what it contained.

use super::{guarded, Parsed};
use crate::case::Case;
use crate::config::Config;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The argument that makes `tl` / `TraceLayer` act as the SRUM helper.
pub const CHILD_FLAG: &str = "--srum-read";
const NETWORK_TABLE: &str = "{973F5D5C-1D90-4944-BE8E-24B94231A174}";
const MAX_DB_BYTES: u64 = 2 << 30;
const MAX_ROWS: usize = 5_000_000;
const MAX_APPS: usize = 1000;
const DAY_MS: i64 = 86_400_000;
const CHILD_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, Clone, PartialEq)]
pub struct SrumDay {
    /// UTC midnight, Unix ms.
    pub day_ms: i64,
    pub sent: u64,
    pub recv: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SrumApp {
    /// As SRUM stores it (usually a device path to the program).
    pub name: String,
    /// Readable program name, e.g. "brave.exe".
    pub exe: String,
    pub sent: u64,
    pub recv: u64,
    pub first_ms: i64,
    pub last_ms: i64,
    /// Per UTC day, oldest first.
    pub days: Vec<SrumDay>,
    /// The program's path is in a temporary or download location.
    pub staging: bool,
}

impl SrumApp {
    /// Citation text for a day of this program's activity (also the timeline event's record).
    pub fn day_record(&self, day_ms: i64) -> String {
        format!("network usage: {} | {}", self.exe, day_iso(day_ms))
    }

    /// The day with the most data sent.
    pub fn top_day(&self) -> Option<&SrumDay> {
        self.days.iter().max_by_key(|d| d.sent)
    }

    /// SRUM holds a program id for this traffic but no longer holds the program's name.
    pub fn is_unnamed(&self) -> bool {
        self.name.starts_with("(unnamed")
    }

    /// Path with the device prefix removed, for display and the staging check. Empty for unnamed programs.
    pub fn readable_path(&self) -> String {
        if self.is_unnamed() { String::new() } else { readable_name(&self.name) }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SrumFacts {
    /// Programs with any traffic, most data sent first.
    pub apps: Vec<SrumApp>,
    /// Network usage records read.
    pub records: usize,
    pub first_ms: Option<i64>,
    pub last_ms: Option<i64>,
}

impl SrumFacts {
    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
    }
}

/// "1.2 GB", "340 MB", "12 KB".
pub fn bytes_text(n: u64) -> String {
    const KB: f64 = 1024.0;
    let f = n as f64;
    if f >= KB * KB * KB {
        format!("{:.1} GB", f / (KB * KB * KB))
    } else if f >= KB * KB {
        format!("{:.0} MB", f / (KB * KB))
    } else if f >= KB {
        format!("{:.0} KB", f / KB)
    } else {
        format!("{n} bytes")
    }
}

pub fn day_iso(day_ms: i64) -> String {
    crate::timeutil::iso(day_ms).chars().take(10).collect()
}

pub struct NetRow {
    pub app: i64,
    pub ts: i64,
    pub sent: u64,
    pub recv: u64,
}

// ------------------------------------------------------------------ decoding

/// UTF-16LE text up to the first NUL. None when it is not clean text.
pub fn utf16_text(b: &[u8]) -> Option<String> {
    if b.len() < 2 || b.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect();
    let s = String::from_utf16(&units).ok()?;
    (!s.is_empty() && !s.chars().any(|c| c.is_control())).then_some(s)
}

/// A binary SID ("S-1-5-21-...").
pub fn sid_text(b: &[u8]) -> Option<String> {
    if b.len() < 8 || b[0] != 1 {
        return None;
    }
    let count = b[1] as usize;
    if count > 15 || b.len() != 8 + 4 * count {
        return None;
    }
    let authority = b[2..8].iter().fold(0u64, |a, x| (a << 8) | *x as u64);
    let mut s = format!("S-1-{authority}");
    for i in 0..count {
        let o = 8 + 4 * i;
        s.push_str(&format!("-{}", u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])));
    }
    Some(s)
}

/// Text of an id-map entry. Type 3 is a user SID; everything else is UTF-16 text. Undecodable values become hex.
pub fn decode_id(id_type: Option<u64>, blob: &[u8]) -> String {
    let decoded = if id_type == Some(3) { sid_text(blob).or_else(|| utf16_text(blob)) } else { utf16_text(blob).or_else(|| sid_text(blob)) };
    decoded.unwrap_or_else(|| format!("hex:{}", blob.iter().take(32).map(|b| format!("{b:02x}")).collect::<String>()))
}

/// "!!svchost.exe!2020/02/18:12:55:03!0![Group] [DusmSvc]" -> "svchost.exe [DusmSvc]"; "!!x.exe!..." -> "x.exe";
/// "\Device\HarddiskVolume3\Windows\x.exe" -> "\Windows\x.exe"; others unchanged.
pub fn readable_name(name: &str) -> String {
    if let Some(rest) = name.strip_prefix("!!") {
        let mut parts = rest.split('!');
        let exe = parts.next().unwrap_or(rest);
        let service = parts.filter_map(|p| p.rsplit(' ').next().filter(|t| t.starts_with('[') && t.ends_with(']'))).last();
        return match service {
            Some(s) => format!("{exe} {s}"),
            None => exe.to_string(),
        };
    }
    super::hive_reader::bam_path(name)
}

fn exe_name(name: &str) -> String {
    let r = readable_name(name);
    r.rsplit(['\\', '/']).next().unwrap_or(&r).to_string()
}

// ------------------------------------------------------------------ aggregation

pub fn aggregate(names: &HashMap<i64, String>, rows: &[NetRow]) -> SrumFacts {
    struct Acc {
        sent: u64,
        recv: u64,
        first: i64,
        last: i64,
        days: BTreeMap<i64, (u64, u64)>,
    }
    let mut by: HashMap<i64, Acc> = HashMap::new();
    let (mut first, mut last): (Option<i64>, Option<i64>) = (None, None);
    for r in rows {
        let a = by.entry(r.app).or_insert(Acc { sent: 0, recv: 0, first: r.ts, last: r.ts, days: BTreeMap::new() });
        a.sent = a.sent.saturating_add(r.sent);
        a.recv = a.recv.saturating_add(r.recv);
        a.first = a.first.min(r.ts);
        a.last = a.last.max(r.ts);
        let d = a.days.entry(r.ts.div_euclid(DAY_MS) * DAY_MS).or_default();
        d.0 = d.0.saturating_add(r.sent);
        d.1 = d.1.saturating_add(r.recv);
        first = Some(first.map_or(r.ts, |f| f.min(r.ts)));
        last = Some(last.map_or(r.ts, |l| l.max(r.ts)));
    }
    let mut apps: Vec<SrumApp> = by
        .into_iter()
        .filter(|(_, a)| a.sent > 0 || a.recv > 0)
        .map(|(id, a)| {
            let name = names.get(&id).cloned().unwrap_or_else(|| format!("(unnamed, id {id})"));
            SrumApp {
                exe: if name.starts_with("(unnamed") { format!("unnamed program (id {id})") } else { exe_name(&name) },
                name,
                sent: a.sent,
                recv: a.recv,
                first_ms: a.first,
                last_ms: a.last,
                days: a.days.into_iter().map(|(day_ms, (sent, recv))| SrumDay { day_ms, sent, recv }).collect(),
                staging: false,
            }
        })
        .collect();
    apps.sort_by(|a, b| b.sent.cmp(&a.sent).then(b.recv.cmp(&a.recv)).then(a.exe.cmp(&b.exe)));
    apps.truncate(MAX_APPS);
    SrumFacts { apps, records: rows.len(), first_ms: first, last_ms: last }
}

// ------------------------------------------------------------------ parent: run the helper

#[derive(Default)]
struct Collected {
    hello: bool,
    names: HashMap<i64, String>,
    rows: Vec<NetRow>,
    ended: bool,
    error: Option<String>,
    skipped: usize,
}

/// Folds one JSON line from the helper into the collected result. Malformed lines are counted, never trusted.
fn absorb(line: &str, c: &mut Collected) {
    let Ok(v) = serde_json::from_str::<Value>(line) else {
        c.skipped += 1;
        return;
    };
    match v["t"].as_str() {
        Some("hello") => c.hello = true,
        Some("id") => {
            if let (Some(id), Some(name)) = (v["id"].as_i64(), v["name"].as_str()) {
                c.names.insert(id, name.chars().take(1000).collect());
            }
        }
        Some("net") => {
            if let (Some(app), Some(ts), Some(sent), Some(recv)) = (v["app"].as_i64(), v["ts"].as_i64(), v["sent"].as_u64(), v["recv"].as_u64()) {
                if c.rows.len() < MAX_ROWS {
                    c.rows.push(NetRow { app, ts, sent, recv });
                }
            } else {
                c.skipped += 1;
            }
        }
        Some("end") => c.ended = true,
        Some("error") => c.error = Some(v["msg"].as_str().unwrap_or("unknown error").chars().take(300).collect()),
        _ => c.skipped += 1,
    }
}

fn scratch_dir() -> PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    std::env::temp_dir().join(format!("tracelayer_srum_{}_{nanos}", std::process::id()))
}

fn run_helper(src: &Path) -> Result<Collected, String> {
    let size = std::fs::metadata(src).map_err(|e| e.to_string())?.len();
    if size > MAX_DB_BYTES {
        return Err(format!("file is {} MB, over the limit", size >> 20));
    }
    let scratch = scratch_dir();
    std::fs::create_dir_all(&scratch).map_err(|e| e.to_string())?;
    let result = (|| -> Result<Collected, String> {
        let copy = scratch.join("SRUDB.dat"); // the engine only ever sees this copy
        std::fs::copy(src, &copy).map_err(|e| format!("cannot copy the database: {e}"))?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut cmd = Command::new(exe);
        cmd.arg(CHILD_FLAG).arg(&copy).arg(scratch.join("engine")).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let mut child = cmd.spawn().map_err(|e| format!("cannot start the helper process: {e}"))?;
        let stdout = child.stdout.take().ok_or("helper has no output")?;
        let reader = std::thread::spawn(move || {
            let mut c = Collected::default();
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                absorb(&line, &mut c);
            }
            c
        });
        let started = Instant::now();
        let status = loop {
            match child.try_wait().map_err(|e| e.to_string())? {
                Some(s) => break s,
                None if started.elapsed() > CHILD_TIMEOUT => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("the helper process took too long and was stopped".into());
                }
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        let c = reader.join().map_err(|_| "the helper output could not be read".to_string())?;
        if let Some(e) = &c.error {
            return Err(e.clone());
        }
        if !c.hello {
            return Err("the helper process did not start correctly".into());
        }
        if !c.ended {
            return Err(format!("the helper process stopped early (exit code {:?})", status.code()));
        }
        Ok(c)
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    result
}

pub fn read_all(case: &Case, cfg: &Config, out: &mut Parsed) {
    let Some(src) = case.raw_file("SRUDB.dat") else { return };
    match guarded(move || run_helper(&src)) {
        Ok(c) => {
            let mut facts = aggregate(&c.names, &c.rows);
            for a in facts.apps.iter_mut() {
                a.staging = cfg.staging(&a.readable_path());
            }
            if facts.is_empty() {
                out.problems.push("SRUDB.dat was read but holds no network usage records.".into());
                return;
            }
            out.notes.push(format!("Read SRUM: {} network usage records for {} programs.", facts.records, facts.apps.len()));
            if c.skipped > 0 {
                out.problems.push(format!("{} lines of the SRUM helper output could not be understood and were skipped.", c.skipped));
            }
            out.srum = facts;
        }
        Err(e) => out.problems.push(format!("SRUDB.dat could not be read ({e}), so per-application network usage is not part of these findings.")),
    }
}

// ------------------------------------------------------------------ helper process side

/// Entry point of `--srum-read <database copy> <scratch folder>`: prints JSON lines on stdout. Exit code 0 on success.
#[cfg(windows)]
pub fn child_main(args: &[String]) -> i32 {
    use std::io::Write;
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let _ = writeln!(out, "{}", json!({ "t": "hello" }));
    let _ = out.flush();
    let (Some(db), Some(scratch)) = (args.first(), args.get(1)) else {
        let _ = writeln!(out, "{}", json!({ "t": "error", "msg": "missing arguments" }));
        return 2;
    };
    match child_read(Path::new(db), Path::new(scratch), &mut out) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(out, "{}", json!({ "t": "error", "msg": e }));
            let _ = out.flush();
            1
        }
    }
}

#[cfg(not(windows))]
pub fn child_main(_args: &[String]) -> i32 {
    2
}

#[cfg(windows)]
fn child_read(db: &Path, scratch: &Path, out: &mut impl std::io::Write) -> Result<(), String> {
    use super::esent::{le_uint, ole_date_ms, EseDb};
    let db = EseDb::open_read_only(db, scratch)?;
    let ids = db.read_table("SruDbIdMapTable", &["IdType", "IdIndex", "IdBlob"])?.ok_or("SruDbIdMapTable is missing: this is not a SRUM database")?;
    let mut id_count = 0usize;
    for r in &ids {
        let (Some(index), Some(blob)) = (r[1].as_ref().and_then(|b| le_uint(b)), r[2].as_ref()) else { continue };
        let ty = r[0].as_ref().and_then(|b| le_uint(b));
        let _ = writeln!(out, "{}", json!({ "t": "id", "id": index as i64, "type": ty, "name": decode_id(ty, blob) }));
        id_count += 1;
    }
    let mut net = 0usize;
    // the live table, and the long-term table Windows moves older data into
    for table in [NETWORK_TABLE.to_string(), format!("{NETWORK_TABLE}LT")] {
        let Some(rows) = db.read_table(&table, &["TimeStamp", "AppId", "BytesSent", "BytesRecvd"])? else { continue };
        for r in rows {
            let (Some(ts), Some(app), Some(sent), Some(recv)) = (
                r[0].as_ref().and_then(|b| ole_date_ms(b)),
                r[1].as_ref().and_then(|b| le_uint(b)),
                r[2].as_ref().and_then(|b| le_uint(b)),
                r[3].as_ref().and_then(|b| le_uint(b)),
            ) else {
                continue;
            };
            let _ = writeln!(out, "{}", json!({ "t": "net", "app": app as i64, "ts": ts, "sent": sent, "recv": recv }));
            net += 1;
        }
    }
    let _ = writeln!(out, "{}", json!({ "t": "end", "ids": id_count, "net": net }));
    out.flush().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().chain(std::iter::once(0)).flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn app_names_and_sids_decode() {
        assert_eq!(utf16_text(&utf16(r"\Device\HarddiskVolume3\Windows\System32\svchost.exe")).as_deref(), Some(r"\Device\HarddiskVolume3\Windows\System32\svchost.exe"));
        assert_eq!(utf16_text(&[0, 0]), None, "empty");
        assert_eq!(utf16_text(&[1, 2, 3]), None, "odd length");
        assert_eq!(utf16_text(&[0x00, 0xD8, 0x41, 0x00]), None, "lone surrogate");
        // S-1-5-18 (LocalSystem): revision 1, 1 sub-authority, authority 5, sub-authority 18
        assert_eq!(sid_text(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]).as_deref(), Some("S-1-5-18"));
        assert_eq!(sid_text(&[2, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]), None, "wrong revision");
        assert_eq!(sid_text(&[1, 3, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]), None, "length does not match the count");
        assert_eq!(decode_id(Some(3), &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]), "S-1-5-18");
        assert!(decode_id(Some(0), &[0xff, 0xff, 0xff]).starts_with("hex:ffffff"));
    }

    #[test]
    fn readable_names() {
        assert_eq!(readable_name("!!svchost.exe!2020/02/18:12:55:03!0!"), "svchost.exe");
        assert_eq!(readable_name("!!svchost.exe!2045/05/31:04:32:22!1b148![LocalServiceNetworkRestricted] [DusmSvc]"), "svchost.exe [DusmSvc]");
        assert_eq!(readable_name(r"\Device\HarddiskVolume3\Users\RDJ\AppData\Local\Temp\x.exe"), r"\Users\RDJ\AppData\Local\Temp\x.exe");
        assert_eq!(readable_name("Microsoft.WindowsStore_8wekyb3d8bbwe"), "Microsoft.WindowsStore_8wekyb3d8bbwe");
        assert_eq!(exe_name(r"\Device\HarddiskVolume3\Program Files\Brave\brave.exe"), "brave.exe");
        assert_eq!(exe_name("!!svchost.exe!2020/02/18:12:55:03!0!"), "svchost.exe");
    }

    #[test]
    fn rows_aggregate_per_program_and_day() {
        let names: HashMap<i64, String> = [(1, r"\Device\HarddiskVolume3\Program Files\Brave\brave.exe".to_string()), (2, r"\Device\HarddiskVolume3\Users\RDJ\Downloads\tool.exe".to_string())].into();
        let h = 3_600_000;
        let day0 = 1_792_627_200_000; // 2026-10-22T00:00:00Z
        let rows = vec![
            NetRow { app: 1, ts: day0 + h, sent: 100, recv: 5_000 },
            NetRow { app: 1, ts: day0 + 2 * h, sent: 50, recv: 1_000 },
            NetRow { app: 1, ts: day0 + DAY_MS + h, sent: 10, recv: 10 },
            NetRow { app: 2, ts: day0 + 5 * h, sent: 900, recv: 0 },
            NetRow { app: 3, ts: day0, sent: 0, recv: 0 },
            NetRow { app: 9, ts: day0, sent: 1, recv: 1 },
        ];
        let f = aggregate(&names, &rows);
        assert_eq!(f.records, 6);
        assert_eq!(f.first_ms, Some(day0));
        assert_eq!(f.apps.iter().map(|a| a.exe.as_str()).collect::<Vec<_>>(), ["tool.exe", "brave.exe", "unnamed program (id 9)"], "most data sent first; zero-traffic apps are dropped");
        let brave = &f.apps[1];
        assert_eq!((brave.sent, brave.recv), (160, 6_010));
        assert_eq!(brave.days, vec![SrumDay { day_ms: day0, sent: 150, recv: 6_000 }, SrumDay { day_ms: day0 + DAY_MS, sent: 10, recv: 10 }]);
        assert_eq!(brave.top_day().unwrap().day_ms, day0);
        assert_eq!(brave.day_record(day0), "network usage: brave.exe | 2026-10-22");
        assert_eq!(f.apps[0].readable_path(), r"\Users\RDJ\Downloads\tool.exe");
        let unnamed = f.apps.iter().find(|a| a.is_unnamed()).unwrap();
        assert_eq!(unnamed.readable_path(), "", "no path is invented for an unnamed program");
    }

    #[test]
    fn helper_output_lines_are_validated() {
        let mut c = Collected::default();
        for l in [
            r#"{"t":"hello"}"#,
            r#"{"t":"id","id":7,"type":0,"name":"x.exe"}"#,
            r#"{"t":"net","app":7,"ts":1792627200000,"sent":10,"recv":20}"#,
            r#"{"t":"net","app":"bad","ts":1,"sent":1,"recv":1}"#,
            "not json",
            r#"{"t":"mystery"}"#,
            r#"{"t":"end"}"#,
        ] {
            absorb(l, &mut c);
        }
        assert!(c.hello && c.ended);
        assert_eq!(c.names.get(&7).map(String::as_str), Some("x.exe"));
        assert_eq!(c.rows.len(), 1);
        assert_eq!(c.skipped, 3, "a bad row, a non-JSON line and an unknown record type");
        absorb(r#"{"t":"error","msg":"boom"}"#, &mut c);
        assert_eq!(c.error.as_deref(), Some("boom"));
    }

    #[test]
    fn a_missing_database_is_an_error_not_a_crash() {
        let p = std::env::temp_dir().join("tl_no_such_srudb.dat");
        assert!(guarded(|| run_helper(&p)).is_err());
    }
}
