//! Builds the case database: one SQLite file holding a unified UTC timeline, an inventory of
//! snapshot items, findings with their evidence links, and per-source coverage.
//! The UI only ever reads this file (read-only); the case folder stays the source of truth.

use crate::case::Case;
use crate::rules::Analysis;
use crate::timeutil::ps_date_ms;
use rusqlite::{params, Connection, Transaction};
use serde_json::Value;
use std::path::Path;
use tl_schema::Severity;

const SCHEMA: &str = "
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE sources(name TEXT PRIMARY KEY, first_ts INTEGER, last_ts INTEGER, basis TEXT);
CREATE TABLE events(
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  source TEXT NOT NULL,
  category TEXT NOT NULL,
  action TEXT NOT NULL,
  severity INTEGER NOT NULL DEFAULT 0,
  noise INTEGER NOT NULL DEFAULT 0,
  title TEXT NOT NULL,
  detail TEXT,
  entity TEXT,
  ev_source TEXT,
  ev_record TEXT
);
CREATE INDEX events_ts ON events(ts);
CREATE INDEX events_cat ON events(category, ts);
CREATE INDEX events_entity ON events(entity);
CREATE INDEX events_evidence ON events(ev_source, ev_record);
CREATE VIRTUAL TABLE events_fts USING fts5(title, detail, entity, content='events', content_rowid='id');
CREATE TABLE findings(
  id TEXT PRIMARY KEY, rule TEXT, kind TEXT, severity INTEGER, provenance TEXT,
  summary TEXT, ts INTEGER, tags TEXT, key TEXT);
CREATE TABLE finding_evidence(finding_id TEXT, source TEXT, record TEXT);
CREATE INDEX fe_lookup ON finding_evidence(source, record);
CREATE TABLE items(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT, path TEXT, state TEXT,
  signer TEXT, signature TEXT, sha256 TEXT, ts INTEGER, detail TEXT, ev_source TEXT, ev_record TEXT);
CREATE INDEX items_kind ON items(kind);
CREATE TABLE gaps(text TEXT);
";

fn sev(s: Severity) -> i64 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
    }
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn trunc(t: &str, n: usize) -> String {
    let t = t.trim();
    if t.chars().count() <= n { t.to_string() } else { format!("{}…", t.chars().take(n).collect::<String>()) }
}

fn field<'a>(msg: &'a str, key: &str) -> Option<&'a str> {
    let i = msg.find(key)? + key.len();
    let rest = &msg[i..];
    Some(rest[..rest.find(" | ").unwrap_or(rest.len())].trim())
}

/// (category, action, title, noise) for a collected event.
fn describe(log: &str, id: i64, msg: &str) -> (&'static str, &'static str, String, bool) {
    let first = msg.split(" | ").map(str::trim).find(|p| !p.is_empty()).unwrap_or("");
    match (log, id) {
        ("Security", 4688) => ("process", "created (audit)", format!("Process created: {} {}", field(msg, "New Process Name:").unwrap_or("?"), trunc(field(msg, "Process Command Line:").unwrap_or(""), 120)), false),
        ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", 21..=25) => ("logon", "remote desktop session", format!("Remote Desktop session: {} from {}", field(msg, "User:").unwrap_or("?"), field(msg, "Address:").unwrap_or("?")), false),
        ("Microsoft-Windows-Bits-Client/Operational", _) => ("network", "bits job", trunc(&msg.replace(" | ", " · "), 180), false),
        ("Microsoft-Windows-CodeIntegrity/Operational", _) => ("defense", "code integrity", trunc(&msg.replace(" | ", " · "), 180), false),
        ("Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", _) => ("defense", "firewall change", trunc(&msg.replace(" | ", " · "), 180), false),
        ("Microsoft-Windows-AppLocker/EXE and DLL", _) => ("defense", "applocker", trunc(&msg.replace(" | ", " · "), 180), false),
        ("System", 7045) => ("service", "installed", format!("Service installed: {} ({})", field(msg, "Service Name:").unwrap_or("?"), field(msg, "Service Type:").unwrap_or("")), false),
        ("System", 7040) => ("service", "start type changed", trunc(first, 140), true),
        ("System", 7036) => ("service", "state changed", trunc(first, 140), true),
        ("System", 1) => ("system", "clock changed", trunc(first, 200), false),
        ("System", 12) => ("system", "os started", "Operating system started".into(), false),
        ("System", 13) => ("system", "os stopped", "Operating system shutting down".into(), false),
        ("System", 41) => ("system", "unclean shutdown", "System rebooted without a clean shutdown".into(), false),
        ("System", 6005) => ("system", "event log started", "Event log service started (boot)".into(), false),
        ("System", 6006) => ("system", "event log stopped", "Event log service stopped (shutdown)".into(), false),
        ("System", 1074) => ("system", "shutdown initiated", trunc(first, 200), false),
        ("System", 104) | ("Security", 1102) => ("defense", "log cleared", "Event log was cleared".into(), false),
        ("Security", 4672) => ("logon", "privileges assigned", "Special privileges assigned to a logon".into(), true),
        ("Security", 4720) => ("account", "created", "User account created".into(), false),
        ("Security", 4722..=4724) | ("Security", 4728) | ("Security", 4732) | ("Security", 4756) => ("account", "changed", trunc(first, 160), false),
        ("Security", 4697) => ("service", "installed", "Service installed (Security log)".into(), false),
        ("Security", 4698..=4702) => ("task", "changed", trunc(first, 160), false),
        ("Security", 4719) => ("defense", "audit policy changed", "System audit policy was changed".into(), false),
        // Windows and every module load generate hundreds of script blocks; they only surface when a finding cites them.
        ("Microsoft-Windows-PowerShell/Operational", 4104) => ("powershell", "script block", format!("PowerShell script block: {}", trunc(msg.split(" | ").skip(1).collect::<Vec<_>>().join(" ").trim(), 140)), true),
        ("Microsoft-Windows-Windows Defender/Operational", 5007) => {
            let nv = msg.split("New value:").nth(1).unwrap_or(first);
            ("defender", "setting changed", format!("Defender setting changed: {}", trunc(nv, 150)), !(nv.contains("Exclusions")))
        }
        ("Microsoft-Windows-Windows Defender/Operational", 1116..=1119) => ("defender", "detection", trunc(first, 200), false),
        ("Microsoft-Windows-Windows Defender/Operational", _) => ("defender", "event", trunc(first, 160), false),
        ("Microsoft-Windows-WMI-Activity/Operational", 5857 | 5858) => ("wmi", "activity", trunc(first, 120), true),
        ("Microsoft-Windows-WMI-Activity/Operational", _) => ("wmi", "activity", trunc(first, 160), false),
        ("Microsoft-Windows-TaskScheduler/Operational", _) => ("task", "event", trunc(first, 160), false),
        _ => ("other", "event", trunc(first, 160), false),
    }
}

/// Windows uses sentinel dates (e.g. 1999-11-30 for "never run", year 1601 for "unset").
/// Anything before 2000 would stretch the timeline across decades, so it is not a real event time.
const MIN_REAL_TS_MS: i64 = 946_684_800_000;

fn insert_event(tx: &Transaction, ts: i64, source: &str, category: &str, action: &str, noise: bool, title: &str, detail: &str, entity: &str, ev: (&str, String)) -> rusqlite::Result<()> {
    if ts < MIN_REAL_TS_MS {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO events(ts,source,category,action,noise,title,detail,entity,ev_source,ev_record) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![ts, source, category, action, noise as i64, title, detail, entity, ev.0, ev.1],
    )?;
    Ok(())
}

fn insert_item(tx: &Transaction, kind: &str, name: &str, path: &str, state: &str, signer: &str, signature: &str, sha: &str, ts: Option<i64>, detail: &str, ev: (&str, usize)) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO items(kind,name,path,state,signer,signature,sha256,ts,detail,ev_source,ev_record) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![kind, name, path, state, signer, signature, sha, ts, detail, ev.0, format!("#{}", ev.1)],
    )?;
    Ok(())
}

pub fn build(case: &Case, a: &Analysis, db_path: &Path) -> Result<(usize, usize), String> {
    let _ = std::fs::remove_file(db_path);
    let mut conn = Connection::open(db_path).map_err(|e| e.to_string())?;
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    fill(&tx, case, a).map_err(|e| e.to_string())?;
    let counts: (i64, i64) = tx
        .query_row("SELECT (SELECT COUNT(*) FROM events),(SELECT COUNT(*) FROM items)", [], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    conn.execute_batch("PRAGMA user_version=1; INSERT INTO events_fts(events_fts) VALUES('optimize'); VACUUM;").map_err(|e| e.to_string())?;
    Ok((counts.0 as usize, counts.1 as usize))
}

fn fill(tx: &Transaction, case: &Case, a: &Analysis) -> rusqlite::Result<()> {
    tx.execute_batch(SCHEMA)?;
    for (k, v) in [("host", a.host.as_str()), ("collected_utc", a.collected.as_str()), ("tool", concat!("tl ", env!("CARGO_PKG_VERSION"))), ("schema", "1")] {
        tx.execute("INSERT INTO meta VALUES(?1,?2)", params![k, v])?;
    }
    tx.execute("INSERT INTO meta VALUES('elevated',?1)", params![a.elevated.to_string()])?;
    tx.execute("INSERT INTO meta VALUES('rules_config',?1)", params![a.config_source])?;
    tx.execute("INSERT INTO meta VALUES('evidence_parsed',?1)", params![a.notes.join(" ")])?;
    if let Some(tz) = &a.hives.timezone {
        tx.execute("INSERT INTO meta VALUES('computer_timezone',?1)", params![tz])?;
    }
    for c in &a.coverage {
        tx.execute("INSERT INTO sources VALUES(?1,?2,?3,?4)", params![c.source, c.first, c.last, c.basis])?;
    }
    for g in &a.gaps {
        tx.execute("INSERT INTO gaps VALUES(?1)", params![g])?;
    }
    for f in &a.findings {
        let ts = f.time_utc.as_deref().and_then(crate::timeutil::rfc3339_ms);
        tx.execute(
            "INSERT INTO findings VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![f.id, f.rule, f.kind.label(), sev(f.severity), f.provenance.label(), f.summary, ts, f.tags.join(","), crate::notes::finding_key(f)],
        )?;
        for e in &f.evidence {
            tx.execute("INSERT INTO finding_evidence VALUES(?1,?2,?3)", params![f.id, e.source, e.record])?;
        }
    }

    // Event-log records (full logs where exported, collector highlights otherwise) -> timeline
    for e in &a.events {
        let Some(ts) = e.get("TimeCreated").and_then(ps_date_ms) else { continue };
        let (log, id, msg) = (s(e, "LogName"), e.get("Id").and_then(Value::as_i64).unwrap_or(0), s(e, "Message"));
        let (cat, act, title, noise) = describe(log, id, msg);
        // Some providers log events whose message text Windows cannot render; never show an empty row.
        let title = if title.trim().is_empty() { format!("{log} event {id}") } else { title };
        let entity = field(msg, "Service Name:").map(|n| format!("service:{n}")).unwrap_or_default();
        insert_event(tx, ts, log, cat, act, noise, &title, &trunc(msg, 3000), &entity, (s(e, "_src"), s(e, "_rec").to_string()))?;
    }
    // Logons
    for (i, l) in case.records("logons_30d").unwrap_or_default().iter().enumerate() {
        let Some(ts) = l.get("Time").and_then(ps_date_ms) else { continue };
        let failed = l.get("Id").and_then(Value::as_i64) == Some(4625);
        let title = format!("{} {} (type {}) from {}", if failed { "Failed logon:" } else { "Logon:" }, s(l, "User"), s(l, "LogonType"), s(l, "SourceIP"));
        insert_event(tx, ts, "Security", "logon", if failed { "failed" } else { "success" }, false, &title, &format!("Process: {}  Workstation: {}", s(l, "Process"), s(l, "Workstation")), &format!("account:{}", s(l, "User")), ("data/logons_30d.json", format!("#{i}")))?;
    }
    // Processes (start times) + inventory
    for (i, p) in case.records("processes").unwrap_or_default().iter().enumerate() {
        let ts = p.get("Created").and_then(ps_date_ms);
        let name = s(p, "Name");
        let detail = format!("PID {} parent {} ({})  {}", p.get("PID").and_then(Value::as_i64).unwrap_or(-1), p.get("ParentPID").and_then(Value::as_i64).unwrap_or(-1), s(p, "ParentName"), s(p, "CommandLine"));
        insert_item(tx, "process", name, s(p, "Path"), "running", s(p, "Signer"), s(p, "Signature"), s(p, "SHA256"), ts, &detail, ("data/processes.json", i))?;
        if let Some(ts) = ts {
            insert_event(tx, ts, "snapshot", "process", "started", false, &format!("Process started: {name}"), &trunc(&detail, 1500), &format!("process:{name}"), ("data/processes.json", format!("#{i}")))?;
        }
    }
    // Network
    for (i, c) in case.records("tcp_connections").unwrap_or_default().iter().enumerate() {
        let state = match c.get("State") { Some(Value::Number(n)) => n.to_string(), Some(Value::String(t)) => t.clone(), _ => String::new() };
        let remote = format!("{}:{}", s(c, "RemoteAddress"), c.get("RemotePort").and_then(Value::as_i64).unwrap_or(0));
        let detail = format!("{} -> {} state {}", s(c, "Process"), remote, state);
        insert_item(tx, "connection", s(c, "Process"), &remote, &state, "", "", "", c.get("CreationTime").and_then(ps_date_ms), &detail, ("data/tcp_connections.json", i))?;
        if let Some(ts) = c.get("CreationTime").and_then(ps_date_ms) {
            if state == "5" || state == "Established" {
                insert_event(tx, ts, "snapshot", "network", "connected", false, &format!("{} connected to {}", s(c, "Process"), remote), &detail, &format!("process:{}", s(c, "Process")), ("data/tcp_connections.json", format!("#{i}")))?;
            }
        }
    }
    // Recent executable-like files
    for (i, f) in case.records("recent_executable_like_files_14d").unwrap_or_default().iter().enumerate() {
        let Some(ts) = f.get("CreatedUtc").and_then(ps_date_ms) else { continue };
        let detail = format!("size {}  signature {}  signer {}  zone {}  sha256 {}", f.get("Size").and_then(Value::as_i64).unwrap_or(0), s(f, "Signature"), s(f, "Signer"), s(f, "ZoneIdentifier"), s(f, "SHA256"));
        insert_event(tx, ts, "snapshot", "file", "created", false, &format!("File created: {}", s(f, "Path")), &detail, &format!("file:{}", s(f, "Path")), ("data/recent_executable_like_files_14d.json", format!("#{i}")))?;
    }
    // Prefetch: program run history. Runs from temporary/download folders show by default; the rest is searchable.
    for r in &a.prefetch {
        let src = format!("raw/Prefetch/{}", r.file);
        let image = r.image.as_deref().unwrap_or("");
        let times: Vec<String> = r.runs_ms.iter().map(|t| crate::timeutil::human(*t)).collect();
        let detail = format!("ran {} time(s); recorded runs: {}; {} files loaded; Prefetch format v{}", r.run_count, if times.is_empty() { "none".into() } else { times.join(", ") }, r.loaded_files, r.version);
        insert_item(tx, "prefetch", &r.exe, image, &format!("ran {}x", r.run_count), "", "", "", r.runs_ms.first().copied(), &detail, (&src, 0))?;
        for (n, t) in r.runs_ms.iter().enumerate() {
            insert_event(tx, *t, "prefetch", "process", "ran (prefetch)", !r.staging, &format!("Program ran: {}", r.exe), &format!("{image}  {detail}"), &format!("process:{}", r.exe), (&src, format!("run {}", n + 1)))?;
        }
    }

    // Amcache: Windows' application inventory. Files in staging locations and unsigned drivers show by default.
    for e in &a.amcache {
        let mut parts: Vec<String> = Vec::new();
        if !e.path.is_empty() {
            parts.push(e.path.clone());
        }
        if !e.sha1.is_empty() {
            parts.push(format!("SHA-1 {}", e.sha1));
        }
        if !e.version.is_empty() {
            parts.push(format!("version {}", e.version));
        }
        if let Some(sz) = e.size {
            parts.push(format!("{sz} bytes"));
        }
        if let Some(t) = e.updated_ms {
            parts.push(format!("entry last updated {}", crate::timeutil::human(t)));
        }
        if e.os_component == Some(true) {
            parts.push("Windows component".into());
        }
        // With no path stored, the name is the key text, which Windows cuts at 16 characters.
        if e.kind == "file" && e.path.is_empty() && e.name.chars().count() == 16 {
            parts.push("name cut at 16 characters by Windows".into());
        }
        let detail = parts.join("; ");
        let signature = match e.signed {
            Some(true) => "Valid",
            Some(false) => "NotSigned",
            None => "",
        };
        insert_item(tx, "amcache", &e.name, &e.path, e.kind, &e.publisher, signature, "", e.updated_ms, &detail, ("raw/Amcache.hve", 0))?;
        if let (Some(ts), true) = (e.updated_ms, e.kind != "program") {
            let noise = !(e.staging || e.signed == Some(false));
            let title = if e.kind == "driver" { format!("Amcache driver entry: {}", e.name) } else { format!("Amcache entry: {}", e.name) };
            let entity = if e.path.is_empty() { format!("file:{}", e.name) } else { format!("file:{}", e.path) };
            insert_event(tx, ts, "amcache", "file", "entry written (Amcache)", noise, &title, &detail, &entity, ("raw/Amcache.hve", e.record.clone()))?;
        }
    }

    // Registry hives: USB history, BAM and UserAssist program launches, network profiles.
    fn base(p: &str) -> &str {
        p.rsplit(['\\', '/']).next().unwrap_or(p)
    }
    for d in &a.hives.usb {
        let t = |label: &str, v: Option<i64>| v.map(|v| format!("{label} {}", crate::timeutil::human(v)));
        let detail = [t("first installed", d.first_install_ms), t("last connected", d.last_arrival_ms), t("last removed", d.last_removal_ms), Some(format!("model {}", d.model))]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("; ");
        insert_item(tx, "usb", &d.name, &d.serial, "USB storage", &d.model, "", "", d.last_arrival_ms.or(d.first_install_ms), &detail, ("raw/SYSTEM.hiv", 0))?;
        for (ts, what) in [(d.first_install_ms, "first installed"), (d.last_arrival_ms, "connected"), (d.last_removal_ms, "removed")] {
            if let Some(ts) = ts {
                let action = format!("usb {what}");
                insert_event(tx, ts, "registry", "device", &action, false, &format!("USB storage device {what}: {}", d.name), &detail, &format!("usb:{}", d.serial), ("raw/SYSTEM.hiv", d.record.clone()))?;
            }
        }
    }
    for b in &a.hives.bam {
        let name = base(&b.path);
        insert_item(tx, "bam", name, &b.path, "last run (BAM)", "", "", "", Some(b.last_run_ms), &format!("user {}", b.sid), ("raw/SYSTEM.hiv", 0))?;
        insert_event(tx, b.last_run_ms, "registry", "process", "ran (BAM)", !b.staging, &format!("Program ran (BAM): {name}"), &format!("{}  user {}", b.path, b.sid), &format!("process:{name}"), ("raw/SYSTEM.hiv", b.record.clone()))?;
    }
    for u in &a.hives.userassist {
        let name = base(&u.name);
        let detail = format!("launched {} time(s); in focus {} time(s), {} min", u.run_count, u.focus_count, u.focus_ms / 60_000);
        insert_item(tx, "userassist", name, &u.name, &format!("launched {}x", u.run_count), "", "", "", u.last_run_ms, &detail, ("raw/HKCU_current_user.hiv", 0))?;
        if let Some(ts) = u.last_run_ms {
            insert_event(tx, ts, "registry", "process", "ran (UserAssist)", !u.staging, &format!("Program launched (UserAssist): {name}"), &format!("{}  {detail}", u.name), &format!("process:{name}"), ("raw/HKCU_current_user.hiv", u.record.clone()))?;
        }
    }
    for w in &a.hives.wifi {
        let detail = format!(
            "created {}; last connected {} (the computer's local time as stored)",
            w.created.as_deref().unwrap_or("unknown"),
            w.last_connected.as_deref().unwrap_or("unknown")
        );
        insert_item(tx, "wifi", &w.name, "", w.kind, "", "", "", None, &detail, ("raw/SOFTWARE.hiv", 0))?;
    }

    // SRUM: network bytes per program. Every program is inventory; days with real traffic are timeline events, and only
    // large uploads (or staging-path programs sending real data) show by default.
    for a in &a.srum.apps {
        let state = format!("sent {} / received {}", crate::parsers::srum_reader::bytes_text(a.sent), crate::parsers::srum_reader::bytes_text(a.recv));
        let detail = format!("{} to {} ({} days with traffic)", crate::timeutil::human(a.first_ms), crate::timeutil::human(a.last_ms), a.days.len());
        insert_item(tx, "srum", &a.exe, &a.readable_path(), &state, "", "", "", Some(a.last_ms), &detail, ("raw/SRUDB.dat", 0))?;
        for d in a.days.iter().filter(|d| d.sent + d.recv >= 1 << 20) {
            // the same test the SRUM rules use, per day
            let notable = d.sent >= 1 << 30 || (d.sent >= 100 << 20 && d.sent > d.recv.saturating_mul(2)) || (a.staging && d.sent >= 10 << 20);
            let noise = !notable;
            let title = format!("{} sent {} and received {} (SRUM)", a.exe, crate::parsers::srum_reader::bytes_text(d.sent), crate::parsers::srum_reader::bytes_text(d.recv));
            insert_event(tx, d.day_ms, "srum", "network", "network use (SRUM)", noise, &title, &format!("{}  UTC day {}", a.readable_path(), crate::parsers::srum_reader::day_iso(d.day_ms)), &format!("process:{}", a.exe), ("raw/SRUDB.dat", a.day_record(d.day_ms)))?;
        }
    }

    // Browser history: downloads (where each file came from) and a per-site visit summary. Executable-like and browser-flagged
    // downloads show in the timeline by default; everything is in the Inventory.
    for d in &a.browser.downloads {
        let src = format!("raw/{}", d.source_file);
        let mut parts = vec![format!("{}/{}", d.browser, d.profile)];
        if !d.url.is_empty() {
            parts.push(format!("from {}", d.url));
        }
        if !d.page_host.is_empty() {
            parts.push(format!("opened from a page on {}", d.page_host));
        }
        parts.push(crate::parsers::srum_reader::bytes_text(d.bytes));
        if let Some(why) = crate::parsers::browser_reader::danger_text(d.danger) {
            parts.push(format!("flagged by the browser as {why}"));
        }
        if d.interrupted {
            parts.push("the download did not finish".into());
        }
        let detail = parts.join("; ");
        insert_item(tx, "download", &d.file, &d.target_path, &d.host, &d.browser, "", "", d.start_ms, &detail, (&src, 0))?;
        if let Some(ts) = d.start_ms {
            let noise = !(d.executable_like || crate::parsers::browser_reader::danger_text(d.danger).is_some());
            let title = format!("Downloaded {} from {}", d.file, if d.host.is_empty() { "an unknown address" } else { d.host.as_str() });
            insert_event(tx, ts, "browser", "file", "downloaded (browser)", noise, &title, &detail, &format!("file:{}", d.target_path), (&src, format!("download {}", d.id)))?;
        }
    }
    for st in &a.browser.sites {
        insert_item(tx, "history", &st.host, "", &format!("{} visits", st.visits), &st.browser, "", "", st.last_ms, &format!("{}/{}", st.browser, st.profile), ("raw/browser history", 0))?;
    }

    // Inventory-only sources
    for (i, r) in case.records("services").unwrap_or_default().iter().enumerate() {
        insert_item(tx, "service", s(r, "Name"), s(r, "ExePath"), s(r, "State"), s(r, "Signer"), s(r, "Signature"), s(r, "SHA256"), None, &format!("{} | {} | account {}", s(r, "DisplayName"), s(r, "PathName"), s(r, "Account")), ("data/services.json", i))?;
    }
    for (i, r) in case.records("kernel_drivers").unwrap_or_default().iter().enumerate() {
        let exists = r.get("FileExists").and_then(Value::as_bool).map(|b| if b { "file present" } else { "FILE MISSING" }).unwrap_or("unknown");
        insert_item(tx, "driver", s(r, "Name"), s(r, "ResolvedPath"), s(r, "State"), s(r, "Signer"), s(r, "Signature"), s(r, "SHA256"), None, &format!("{} | {}", s(r, "DisplayName"), exists), ("data/kernel_drivers.json", i))?;
    }
    for (i, r) in case.records("scheduled_tasks").unwrap_or_default().iter().enumerate() {
        let last = r.get("LastRun").and_then(ps_date_ms);
        insert_item(tx, "task", s(r, "Path"), s(r, "Actions"), s(r, "State"), "", "", "", last, &format!("runs as {} | triggers {}", s(r, "RunAs"), s(r, "Triggers")), ("data/scheduled_tasks.json", i))?;
        if let Some(ts) = last.filter(|t| *t > 0) {
            insert_event(tx, ts, "snapshot", "task", "last run", false, &format!("Scheduled task last ran: {}", s(r, "Path")), s(r, "Actions"), &format!("task:{}", s(r, "Path")), ("data/scheduled_tasks.json", format!("#{i}")))?;
        }
    }
    for (i, r) in case.records("autorun_registry").unwrap_or_default().iter().enumerate() {
        insert_item(tx, "autorun", s(r, "Name"), s(r, "Value"), "", "", "", "", None, s(r, "Key"), ("data/autorun_registry.json", i))?;
    }
    for (i, r) in case.records("browser_extensions").unwrap_or_default().iter().enumerate() {
        let ts = r.get("Installed").and_then(ps_date_ms);
        insert_item(tx, "extension", s(r, "Name"), s(r, "ExtensionId"), s(r, "Browser"), "", "", "", ts, &format!("{} v{} perms: {} {}", s(r, "Profile"), s(r, "Version"), s(r, "Permissions"), s(r, "HostPermissions")), ("data/browser_extensions.json", i))?;
    }
    for (i, r) in case.records("installed_software").unwrap_or_default().iter().enumerate() {
        insert_item(tx, "software", s(r, "DisplayName"), s(r, "InstallLocation"), s(r, "DisplayVersion"), s(r, "Publisher"), "", "", None, s(r, "InstallDate"), ("data/installed_software.json", i))?;
    }
    for (i, r) in case.records("defender_exclusions").unwrap_or_default().iter().enumerate() {
        for kind in ["Paths", "Extensions", "Processes"] {
            let vals: Vec<String> = match r.get(kind) {
                Some(Value::Array(x)) => x.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
                Some(Value::String(x)) => vec![x.clone()],
                _ => vec![],
            };
            for v in vals {
                insert_item(tx, "defender_exclusion", &v, &v, kind, "", "", "", None, "", ("data/defender_exclusions.json", i))?;
            }
        }
    }

    // Link findings to the events and items they cite.
    tx.execute_batch(
        "UPDATE events SET severity = COALESCE((SELECT MAX(f.severity) FROM finding_evidence fe JOIN findings f ON f.id=fe.finding_id
            WHERE fe.source=events.ev_source AND fe.record=events.ev_record), 0), noise = 0
         WHERE EXISTS (SELECT 1 FROM finding_evidence fe WHERE fe.source=events.ev_source AND fe.record=events.ev_record);
         INSERT INTO events_fts(rowid,title,detail,entity) SELECT id,title,COALESCE(detail,''),COALESCE(entity,'') FROM events;",
    )?;
    Ok(())
}
