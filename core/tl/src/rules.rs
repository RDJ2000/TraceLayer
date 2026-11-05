//! Analysis rules. Each rule reads parsed case records and emits findings that cite evidence.
//! Rules never guess an actor: when the logs do not record who did something, the finding says so.

use crate::case::Case;
use crate::config::Config;
use crate::parsers::srum_reader::{bytes_text, day_iso};
use crate::parsers::browser_reader::{danger_text, is_ip_host};
use crate::parsers::{AmcacheEntry, BrowserFacts, HiveFacts, Parsed, PfRun, SrumFacts};
use crate::timeutil::{human, iso, ps_date_ms, rfc3339_ms};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use tl_schema::{EvidenceRef, Finding, FindingKind, Provenance, Severity};

pub struct CoverageRow {
    pub source: String,
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub basis: &'static str,
}

pub struct Analysis {
    pub host: String,
    pub collected: String,
    pub elevated: bool,
    pub findings: Vec<Finding>,
    pub coverage: Vec<CoverageRow>,
    pub gaps: Vec<String>,
    pub rules_run: usize,
    /// Every event the rules saw (full logs where exported, collector highlights otherwise), with `_src`/`_rec` citations.
    pub events: Vec<Value>,
    pub prefetch: Vec<PfRun>,
    pub amcache: Vec<AmcacheEntry>,
    pub hives: HiveFacts,
    pub srum: SrumFacts,
    pub browser: BrowserFacts,
    /// What was read from the raw evidence, one sentence each.
    pub notes: Vec<String>,
    /// Where the pattern lists and baseline came from (shown in the report).
    pub config_source: String,
}

struct Ctx<'a> {
    case: &'a Case,
    cfg: &'a Config,
    parsed: &'a Parsed,
    /// (start, end, size of the correction) in ms: events stamped in this window by the fast clock may be hours off.
    clock_windows: Vec<(i64, i64, i64)>,
    findings: Vec<Finding>,
    gaps: Vec<String>,
    events: Vec<Value>,
    footprint: Option<(i64, i64)>,
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn list(v: &Value, k: &str) -> Vec<String> {
    match v.get(k) {
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        Some(Value::String(x)) => vec![x.clone()],
        _ => Vec::new(),
    }
}

fn er(source: &str, idx: usize) -> EvidenceRef {
    EvidenceRef { source: source.into(), record: format!("#{idx}") }
}

/// Citation for an event: the exact log record for full logs, or the highlight row.
fn evref(e: &Value) -> EvidenceRef {
    EvidenceRef { source: s(e, "_src").to_string(), record: s(e, "_rec").to_string() }
}

fn event_ms(e: &Value) -> Option<i64> {
    e.get("TimeCreated").and_then(ps_date_ms)
}

fn is_private(ip: &str) -> bool {
    let ip = ip.trim();
    if ip.is_empty() || ip == "-" || ip == "::" || ip == "::1" || ip.starts_with("fe80") || ip.starts_with("fc") || ip.starts_with("fd") {
        return true;
    }
    if ip.starts_with("10.") || ip.starts_with("127.") || ip.starts_with("192.168.") || ip.starts_with("169.254.") || ip.starts_with("0.") {
        return true;
    }
    if let Some(rest) = ip.strip_prefix("172.") {
        if let Some(Ok(n)) = rest.split('.').next().map(str::parse::<u8>) {
            return (16..=31).contains(&n);
        }
    }
    false
}

/// Pulls "Key:   value" out of an event message where lines were joined with " | ".
fn field<'a>(msg: &'a str, key: &str) -> Option<&'a str> {
    let i = msg.find(key)? + key.len();
    let rest = &msg[i..];
    let end = rest.find(" | ").unwrap_or(rest.len());
    Some(rest[..end].trim())
}

impl<'a> Ctx<'a> {
    #[allow(clippy::too_many_arguments)]
    fn add(&mut self, rule: &str, kind: FindingKind, sev: Severity, prov: Provenance, summary: String, t: Option<i64>, evidence: Vec<EvidenceRef>, tags: &[&str]) {
        let summary = match t.and_then(|t| self.clock_caveat(t)) {
            Some(c) => format!("{summary}{c}"),
            None => summary,
        };
        let id = format!("F{:03}", self.findings.len() + 1);
        self.findings.push(Finding {
            id,
            rule: rule.into(),
            kind,
            severity: sev,
            provenance: prov,
            summary,
            time_utc: t.map(iso),
            evidence,
            tags: tags.iter().map(|x| x.to_string()).collect(),
        });
    }

    /// A warning for times that fall in a period when the system clock ran ahead and was later set back.
    fn clock_caveat(&self, t: i64) -> Option<String> {
        let (_, _, delta) = self.clock_windows.iter().find(|(s, e, _)| t >= *s && t <= *e)?;
        let secs = delta / 1000;
        Some(format!(
            " Its recorded time may be wrong: it falls just before the system clock was set back by {} h {} min (see the clock-change finding), so the real time may be about that much earlier.",
            secs / 3600,
            secs % 3600 / 60
        ))
    }

    fn need(&mut self, name: &str) -> Vec<Value> {
        match self.case.records(name) {
            Some(r) => r,
            None => {
                self.gaps.push(format!("data/{name}.json is missing or unreadable; rules that use it did not run"));
                Vec::new()
            }
        }
    }

    fn in_footprint(&self, t: i64) -> bool {
        self.footprint.map(|(a, b)| t >= a - 60_000 && t <= b + 60_000).unwrap_or(false)
    }
}

/// Earliest/latest highlight event per log, for logs that have no exported copy. Only a lower bound.
fn highlight_bounds(ctx: &Ctx, skip: &HashSet<String>) -> Vec<CoverageRow> {
    let mut by_log: HashMap<String, (i64, i64)> = HashMap::new();
    for e in ctx.events.iter().filter(|e| s(e, "_src").starts_with("data/")) {
        let log = s(e, "LogName");
        if skip.contains(&log.to_ascii_lowercase()) {
            continue;
        }
        if let Some(t) = event_ms(e) {
            let slot = by_log.entry(log.to_string()).or_insert((t, t));
            slot.0 = slot.0.min(t);
            slot.1 = slot.1.max(t);
        }
    }
    by_log.into_iter().map(|(k, (a, b))| CoverageRow { source: k, first: Some(a), last: Some(b), basis: "lower bound: earliest/latest highlight event only" }).collect()
}

fn coverage(ctx: &Ctx) -> Vec<CoverageRow> {
    // Best: the exported logs themselves, read in full (exact first and last record).
    if !ctx.parsed.logs.is_empty() {
        let mut rows: Vec<CoverageRow> =
            ctx.parsed.logs.iter().map(|l| CoverageRow { source: l.name.clone(), first: l.first, last: l.last, basis: "exported event log" }).collect();
        let have: HashSet<String> = rows.iter().map(|r| r.source.to_ascii_lowercase()).collect();
        rows.extend(highlight_bounds(ctx, &have));
        rows.sort_by(|a, b| a.source.cmp(&b.source));
        return rows;
    }
    if let Some(rows) = ctx.case.records("eventlog_coverage") {
        return rows
            .iter()
            .map(|r| CoverageRow {
                source: s(r, "Log").to_string(),
                first: r.get("FirstUtc").and_then(ps_date_ms),
                last: r.get("LastUtc").and_then(ps_date_ms),
                basis: "exported event log",
            })
            .collect();
    }
    let mut rows = highlight_bounds(ctx, &HashSet::new());
    rows.sort_by(|a, b| a.source.cmp(&b.source));
    rows
}

fn rule_coverage_gaps(ctx: &mut Ctx, cov: &[CoverageRow]) {
    let find = |name: &str| cov.iter().find(|r| r.source.eq_ignore_ascii_case(name)).and_then(|r| r.first);
    let (Some(sys), sec) = (find("System"), find("Security")) else { return };
    let exact = cov.iter().any(|r| r.basis == "exported event log");
    let ev_src = if ctx.parsed.logs.iter().any(|l| l.name.eq_ignore_ascii_case("System")) { "evtx/System.evtx".to_string() } else { "data/eventlog_coverage.json or data/event_highlights_30d.json".to_string() };
    let basis = if exact { "" } else { " (a lower bound: only the sampled highlight events were collected)" };
    ctx.add(
        "era-boundary",
        FindingKind::CollectionGap,
        Severity::Info,
        Provenance::Inferred,
        format!("The System log begins at {}{basis}. The operating system was probably installed or its logs were reset then; nothing earlier is in this case.", human(sys)),
        Some(sys),
        vec![EvidenceRef { source: ev_src.clone(), record: "System log, earliest record".into() }],
        &["coverage"],
    );
    if let Some(sec) = sec {
        if sec - sys > 24 * 3600 * 1000 {
            ctx.add(
                "security-log-starts-late",
                FindingKind::CollectionGap,
                Severity::Low,
                Provenance::Missing,
                format!("The Security log begins at {}{basis}, {} days after the System log. Logons and account changes before then cannot be examined.", human(sec), (sec - sys) / (24 * 3600 * 1000)),
                Some(sec),
                vec![],
                &["coverage"],
            );
        }
    }
}

fn rule_defender_exclusions(ctx: &mut Ctx) {
    let rows = ctx.need("defender_exclusions");
    let Some(rec) = rows.first() else { return };
    let mut unreadable = false;
    for kind in ["Paths", "Extensions", "Processes"] {
        for value in list(rec, kind) {
            // Without administrator rights Windows answers "N/A: Must be an administrator to view exclusions".
            if value.starts_with("N/A") {
                unreadable = true;
                continue;
            }
            let needle = format!("Exclusions\\{kind}\\{value}");
            let hit = ctx.events.iter().enumerate().find(|(_, e)| e.get("Id").and_then(Value::as_i64) == Some(5007) && s(e, "Message").contains(&needle));
            let (when, mut evidence) = match hit {
                Some((_, e)) => (event_ms(e), vec![evref(e)]),
                None => (None, vec![]),
            };
            evidence.insert(0, er("data/defender_exclusions.json", 0));
            let whole_drive = kind == "Paths" && value.trim_end_matches('\\').len() <= 2;
            let when_text = when.map(|t| format!("It was set at {}.", human(t))).unwrap_or_else(|| "The time it was set is not in the collected events.".into());
            ctx.add(
                "defender-exclusion",
                FindingKind::DefenseEvasion,
                if whole_drive { Severity::Medium } else { Severity::Low },
                Provenance::Observed,
                format!(
                    "Microsoft Defender is configured to skip {} \"{}\"{}. {} The logs do not record who or what added it.",
                    kind.trim_end_matches('s').to_lowercase(),
                    value,
                    if whole_drive { " (an entire drive: nothing on it is scanned)" } else { "" },
                    when_text
                ),
                when,
                evidence,
                &["actor:unknown", "defender"],
            );
        }
    }
    if unreadable {
        ctx.add(
            "defender-exclusions-unreadable",
            FindingKind::CollectionGap,
            Severity::Low,
            Provenance::Missing,
            "Defender's exclusion list could not be read because the scan was not run as administrator. Folders or drives may be excluded from scanning without this report showing it.".into(),
            None,
            vec![],
            &["defender", "needs-admin"],
        );
    }
}

fn rule_defender_state(ctx: &mut Ctx) {
    let status = ctx.need("defender_status");
    let Some(st) = status.first() else { return };
    if st.get("RealTimeProtectionEnabled").and_then(Value::as_bool) == Some(false) {
        ctx.add("defender-realtime-off", FindingKind::DefenseEvasion, Severity::High, Provenance::Observed, "Defender real-time protection was off when the case was collected.".into(), None, vec![er("data/defender_status.json", 0)], &["defender"]);
    }
    let detections = ctx.case.records("defender_detections").map(|d| d.len()).unwrap_or(0);
    let full_scan = st.get("FullScanEndTime").map(|v| v.is_null() || v.as_str() == Some("")).unwrap_or(true);
    if detections == 0 {
        let extra = if full_scan { " No full scan has ever completed." } else { "" };
        ctx.add(
            "defender-no-history",
            FindingKind::CollectionGap,
            Severity::Info,
            Provenance::Missing,
            format!("Defender holds no detection history.{extra} Absence of detections is weak evidence of a clean system."),
            None,
            vec![],
            &["defender"],
        );
    }
}

fn rule_drivers_and_services_from_events(ctx: &mut Ctx) {
    // (first_ms, last_ms, count, first_index, service type)
    let mut seen: HashMap<(String, String), (i64, i64, usize, usize, String)> = HashMap::new();
    for (i, e) in ctx.events.iter().enumerate() {
        if e.get("Id").and_then(Value::as_i64) != Some(7045) || s(e, "LogName") != "System" {
            continue;
        }
        let msg = s(e, "Message");
        let name = field(msg, "Service Name:").unwrap_or("?").to_string();
        let path = field(msg, "Service File Name:").unwrap_or("").to_string();
        let kind = field(msg, "Service Type:").unwrap_or("").to_string();
        if !ctx.cfg.writable(&path) {
            continue;
        }
        let t = event_ms(e).unwrap_or(0);
        let slot = seen.entry((name, path)).or_insert((t, t, 0, i, kind));
        slot.0 = slot.0.min(t);
        slot.1 = slot.1.max(t);
        slot.2 += 1;
    }
    let mut items: Vec<_> = seen.into_iter().collect();
    items.sort_by_key(|(_, v)| v.0);
    for ((name, path), (first, last, count, idx, kind)) in items {
        let is_driver = kind.to_ascii_lowercase().contains("kernel");
        let mut evidence = vec![evref(&ctx.events[idx])];
        let (amc, amc_ev) = amcache_note(&amcache_for(ctx.parsed, path.rsplit(['\\', '/']).next().unwrap_or("")));
        evidence.extend(amc_ev);
        let repeat = if count > 1 { format!(" It was installed {count} times, last at {}.", human(last)) } else { String::new() };
        ctx.add(
            "service-from-writable-path",
            FindingKind::Persistence,
            if is_driver { Severity::Medium } else { Severity::Low },
            Provenance::Observed,
            format!(
                "A {} named \"{}\" was installed from a user-writable location ({}) at {}.{} Whether the file still exists was not recorded in this case, and the logs do not say which program installed it.{}",
                if is_driver { "kernel driver" } else { "service" },
                name,
                path,
                human(first),
                repeat,
                amc
            ),
            Some(first),
            evidence,
            &["actor:unknown", if is_driver { "driver" } else { "service" }],
        );
    }
}

fn rule_services_snapshot(ctx: &mut Ctx) {
    let rows = ctx.need("services");
    for (i, r) in rows.iter().enumerate() {
        let path = s(r, "ExePath");
        let sig = s(r, "Signature");
        let writable = ctx.cfg.writable(path);
        let unsigned = !path.is_empty() && sig != "Valid" && sig != "UnknownError" && !sig.is_empty();
        if writable || (unsigned && !path.to_ascii_lowercase().contains("\\windowsapps\\")) {
            let why = match (writable, unsigned) {
                (true, true) => "runs from a user-writable location and its signature is not valid",
                (true, false) => "runs from a user-writable location",
                _ => "its executable does not have a valid signature",
            };
            ctx.add(
                "service-snapshot",
                FindingKind::Persistence,
                if unsigned { Severity::Medium } else { Severity::Low },
                Provenance::Observed,
                format!("Service \"{}\" ({}) {}: {}", s(r, "Name"), s(r, "State"), why, path),
                None,
                vec![er("data/services.json", i)],
                &["service"],
            );
        }
    }
}

fn rule_autoruns_and_tasks(ctx: &mut Ctx) {
    let autoruns = ctx.need("autorun_registry");
    let tasks = ctx.need("scheduled_tasks");
    let cfg = ctx.cfg;
    let suspicious_cmd = |v: &str| cfg.suspicious_command(v);
    for (i, r) in autoruns.iter().enumerate() {
        let v = s(r, "Value");
        let key = s(r, "Key");
        if !key.contains("\\Run") && !key.contains("Winlogon") {
            continue;
        }
        let sus = suspicious_cmd(v);
        if sus || cfg.writable(v) {
            ctx.add(
                "autorun-entry",
                FindingKind::Persistence,
                if sus { Severity::Medium } else { Severity::Low },
                Provenance::Observed,
                format!("Startup entry \"{}\" in {} launches: {}", s(r, "Name"), key, v),
                None,
                vec![er("data/autorun_registry.json", i)],
                &["autorun"],
            );
        }
    }
    for (i, r) in tasks.iter().enumerate() {
        let a = s(r, "Actions");
        let sus = suspicious_cmd(a);
        if sus || (cfg.writable(a) && !s(r, "Path").to_ascii_lowercase().contains("update")) {
            ctx.add(
                "scheduled-task",
                FindingKind::Persistence,
                if sus { Severity::Medium } else { Severity::Low },
                Provenance::Observed,
                format!("Scheduled task {} (runs as {}) executes: {}", s(r, "Path"), s(r, "RunAs"), a),
                None,
                vec![er("data/scheduled_tasks.json", i)],
                &["task"],
            );
        }
    }
}

fn rule_processes(ctx: &mut Ctx) {
    let procs = ctx.need("processes");
    let tcp = ctx.need("tcp_connections");
    for (i, p) in procs.iter().enumerate() {
        let path = s(p, "Path");
        let sig = s(p, "Signature");
        if path.to_ascii_lowercase().contains("\\claude\\claude-code\\") {
            ctx.add(
                "investigator-process",
                FindingKind::InvestigatorActivity,
                Severity::Info,
                Provenance::Inferred,
                format!("Process {} (PID {}) is the AI assistant used for this investigation, not a threat finding: {}", s(p, "Name"), p.get("PID").and_then(Value::as_i64).unwrap_or(-1), path),
                None,
                vec![er("data/processes.json", i)],
                &["investigator-activity"],
            );
            continue;
        }
        if ctx.cfg.writable(path) && sig != "Valid" {
            ctx.add(
                "process-unsigned-writable",
                FindingKind::MaliciousBinary,
                Severity::Medium,
                Provenance::Observed,
                format!("Running process {} (PID {}) is not validly signed and runs from a user-writable location: {}", s(p, "Name"), p.get("PID").and_then(Value::as_i64).unwrap_or(-1), path),
                None,
                vec![er("data/processes.json", i)],
                &["process"],
            );
        }
    }
    for (i, c) in tcp.iter().enumerate() {
        let established = match c.get("State") {
            Some(Value::Number(n)) => n.as_i64() == Some(5),
            Some(Value::String(t)) => t == "Established",
            _ => false,
        };
        let name = s(c, "Process").to_ascii_lowercase();
        if established && ctx.cfg.lolbins.contains(&name) && !is_private(s(c, "RemoteAddress")) {
            ctx.add(
                "lolbin-network",
                FindingKind::CompromisedApp,
                Severity::Medium,
                Provenance::Observed,
                format!("{} has an established connection to {}:{}. System tools that scripts abuse rarely need the internet.", s(c, "Process"), s(c, "RemoteAddress"), c.get("RemotePort").and_then(Value::as_i64).unwrap_or(0)),
                None,
                vec![er("data/tcp_connections.json", i)],
                &["network"],
            );
        }
    }
}

fn rule_logons(ctx: &mut Ctx) {
    let logons = ctx.need("logons_30d");
    let mut failed = 0usize;
    let mut first_failed = None;
    for (i, l) in logons.iter().enumerate() {
        let id = l.get("Id").and_then(Value::as_i64).unwrap_or(0);
        if id == 4625 {
            failed += 1;
            first_failed.get_or_insert(i);
            continue;
        }
        let kind = s(l, "LogonType");
        let ip = s(l, "SourceIP");
        if id == 4624 && (kind == "10" || kind == "3") && !is_private(ip) {
            ctx.add(
                "remote-logon",
                FindingKind::AccountActivity,
                Severity::Medium,
                Provenance::Observed,
                format!("Account {} logged on (type {}) from non-local address {}.", s(l, "User"), kind, ip),
                l.get("Time").and_then(ps_date_ms),
                vec![er("data/logons_30d.json", i)],
                &["logon"],
            );
        }
    }
    if failed >= 10 {
        ctx.add(
            "failed-logons",
            FindingKind::AccountActivity,
            Severity::Low,
            Provenance::Observed,
            format!("{failed} failed logon attempts in the collected 30-day window."),
            None,
            vec![er("data/logons_30d.json", first_failed.unwrap_or(0))],
            &["logon"],
        );
    }
}

fn rule_powershell(ctx: &mut Ctx) {
    let (mut own, mut wrapper) = (0usize, 0usize);
    let mut hits: Vec<(usize, i64, String)> = Vec::new();
    for (i, e) in ctx.events.iter().enumerate() {
        if e.get("Id").and_then(Value::as_i64) != Some(4104) {
            continue;
        }
        let t = event_ms(e).unwrap_or(0);
        let msg = s(e, "Message");
        if ctx.in_footprint(t) {
            own += 1;
            continue;
        }
        let lower = msg.to_ascii_lowercase();
        // Investigator scripts that read or search case files mention attack keywords themselves.
        let reads_case = lower.contains("c:\\cases") || lower.contains("\\tracelayer") || lower.contains("event_highlights") || lower.contains("tl.exe");
        if reads_case || (msg.contains("Write-Result($Json)") && msg.contains("[Console]::In.ReadToEnd()")) {
            wrapper += 1;
            continue;
        }
        let l = msg.to_ascii_lowercase();
        if let Some(k) = ctx.cfg.ps_keywords.iter().find(|k| l.contains(k.as_str())) {
            hits.push((i, t, k.clone()));
        }
    }
    if own + wrapper > 0 {
        ctx.add(
            "investigator-footprint",
            FindingKind::InvestigatorActivity,
            Severity::Info,
            Provenance::Inferred,
            format!("{own} PowerShell script-block events fall inside the collector's own run window and {wrapper} match a known AI-assistant shell wrapper. They are excluded from the suspicious-PowerShell rule."),
            None,
            vec![EvidenceRef { source: "collection_log.txt".into(), record: "collector start/end times".into() }],
            &["investigator-activity"],
        );
    }
    for (i, t, k) in hits.into_iter().take(25) {
        let evidence = vec![evref(&ctx.events[i])];
        ctx.add(
            "powershell-keyword",
            FindingKind::CompromisedApp,
            Severity::Medium,
            Provenance::Observed,
            format!("A PowerShell script block contained \"{k}\" at {}. Read the full script block in the Microsoft-Windows-PowerShell/Operational log to judge intent.", human(t)),
            Some(t),
            evidence,
            &["powershell"],
        );
    }
}

fn rule_logging_posture(ctx: &mut Ctx) {
    let audit = ctx.case.raw_text("auditpol.txt");
    let process_creation_on = audit
        .as_deref()
        .map(|t| t.lines().any(|l| l.contains("Process Creation") && l.contains("Success")))
        .unwrap_or(false);
    let policy = ctx.case.records("logging_policy").unwrap_or_default();
    let ps_logging_on = policy.iter().any(|r| s(r, "Key").contains("ScriptBlockLogging") && s(r, "Name") == "EnableScriptBlockLogging" && s(r, "Value") == "1");
    let mut missing = Vec::new();
    if !process_creation_on {
        missing.push("process-creation auditing (event 4688) is not recording");
    }
    if !ps_logging_on {
        missing.push("PowerShell script-block logging is not enforced by policy");
    }
    if !missing.is_empty() {
        ctx.add(
            "evidence-readiness",
            FindingKind::CollectionGap,
            Severity::Low,
            Provenance::Missing,
            format!("Windows was not set up to keep a program-launch history: {}. Execution evidence must come from Prefetch, Amcache and SRUM instead.", missing.join("; ")),
            None,
            vec![],
            &["logging"],
        );
    }
}

/// Full logs where they were exported (exact, every record), the collector's highlights for logs that were not.
fn merge_events(ctx: &mut Ctx) -> Vec<Value> {
    let exported: HashSet<String> = ctx.parsed.logs.iter().map(|l| l.name.to_ascii_lowercase()).collect();
    let mut events = ctx.parsed.events.clone();
    match ctx.case.records("event_highlights_30d") {
        Some(rows) => {
            for (i, mut e) in rows.into_iter().enumerate() {
                if exported.contains(&s(&e, "LogName").to_ascii_lowercase()) {
                    continue;
                }
                e["_src"] = json!("data/event_highlights_30d.json");
                e["_rec"] = json!(format!("#{i}"));
                events.push(e);
            }
        }
        None if exported.is_empty() => ctx.gaps.push("data/event_highlights_30d.json is missing or unreadable; rules that use it did not run".into()),
        None => {}
    }
    events.sort_by_key(|e| event_ms(e).unwrap_or(0));
    events
}

fn record_no(e: &Value) -> Option<u64> {
    s(e, "_rec").strip_prefix("record ")?.parse().ok()
}

/// For each time the clock was set back (Kernel-General reason 1): the stretch just before it, from the earliest
/// earlier record of the same log up to the old clock value. Events in it were stamped by the fast clock.
fn wrong_clock_windows(events: &[Value]) -> Vec<(i64, i64, i64)> {
    let mut out = Vec::new();
    for e in events {
        if e.get("Id").and_then(Value::as_i64) != Some(1) || s(e, "Provider") != "Microsoft-Windows-Kernel-General" {
            continue;
        }
        let msg = s(e, "Message");
        if field(msg, "Reason:") != Some("1") {
            continue;
        }
        let (Some(old), Some(new)) = (field(msg, "Old time:").and_then(rfc3339_ms), field(msg, "New time:").and_then(rfc3339_ms)) else { continue };
        let Some(n) = record_no(e) else { continue };
        if old - new < 5 * 60_000 {
            continue;
        }
        let src = s(e, "_src");
        let start = events.iter().filter(|x| s(x, "_src") == src && record_no(x).map(|r| r < n).unwrap_or(false)).filter_map(event_ms).filter(|t| *t > new).min();
        if let Some(start) = start {
            out.push((start, old, old - new));
        }
    }
    out
}

/// A program or the user set the system clock (Kernel-General event 1, reason 1). Event times either side of it are
/// not in step with real time, so ordering needs care. Reason 2 is the clock catching up after sleep and is normal.
fn rule_clock_changes(ctx: &mut Ctx) {
    let mut hits: Vec<(usize, i64, i64)> = Vec::new();
    for (i, e) in ctx.events.iter().enumerate() {
        if e.get("Id").and_then(Value::as_i64) != Some(1) || s(e, "Provider") != "Microsoft-Windows-Kernel-General" {
            continue;
        }
        let msg = s(e, "Message");
        if field(msg, "Reason:") != Some("1") {
            continue;
        }
        let (Some(old), Some(new)) = (field(msg, "Old time:").and_then(rfc3339_ms), field(msg, "New time:").and_then(rfc3339_ms)) else { continue };
        if (new - old).abs() >= 5 * 60_000 {
            hits.push((i, old, new));
        }
    }
    for (i, old, new) in hits.into_iter().take(10) {
        let secs = (new - old).abs() / 1000;
        let by = field(s(&ctx.events[i], "Message"), "Process:")
            .and_then(|p| p.rsplit('\\').next())
            .filter(|p| !p.is_empty())
            .map(|p| format!(" (changed by {p})"))
            .unwrap_or_default();
        let evidence = vec![evref(&ctx.events[i])];
        ctx.add(
            "clock-change",
            FindingKind::CollectionGap,
            Severity::Low,
            Provenance::Observed,
            format!(
                "The system clock was set {} by {} h {} min{}, from {} to {}. Event times around then are not in step with real time, so the order of events across this point needs care.",
                if new < old { "back" } else { "forward" },
                secs / 3600,
                secs % 3600 / 60,
                by,
                human(old),
                human(new)
            ),
            Some(new),
            evidence,
            &["coverage", "clock"],
        );
    }
}

/// An event log was cleared (System 104, Security 1102): a classic way to hide activity.
fn rule_log_cleared(ctx: &mut Ctx) {
    let mut hits: Vec<(usize, String)> = Vec::new();
    for (i, e) in ctx.events.iter().enumerate() {
        let id = e.get("Id").and_then(Value::as_i64).unwrap_or(0);
        let log = s(e, "LogName");
        if (log == "Security" && id == 1102) || (log == "System" && id == 104) {
            let who = field(s(e, "Message"), "Account:").unwrap_or("").to_string();
            hits.push((i, if who.trim_matches('\\').is_empty() { "The log does not say who did it.".to_string() } else { format!("The log records the account {who}.") }));
        }
    }
    for (i, who) in hits.into_iter().take(10) {
        let (log, t) = (s(&ctx.events[i], "LogName").to_string(), event_ms(&ctx.events[i]));
        let evidence = vec![evref(&ctx.events[i])];
        ctx.add(
            "log-cleared",
            FindingKind::DefenseEvasion,
            Severity::High,
            Provenance::Observed,
            format!("The {log} event log was cleared{}. {who} Anything it held before then is gone.", t.map(|t| format!(" at {}", human(t))).unwrap_or_default()),
            t,
            evidence,
            &["log"],
        );
    }
}

/// Defender's own protection was switched off (events 5001, 5010, 5012).
fn rule_defender_protection(ctx: &mut Ctx) {
    let mut hits: Vec<(usize, &str)> = Vec::new();
    for (i, e) in ctx.events.iter().enumerate() {
        if s(e, "LogName") != "Microsoft-Windows-Windows Defender/Operational" {
            continue;
        }
        match e.get("Id").and_then(Value::as_i64) {
            Some(5001) => hits.push((i, "real-time protection was turned off")),
            Some(5010) => hits.push((i, "scanning for malware and unwanted software was turned off")),
            Some(5012) => hits.push((i, "scanning for viruses was turned off")),
            _ => {}
        }
    }
    for (i, what) in hits.into_iter().take(10) {
        let t = event_ms(&ctx.events[i]);
        let evidence = vec![evref(&ctx.events[i])];
        ctx.add(
            "defender-protection-off",
            FindingKind::DefenseEvasion,
            Severity::High,
            Provenance::Observed,
            format!("Microsoft Defender recorded that {what}{}. The log does not say who or what did it.", t.map(|t| format!(" at {}", human(t))).unwrap_or_default()),
            t,
            evidence,
            &["actor:unknown", "defender"],
        );
    }
}

/// Remote Desktop sessions from addresses outside the local network.
fn rule_rdp_sessions(ctx: &mut Ctx) {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut hits: Vec<(usize, String, String)> = Vec::new();
    for (i, e) in ctx.events.iter().enumerate() {
        let id = e.get("Id").and_then(Value::as_i64).unwrap_or(0);
        if s(e, "LogName") != "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" || !(id == 21 || id == 25) {
            continue;
        }
        let msg = s(e, "Message");
        let (user, addr) = (field(msg, "User:").unwrap_or("").to_string(), field(msg, "Address:").unwrap_or("").to_string());
        if addr.is_empty() || addr.eq_ignore_ascii_case("LOCAL") || is_private(&addr) {
            continue;
        }
        if seen.insert((user.clone(), addr.clone())) {
            hits.push((i, user, addr));
        }
    }
    for (i, user, addr) in hits.into_iter().take(10) {
        let t = event_ms(&ctx.events[i]);
        let evidence = vec![evref(&ctx.events[i])];
        ctx.add(
            "rdp-remote-session",
            FindingKind::AccountActivity,
            Severity::Medium,
            Provenance::Observed,
            format!("A Remote Desktop session for {user} was opened from the non-local address {addr}{}.", t.map(|t| format!(" at {}", human(t))).unwrap_or_default()),
            t,
            evidence,
            &["rdp", "logon"],
        );
    }
}

/// "\VOLUME{01d...}\USERS\X\..." -> "\USERS\X\..." for sentences people read.
fn readable_path(p: &str) -> String {
    match p.find('}') {
        Some(i) if p.starts_with("\\VOLUME{") => p[i + 1..].to_string(),
        _ => p.to_string(),
    }
}

/// Prefetch proves a program ran. Flag the ones that ran from temporary or download locations.
fn rule_prefetch(ctx: &mut Ctx) {
    let parsed = ctx.parsed;
    let mut rows: Vec<&PfRun> = parsed.prefetch.iter().filter(|r| r.staging && !r.runs_ms.is_empty()).collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.runs_ms[0]));
    if rows.len() > 60 {
        ctx.gaps.push(format!("{} programs ran from temporary or download locations; only the 60 most recent are listed as findings. Use the Inventory (Program runs) for the rest.", rows.len()));
    }
    for r in rows.into_iter().take(60) {
        let last = r.runs_ms[0];
        let n = r.run_count;
        let hits = amcache_for(parsed, &r.exe);
        let (amc, amc_ev) = if hits.len() == 1 { amcache_note(&hits) } else { (String::new(), Vec::new()) };
        let mut evidence = vec![EvidenceRef { source: format!("raw/Prefetch/{}", r.file), record: "run 1".into() }];
        evidence.extend(amc_ev);
        let (dl, dl_ev) = download_note(parsed, &r.exe);
        evidence.extend(dl_ev);
        let earliest = if n > 1 && r.runs_ms.len() > 1 { format!(" Its earliest recorded run was at {}.", human(*r.runs_ms.last().unwrap_or(&last))) } else { String::new() };
        ctx.add(
            "prefetch-staging-path",
            FindingKind::Execution,
            Severity::Low,
            Provenance::Observed,
            format!(
                "{} ran {} time{} from a temporary or download location ({}). Its most recent run was at {}.{} Prefetch shows that it ran, not who started it or what it did.{}{}",
                r.exe,
                n,
                if n == 1 { "" } else { "s" },
                readable_path(r.image.as_deref().unwrap_or("")),
                human(last),
                earliest,
                amc,
                dl
            ),
            Some(last),
            evidence,
            &["prefetch", "actor:unknown"],
        );
    }
}

fn base_name(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

/// Registry hive evidence: USB storage devices, and program launches (BAM, UserAssist) from temporary or download
/// folders that Prefetch does not already explain.
fn rule_hives(ctx: &mut Ctx) {
    let parsed = ctx.parsed;
    for d in parsed.hives.usb.iter().take(30) {
        let mut times = Vec::new();
        if let Some(t) = d.first_install_ms {
            times.push(format!("first installed at {}", human(t)));
        }
        if let Some(t) = d.last_arrival_ms {
            times.push(format!("last connected at {}", human(t)));
        }
        if let Some(t) = d.last_removal_ms {
            times.push(format!("last removed at {}", human(t)));
        }
        let when = if times.is_empty() { String::new() } else { format!(" Windows recorded it {}.", times.join(", ")) };
        ctx.add(
            "usb-storage-device",
            FindingKind::ExternalDevice,
            Severity::Info,
            Provenance::Observed,
            format!("A USB storage device ({}, serial {}) has been connected to this computer.{when} Windows does not record which files were copied to or from it.", d.name, d.serial),
            d.last_arrival_ms.or(d.first_install_ms),
            vec![EvidenceRef { source: "raw/SYSTEM.hiv".into(), record: d.record.clone() }],
            &["usb", "actor:unknown"],
        );
    }

    // Names already explained by Prefetch (and then by BAM) are not repeated.
    let mut seen: HashSet<String> = parsed.prefetch.iter().map(|r| r.exe.to_ascii_lowercase()).collect();
    let mut bam: Vec<&crate::parsers::hive_reader::BamEntry> = parsed.hives.bam.iter().filter(|b| b.staging).collect();
    bam.sort_by_key(|b| std::cmp::Reverse(b.last_run_ms));
    let mut listed = 0;
    for b in bam {
        if !seen.insert(base_name(&b.path).to_ascii_lowercase()) {
            continue;
        }
        if listed >= 30 {
            break;
        }
        listed += 1;
        let (dl, dl_ev) = download_note(parsed, base_name(&b.path));
        let mut ev = vec![EvidenceRef { source: "raw/SYSTEM.hiv".into(), record: b.record.clone() }];
        ev.extend(dl_ev);
        ctx.add(
            "bam-staging-path",
            FindingKind::Execution,
            Severity::Low,
            Provenance::Observed,
            format!(
                "Windows' Background Activity Moderator (BAM) records that {} ran, most recently at {}. It is in a temporary or download location ({}) and has no Prefetch record. BAM shows that it was launched, not what it did.{dl}",
                base_name(&b.path),
                human(b.last_run_ms),
                b.path
            ),
            Some(b.last_run_ms),
            ev,
            &["bam", "actor:unknown"],
        );
    }

    let mut ua: Vec<&crate::parsers::hive_reader::UserAssistEntry> = parsed.hives.userassist.iter().filter(|u| u.staging && !u.name.to_ascii_lowercase().ends_with(".lnk")).collect();
    ua.sort_by_key(|u| std::cmp::Reverse(u.last_run_ms.unwrap_or(0)));
    let mut listed = 0;
    for u in ua {
        if !seen.insert(base_name(&u.name).to_ascii_lowercase()) {
            continue;
        }
        if listed >= 30 {
            break;
        }
        listed += 1;
        let when = u.last_run_ms.map(|t| format!(", most recently at {}", human(t))).unwrap_or_default();
        let (dl, dl_ev) = download_note(parsed, base_name(&u.name));
        let mut ev = vec![EvidenceRef { source: "raw/HKCU_current_user.hiv".into(), record: u.record.clone() }];
        ev.extend(dl_ev);
        let times = if u.run_count > 0 { format!(" {} time{}", u.run_count, if u.run_count == 1 { "" } else { "s" }) } else { String::new() };
        ctx.add(
            "userassist-staging-path",
            FindingKind::Execution,
            Severity::Low,
            Provenance::Observed,
            format!(
                "Windows' UserAssist records that {} ({}) was launched{times}{when}. It is in a temporary or download location and has no Prefetch or BAM record. UserAssist shows that it was launched, not what it did.{dl}",
                base_name(&u.name),
                u.name
            ),
            u.last_run_ms,
            ev,
            &["userassist", "actor:unknown"],
        );
    }
}

/// Where a file of this name was downloaded from, if a browser recorded it, and the citation for it.
fn download_note(parsed: &Parsed, file: &str) -> (String, Vec<EvidenceRef>) {
    let f = file.to_ascii_lowercase();
    if f.is_empty() {
        return (String::new(), Vec::new());
    }
    let mut hits: Vec<&crate::parsers::browser_reader::Download> = parsed.browser.downloads.iter().filter(|d| d.file.to_ascii_lowercase() == f).collect();
    if hits.is_empty() {
        return (String::new(), Vec::new());
    }
    hits.sort_by_key(|d| std::cmp::Reverse(d.start_ms.unwrap_or(0)));
    let d = hits[0];
    let from = if d.host.is_empty() { String::new() } else { format!(" from {}", d.host) };
    let via = if !d.page_host.is_empty() && d.page_host != d.host { format!(", opened from a page on {}", d.page_host) } else { String::new() };
    let when = d.start_ms.map(|t| format!(" at {}", human(t))).unwrap_or_default();
    let more = if hits.len() > 1 { format!(" ({} downloads have this name; the latest is shown)", hits.len()) } else { String::new() };
    (
        format!(" {} recorded downloading a file with this name{from}{via}{when}{more}.", d.browser),
        vec![EvidenceRef { source: format!("raw/{}", d.source_file), record: format!("download {}", d.id) }],
    )
}

/// Browser downloads that the browser itself flagged, and executable-like files fetched from a bare IP address.
/// Ordinary installers from named sites are not findings: they appear in the Inventory and as the source of the findings
/// about the programs that later ran.
fn rule_browser(ctx: &mut Ctx) {
    let parsed = ctx.parsed;
    let (mut flagged, mut ips) = (0, 0);
    for d in &parsed.browser.downloads {
        let when = d.start_ms.map(|t| format!(" at {}", human(t))).unwrap_or_default();
        let from = if d.host.is_empty() { "an unknown address".to_string() } else { d.host.clone() };
        let ev = vec![EvidenceRef { source: format!("raw/{}", d.source_file), record: format!("download {}", d.id) }];
        if let (Some(why), true) = (danger_text(d.danger), flagged < 20) {
            flagged += 1;
            ctx.add(
                "browser-download-flagged",
                FindingKind::MaliciousBinary,
                Severity::Medium,
                Provenance::Observed,
                format!("{} flagged the download of {} from {from} as {why}{when}. Whether the file was kept or run is not recorded in the browser history.", d.browser, d.file),
                d.start_ms,
                ev.clone(),
                &["browser", "download"],
            );
        }
        if d.executable_like && is_ip_host(&d.host) && ips < 20 {
            ips += 1;
            ctx.add(
                "browser-download-from-ip",
                FindingKind::Execution,
                Severity::Low,
                Provenance::Observed,
                format!("{} downloaded {} from the numeric address {}{when}, not from a named website. Programs fetched that way are less likely to come from a normal publisher.", d.browser, d.file, d.host),
                d.start_ms,
                ev,
                &["browser", "download"],
            );
        }
    }
}

/// SRUM: programs that sent a lot of data (what may have leaked), and programs in staging locations that sent any real amount.
/// SRUM says how much a program sent and received per hour, not where it went or what it contained.
fn rule_srum(ctx: &mut Ctx) {
    const MB: u64 = 1 << 20;
    let parsed = ctx.parsed;
    let mut listed = 0;
    for a in &parsed.srum.apps {
        let (rule, sev) = if a.staging && a.sent >= 10 * MB {
            ("srum-upload-from-staging-path", Severity::Medium)
        } else if a.sent >= 1024 * MB || (a.sent >= 100 * MB && a.sent > a.recv.saturating_mul(2)) {
            ("srum-large-upload", Severity::Low)
        } else {
            continue;
        };
        if listed >= 25 {
            ctx.gaps.push("More programs than the 25 listed as findings sent large amounts of data; see the Inventory (Network use per program) for all of them.".into());
            break;
        }
        listed += 1;
        let Some(top) = a.top_day() else { continue };
        let staging = if a.staging { ", which runs from a temporary or download location," } else { "" };
        let who = if a.is_unnamed() {
            format!("Network traffic that SRUM no longer holds a program name for {}", a.exe.trim_start_matches("unnamed program "))
        } else {
            format!("{} ({})", a.exe, a.readable_path())
        };
        ctx.add(
            rule,
            FindingKind::PotentialExfiltration,
            sev,
            Provenance::Observed,
            format!(
                "{who}{staging} sent {} and received {} over the network between {} and {}, according to SRUM. Its busiest upload day was {} ({} sent). SRUM does not record where the data went or what it contained.",
                bytes_text(a.sent),
                bytes_text(a.recv),
                human(a.first_ms),
                human(a.last_ms),
                day_iso(top.day_ms),
                bytes_text(top.sent)
            ),
            Some(top.day_ms),
            vec![EvidenceRef { source: "raw/SRUDB.dat".into(), record: a.day_record(top.day_ms) }],
            &["srum", "network", "actor:unknown"],
        );
    }
}

/// Amcache entries for a file name. Windows stores the name cut at 16 characters in the key, so a 16-character entry
/// also matches any longer name that starts with it.
fn amcache_for<'a>(parsed: &'a Parsed, file: &str) -> Vec<&'a AmcacheEntry> {
    let f = file.to_ascii_lowercase();
    if f.is_empty() {
        return Vec::new();
    }
    parsed
        .amcache
        .iter()
        .filter(|e| {
            let n = e.name.to_ascii_lowercase();
            e.kind == "file" && (n == f || (n.chars().count() == 16 && f.starts_with(&n)))
        })
        .collect()
}

/// One sentence naming what the Amcache adds about a file, and the citations for it.
fn amcache_note(hits: &[&AmcacheEntry]) -> (String, Vec<EvidenceRef>) {
    let Some(first) = hits.first() else { return (String::new(), Vec::new()) };
    let when = first.updated_ms.map(|t| format!(", last updated at {}", human(t))).unwrap_or_default();
    let hash = if first.sha1.is_empty() { String::new() } else { format!(" (SHA-1 {})", first.sha1) };
    let more = if hits.len() > 1 { format!(" It lists {} files with this name; the first is shown.", hits.len()) } else { String::new() };
    let text = format!(" Windows' application inventory (Amcache) also lists a file with this name{hash}{when}.{more}");
    let ev = hits.iter().take(2).map(|e| EvidenceRef { source: "raw/Amcache.hve".into(), record: e.record.clone() }).collect();
    (text, ev)
}

/// Windows' application inventory (Amcache). Presence means Windows saw a file, not that it ran, so it is only raised for
/// files in staging locations that Prefetch does not already explain, and for unsigned kernel drivers.
fn rule_amcache(ctx: &mut Ctx) {
    let parsed = ctx.parsed;
    let ran: HashSet<String> = parsed.prefetch.iter().map(|r| r.exe.to_ascii_lowercase()).collect();
    let mut files: Vec<&AmcacheEntry> = parsed.amcache.iter().filter(|e| e.kind == "file" && e.staging && !ran.contains(&e.name.to_ascii_lowercase())).collect();
    files.sort_by_key(|e| std::cmp::Reverse(e.updated_ms.unwrap_or(0)));
    if files.len() > 40 {
        ctx.gaps.push(format!("{} inventoried files sit in temporary or download locations without a Prefetch record; only the 40 most recent are listed as findings. Use the Inventory (Amcache) for the rest.", files.len()));
    }
    for e in files.into_iter().take(40) {
        let when = e.updated_ms.map(|t| format!(", last updated at {}", human(t))).unwrap_or_default();
        let hash = if e.sha1.is_empty() { String::new() } else { format!(" SHA-1 {}.", e.sha1) };
        let (dl, dl_ev) = download_note(parsed, &e.name);
        let mut ev = vec![EvidenceRef { source: "raw/Amcache.hve".into(), record: e.record.clone() }];
        ev.extend(dl_ev);
        ctx.add(
            "amcache-staging-path",
            FindingKind::Execution,
            Severity::Low,
            Provenance::Observed,
            format!(
                "Windows' application inventory (Amcache) lists {} ({}){when}.{hash} It is in a temporary or download location and has no Prefetch record, so this shows Windows saw the file, not that it ran.{dl}",
                e.name, e.path
            ),
            e.updated_ms,
            ev,
            &["amcache"],
        );
    }
    for e in parsed.amcache.iter().filter(|e| e.kind == "driver" && e.signed == Some(false) && e.in_box != Some(true)).take(20) {
        let company = if e.publisher.is_empty() { String::new() } else { format!(" from {}", e.publisher) };
        let when = e.updated_ms.map(|t| format!(", last updated at {}", human(t))).unwrap_or_default();
        ctx.add(
            "amcache-unsigned-driver",
            FindingKind::MaliciousBinary,
            Severity::Medium,
            Provenance::Observed,
            format!("The kernel driver {}{company} is recorded in the application inventory (Amcache) as loaded without a valid signature{when}. Unsigned drivers run with full system access.", e.name),
            e.updated_ms,
            vec![EvidenceRef { source: "raw/Amcache.hve".into(), record: e.record.clone() }],
            &["amcache", "driver"],
        );
    }
}

/// Known-software baseline: matching findings are demoted and tagged, never removed.
pub fn apply_baseline(mut findings: Vec<Finding>, cfg: &Config) -> Vec<Finding> {
    for f in findings.iter_mut() {
        if f.provenance == Provenance::Missing || f.kind == FindingKind::InvestigatorActivity {
            continue;
        }
        if let Some(b) = cfg.baseline_match(&f.rule, &f.summary) {
            f.severity = b.apply(f.severity);
            f.tags.push(format!("baseline:{}", b.label));
            if let Some(t) = &b.tag {
                f.tags.push(t.clone());
            }
        }
    }
    findings
}

/// The schema's promise, enforced: Observed and Inferred findings must cite evidence. A rule that breaks it is
/// reported as a gap instead of producing a claim nobody can check.
pub fn enforce_citations(findings: Vec<Finding>) -> (Vec<Finding>, Vec<String>) {
    let mut dropped = Vec::new();
    let kept = findings
        .into_iter()
        .filter(|f| {
            let ok = f.is_well_formed();
            if !ok {
                dropped.push(format!("Internal check: rule \"{}\" produced a finding without cited evidence, so it was left out of the results.", f.rule));
            }
            ok
        })
        .collect();
    (kept, dropped)
}

pub fn run(case: &Case, cfg: &Config, parsed: &Parsed) -> Analysis {
    let mut ctx = Ctx { case, cfg, parsed, clock_windows: Vec::new(), findings: Vec::new(), gaps: Vec::new(), events: Vec::new(), footprint: None };
    ctx.events = merge_events(&mut ctx);
    ctx.clock_windows = wrong_clock_windows(&ctx.events);
    if let Some(log) = case.top_text("collection_log.txt") {
        let times: Vec<i64> = log
            .lines()
            .filter_map(|l| l.strip_prefix('[')?.split_once(']').and_then(|(t, _)| rfc3339_ms(t)))
            .collect();
        if let (Some(a), Some(b)) = (times.iter().min(), times.iter().max()) {
            ctx.footprint = Some((*a, *b));
        }
    }
    let mut cov = coverage(&ctx);
    if let (Some(a), Some(b)) = (parsed.srum.first_ms, parsed.srum.last_ms) {
        cov.push(CoverageRow { source: "SRUM network usage".into(), first: Some(a), last: Some(b), basis: "exported SRUM database" });
    }
    for s in &parsed.browser.sources {
        if let (Some(a), Some(b)) = (s.first_ms, s.last_ms) {
            cov.push(CoverageRow { source: format!("{} history ({})", s.browser, s.profile), first: Some(a), last: Some(b), basis: "browser history database" });
        }
    }
    rule_coverage_gaps(&mut ctx, &cov);
    rule_defender_exclusions(&mut ctx);
    rule_defender_state(&mut ctx);
    rule_drivers_and_services_from_events(&mut ctx);
    rule_services_snapshot(&mut ctx);
    rule_autoruns_and_tasks(&mut ctx);
    rule_processes(&mut ctx);
    rule_logons(&mut ctx);
    rule_powershell(&mut ctx);
    rule_logging_posture(&mut ctx);
    rule_clock_changes(&mut ctx);
    rule_log_cleared(&mut ctx);
    rule_defender_protection(&mut ctx);
    rule_rdp_sessions(&mut ctx);
    rule_prefetch(&mut ctx);
    rule_amcache(&mut ctx);
    rule_hives(&mut ctx);
    rule_srum(&mut ctx);
    rule_browser(&mut ctx);

    if cov.iter().any(|r| r.basis.starts_with("lower bound")) {
        ctx.gaps.push("Log coverage is a lower bound, taken from the earliest and latest collected highlight events, because this case has no exact coverage file (data/eventlog_coverage.json). A new collection gives exact ranges.".into());
    }
    ctx.gaps.extend(parsed.problems.iter().cloned());
    ctx.gaps.extend(case.unanalyzed_sources(!parsed.prefetch.is_empty(), !parsed.logs.is_empty(), !parsed.amcache.is_empty(), !parsed.hives.is_empty(), !parsed.srum.is_empty(), !parsed.browser.is_empty()));

    if let Some(g) = case.top_text("gaps.txt") {
        for line in g.lines().filter(|l| !l.trim().is_empty() && !l.starts_with("No gaps")) {
            ctx.gaps.push(format!("collector: {line}"));
        }
    }
    let sys = case.records("system").and_then(|r| r.into_iter().next()).unwrap_or(Value::Null);
    let mut findings = apply_baseline(ctx.findings, cfg);
    let (kept, dropped) = enforce_citations(findings);
    findings = kept;
    ctx.gaps.extend(dropped);
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.time_utc.cmp(&b.time_utc)));
    for (n, f) in findings.iter_mut().enumerate() {
        f.id = format!("F{:03}", n + 1);
    }
    Analysis {
        host: s(&sys, "Host").to_string(),
        collected: s(&sys, "CollectedUtc").to_string(),
        elevated: sys.get("Elevated").and_then(Value::as_bool).unwrap_or(false),
        findings,
        coverage: cov,
        gaps: ctx.gaps,
        rules_run: 19,
        events: ctx.events,
        prefetch: parsed.prefetch.clone(),
        amcache: parsed.amcache.clone(),
        hives: parsed.hives.clone(),
        srum: parsed.srum.clone(),
        browser: parsed.browser.clone(),
        notes: parsed.notes.clone(),
        config_source: cfg.source.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_addresses() {
        assert!(is_private("192.168.1.5") && is_private("172.20.0.1") && is_private("::1"));
        assert!(!is_private("172.32.0.1") && !is_private("8.8.8.8"));
    }

    fn finding(rule: &str, sev: Severity, prov: Provenance, evidence: usize, summary: &str) -> Finding {
        Finding {
            id: "F001".into(),
            rule: rule.into(),
            kind: FindingKind::Persistence,
            severity: sev,
            provenance: prov,
            summary: summary.into(),
            time_utc: None,
            evidence: (0..evidence).map(|i| EvidenceRef { source: "data/x.json".into(), record: format!("#{i}") }).collect(),
            tags: vec![],
        }
    }

    #[test]
    fn findings_without_evidence_are_dropped_and_reported() {
        let list = vec![
            finding("a", Severity::Low, Provenance::Observed, 1, "ok"),
            finding("b", Severity::Low, Provenance::Observed, 0, "no evidence"),
            finding("c", Severity::Low, Provenance::Inferred, 0, "no evidence either"),
            finding("d", Severity::Low, Provenance::Missing, 0, "a gap may stand alone"),
        ];
        let (kept, notes) = enforce_citations(list);
        assert_eq!(kept.iter().map(|f| f.rule.as_str()).collect::<Vec<_>>(), ["a", "d"]);
        assert_eq!(notes.len(), 2);
        assert!(notes[0].contains("\"b\""));
    }

    #[test]
    fn baseline_demotes_known_software_and_keeps_the_rest() {
        let cfg = Config::defaults();
        let list = vec![
            finding("autorun-entry", Severity::Low, Provenance::Observed, 1, r#"Startup entry "Bitwarden" in HKCU\Run launches: C:\Users\x\AppData\Local\Programs\Bitwarden\Bitwarden.exe"#),
            finding("autorun-entry", Severity::Medium, Provenance::Observed, 1, r"Startup entry launches: powershell -enc AAAA"),
            finding("service-snapshot", Severity::Medium, Provenance::Observed, 1, r"Service X runs from C:\ProgramData\IObit\x.exe"),
        ];
        let out = apply_baseline(list, &cfg);
        assert_eq!(out[0].severity, Severity::Info);
        assert!(out[0].tags.contains(&"baseline:Bitwarden".to_string()));
        assert_eq!(out[1].severity, Severity::Medium);
        assert!(out[1].tags.is_empty());
        assert_eq!(out[2].severity, Severity::Low);
        assert!(out[2].tags.contains(&"pua".to_string()));
    }

    #[test]
    fn parses_event_fields() {
        let m = "A service was installed. |  | Service Name:  cpuz154 | Service File Name:  C:\\WINDOWS\\temp\\cpuz154\\cpuz154_x64.sys | Service Type:  kernel mode driver";
        assert_eq!(field(m, "Service Name:"), Some("cpuz154"));
        assert_eq!(field(m, "Service File Name:"), Some("C:\\WINDOWS\\temp\\cpuz154\\cpuz154_x64.sys"));
    }
}
