//! End-to-end regression test: analyze a small synthetic case (tests/fixtures/case_min, no real machine data) and
//! check the findings, the citation guarantee, the baseline, the database queries, annotations and the report.

use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use tl_core::{analyze_case, api, notes};

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join("case_min")
}

/// A fresh scratch folder holding a copy-free analysis output (the fixture itself is never written to).
fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tl_it_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn analyze(out: &Path) -> Value {
    analyze_case(&fixture(), out).expect("analysis runs");
    serde_json::from_str(&fs::read_to_string(out.join("findings.json")).unwrap()).unwrap()
}

fn find<'a>(doc: &'a Value, rule: &str) -> Vec<&'a Value> {
    doc["findings"].as_array().unwrap().iter().filter(|f| f["rule"] == rule).collect()
}

#[test]
fn expected_findings_come_out_of_the_fixture() {
    let out = scratch("findings");
    let doc = analyze(&out);

    // coverage: System log start, Security starting four days later, with honest lower-bound wording
    let era = find(&doc, "era-boundary");
    assert_eq!(era.len(), 1);
    assert_eq!(era[0]["severity"], "Info");
    assert!(era[0]["summary"].as_str().unwrap().contains("10 Oct 2026 16:53 UTC"));
    assert!(era[0]["summary"].as_str().unwrap().contains("lower bound"));
    let late = find(&doc, "security-log-starts-late");
    assert_eq!(late.len(), 1);
    assert_eq!(late[0]["provenance"], "Missing");
    assert!(late[0]["summary"].as_str().unwrap().contains("3 days"));

    // Defender exclusions: whole drives are Medium, actor never guessed
    let ex = find(&doc, "defender-exclusion");
    assert_eq!(ex.len(), 2);
    assert!(ex.iter().all(|f| f["severity"] == "Medium" && f["tags"].as_array().unwrap().iter().any(|t| t == "actor:unknown")));
    assert!(ex.iter().any(|f| f["summary"].as_str().unwrap().contains("17:57 UTC")));

    // kernel driver from a temp folder
    let drv = find(&doc, "service-from-writable-path");
    assert_eq!(drv.len(), 1);
    assert_eq!(drv[0]["severity"], "Medium");
    assert!(drv[0]["summary"].as_str().unwrap().contains("cpuzfix"));

    // PowerShell: the collector's own script block is investigator activity, the other one is a real hit
    assert_eq!(find(&doc, "powershell-keyword").len(), 1);
    assert!(find(&doc, "investigator-footprint")[0]["summary"].as_str().unwrap().starts_with("1 PowerShell"));

    // unsigned process in a writable path, and the logging-posture gap
    assert_eq!(find(&doc, "process-unsigned-writable").len(), 1);
    assert_eq!(find(&doc, "evidence-readiness")[0]["provenance"], "Missing");
    assert!(find(&doc, "defender-no-history").len() == 1);
}

#[test]
fn baseline_demotes_known_software_but_not_the_suspicious_entry() {
    let out = scratch("baseline");
    let doc = analyze(&out);
    let autoruns = find(&doc, "autorun-entry");
    assert_eq!(autoruns.len(), 2);
    let bitwarden = autoruns.iter().find(|f| f["summary"].as_str().unwrap().contains("Bitwarden")).unwrap();
    assert_eq!(bitwarden["severity"], "Info");
    assert!(bitwarden["tags"].as_array().unwrap().iter().any(|t| t == "baseline:Bitwarden"));
    let updater = autoruns.iter().find(|f| f["summary"].as_str().unwrap().contains("Updater")).unwrap();
    assert_eq!(updater["severity"], "Medium");
}

#[test]
fn every_reported_finding_cites_evidence_unless_it_is_a_gap() {
    let out = scratch("citations");
    let doc = analyze(&out);
    for f in doc["findings"].as_array().unwrap() {
        let missing = f["provenance"] == "Missing";
        let cites = !f["evidence"].as_array().unwrap().is_empty();
        assert!(missing || cites, "finding {} ({}) has no evidence", f["id"], f["rule"]);
    }
}

#[test]
fn report_names_what_was_collected_but_not_analyzed() {
    let out = scratch("gaps");
    let doc = analyze(&out);
    let gaps: Vec<&str> = doc["gaps"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(gaps.iter().any(|g| g.contains("2 Prefetch files")), "{gaps:?}");
    assert!(gaps.iter().any(|g| g.contains("Amcache")));
    assert!(gaps.iter().any(|g| g.contains("full event log")));
    assert!(gaps.iter().any(|g| g.contains("lower bound")));
    let md = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(md.contains("What this analysis cannot tell you"));
    assert!(md.contains("Rules: built-in defaults"));
}

#[test]
fn database_answers_timeline_search_inventory_and_noise_rules() {
    let out = scratch("db");
    analyze(&out);
    let db = out.join("tracelayer.db").to_string_lossy().into_owned();

    let ov = api::dispatch("overview", &json!({ "db": db })).unwrap();
    assert_eq!(ov["meta"]["host"], "FIXTURE-PC");
    assert_eq!(ov["meta"]["elevated"], "true");

    // full-text search finds the driver install
    let hits = api::dispatch("timeline", &json!({ "db": db, "text": "cpuzfix" })).unwrap();
    assert!(hits["total"].as_i64().unwrap() >= 1);
    assert_eq!(hits["rows"][0]["category"], "service");

    // routine PowerShell script blocks are hidden by default, and shown when a finding cites them
    let all = api::dispatch("timeline", &json!({ "db": db, "categories": ["powershell"] })).unwrap();
    let with_noise = api::dispatch("timeline", &json!({ "db": db, "categories": ["powershell"], "includeNoise": true })).unwrap();
    assert_eq!(all["total"], 1, "only the cited script block is visible");
    assert_eq!(with_noise["total"], 2);

    let items = api::dispatch("items", &json!({ "db": db, "kind": "process" })).unwrap();
    assert_eq!(items.as_array().unwrap().len(), 2);
}

#[test]
fn annotations_survive_reanalysis_and_appear_in_the_report() {
    let out = scratch("notes");
    analyze(&out);
    let db = out.join("tracelayer.db").to_string_lossy().into_owned();

    let list = api::dispatch("findings", &json!({ "db": db })).unwrap();
    let drv = list.as_array().unwrap().iter().find(|f| f["rule"] == "service-from-writable-path").unwrap().clone();
    assert_eq!(drv["status"], "open");

    let saved = api::dispatch("annotate", &json!({ "db": db, "id": drv["id"], "status": "explained", "note": "Driver Booster, confirmed by owner" })).unwrap();
    assert_eq!(saved["status"], "explained");
    assert!(out.join(notes::FILE).is_file());

    // analyze the same case again: the database is rebuilt, the annotation is still attached
    let doc = analyze(&out);
    let after = api::dispatch("findings", &json!({ "db": db })).unwrap();
    let drv2 = after.as_array().unwrap().iter().find(|f| f["rule"] == "service-from-writable-path").unwrap();
    assert_eq!(drv2["status"], "explained");
    assert_eq!(drv2["note"], "Driver Booster, confirmed by owner");
    assert_eq!(find(&doc, "service-from-writable-path")[0]["status"], "explained");
    let md = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(md.contains("Reviewed: Explained"));
    assert!(md.contains("Driver Booster, confirmed by owner"));
    assert!(md.contains("still open"));

    // clearing it returns the finding to open
    api::dispatch("annotate", &json!({ "db": db, "id": drv2["id"], "status": "open", "note": "" })).unwrap();
    let cleared = api::dispatch("findings", &json!({ "db": db })).unwrap();
    assert!(cleared.as_array().unwrap().iter().all(|f| f["status"] == "open"));
    assert!(api::dispatch("annotate", &json!({ "db": db, "id": "F999", "status": "benign" })).is_err());
    assert!(api::dispatch("annotate", &json!({ "db": db, "id": drv2["id"], "status": "maybe" })).is_err());
}

#[test]
fn a_custom_rules_file_extends_the_baseline_and_a_broken_one_is_reported() {
    let out = scratch("custom");
    fs::write(out.join("tracelayer.rules.json"), r#"{ "baseline": [ { "label": "FixtureUpdater", "rule": "autorun-entry", "contains": ["-enc qujd"], "action": "demote", "reason": "test" } ] }"#).unwrap();
    let doc = analyze(&out);
    let updater = find(&doc, "autorun-entry").into_iter().find(|f| f["summary"].as_str().unwrap().contains("Updater")).unwrap().clone();
    assert_eq!(updater["severity"], "Info");
    assert!(doc["rules_config"].as_str().unwrap().contains("tracelayer.rules.json"));

    fs::write(out.join("tracelayer.rules.json"), "{ nope").unwrap();
    let doc = analyze(&out);
    assert!(doc["gaps"].as_array().unwrap().iter().any(|g| g.as_str().unwrap().contains("built-in rules were used instead")));
}

/// Rules that only full logs and Prefetch can feed. The parsers need real binary files, so these records are built by
/// hand in the same shape the readers produce (the readers themselves are unit-tested against real record shapes).
#[test]
fn full_log_and_prefetch_rules_fire_and_link_to_their_records() {
    use tl_core::case::Case;
    use tl_core::config::Config;
    use tl_core::parsers::{LogInfo, Parsed, PfRun};

    let ms = |iso: &str| tl_core::timeutil::rfc3339_ms(iso).unwrap();
    let ev = |id: i64, log: &str, provider: &str, t: &str, msg: &str, rec: &str| {
        json!({ "Id": id, "LogName": log, "Provider": provider, "TimeCreated": format!("/Date({})/", ms(t)), "Message": msg, "_src": format!("evtx/{}.evtx", log.replace('/', "%4")), "_rec": rec })
    };
    let mut parsed = Parsed::default();
    parsed.logs.push(LogInfo { name: "System".into(), file: "System.evtx".into(), records: 3000, errors: 0, first: Some(ms("2026-10-10T16:53:38Z")), last: Some(ms("2026-10-22T18:10:05Z")) });
    parsed.events = vec![
        ev(1, "System", "Microsoft-Windows-Kernel-General", "2026-10-10T16:53:40Z", "The system time was changed. | Old time:  2026-10-10T21:23:00Z | New time:  2026-10-10T16:53:00Z | Reason:  1 | Process:  \\Device\\HarddiskVolume3\\Windows\\System32\\svchost.exe", "record 362"),
        ev(1, "System", "Microsoft-Windows-Kernel-General", "2026-10-11T15:08:09Z", "The system time was changed. | Old time:  2026-10-11T13:38:00Z | New time:  2026-10-11T15:08:00Z | Reason:  2 | Process:  ", "record 1042"),
        ev(1102, "Security", "Microsoft-Windows-Eventlog", "2026-10-15T09:00:00Z", "The audit or event log was cleared. | Account:  PC\\mallory", "record 77"),
        ev(5001, "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Windows Defender", "2026-10-15T09:01:00Z", "Microsoft-Windows-Windows Defender: event 5001", "record 12"),
        ev(21, "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "Microsoft-Windows-TerminalServices-LocalSessionManager", "2026-10-16T10:00:00Z", "Remote Desktop Services session event 21. | User:  PC\\RDJ | Session:  2 | Address:  203.0.113.7", "record 5"),
        ev(21, "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "Microsoft-Windows-TerminalServices-LocalSessionManager", "2026-10-16T10:05:00Z", "Remote Desktop Services session event 21. | User:  PC\\RDJ | Session:  3 | Address:  LOCAL", "record 6"),
    ];
    parsed.prefetch = vec![
        PfRun { file: "SETUP.TMP-AAAA.pf".into(), exe: "SETUP.TMP".into(), version: 31, run_count: 2, runs_ms: vec![ms("2026-10-12T19:12:00Z"), ms("2026-10-12T19:10:00Z")], image: Some(r"\VOLUME{01d}\USERS\RDJ\APPDATA\LOCAL\TEMP\IS-1.TMP\SETUP.TMP".into()), staging: true, loaded_files: 40 },
        PfRun { file: "SVCHOST.EXE-BBBB.pf".into(), exe: "SVCHOST.EXE".into(), version: 31, run_count: 90, runs_ms: vec![ms("2026-10-12T19:12:00Z")], image: Some(r"\VOLUME{01d}\WINDOWS\SYSTEM32\SVCHOST.EXE".into()), staging: false, loaded_files: 80 },
    ];

    let case = Case::open(&fixture()).unwrap();
    let a = tl_core::rules::run(&case, &Config::defaults(), &parsed);
    let rule = |r: &str| a.findings.iter().filter(|f| f.rule == r).collect::<Vec<_>>();

    // only the program-set clock change counts; the resume-from-sleep one (reason 2) does not
    let clock = rule("clock-change");
    assert_eq!(clock.len(), 1);
    assert!(clock[0].summary.contains("set back by 4 h 30 min (changed by svchost.exe)"), "{}", clock[0].summary);
    assert_eq!(clock[0].evidence[0].source, "evtx/System.evtx");
    assert_eq!(clock[0].evidence[0].record, "record 362");
    assert_eq!(rule("log-cleared")[0].severity, tl_schema::Severity::High);
    assert!(rule("log-cleared")[0].summary.contains("mallory"));
    assert_eq!(rule("defender-protection-off").len(), 1);
    let rdp = rule("rdp-remote-session");
    assert_eq!(rdp.len(), 1, "LOCAL sessions are ignored");
    assert!(rdp[0].summary.contains("203.0.113.7"));
    let pf = rule("prefetch-staging-path");
    assert_eq!(pf.len(), 1, "system binaries are not flagged");
    assert!(pf[0].summary.contains("SETUP.TMP ran 2 times") && pf[0].summary.contains(r"\USERS\RDJ\APPDATA\LOCAL\TEMP"));
    assert_eq!(pf[0].evidence[0].source, "raw/Prefetch/SETUP.TMP-AAAA.pf");
    // exact coverage comes from the parsed log, so no "lower bound" wording for System
    assert!(a.coverage.iter().any(|c| c.source == "System" && c.basis == "exported event log"));
    assert!(a.findings.iter().all(|f| f.is_well_formed()));

    // the database links each finding to the very record it cites
    let out = scratch("fulllogs");
    tl_core::ingest::build(&case, &a, &out.join("tracelayer.db")).unwrap();
    let db = out.join("tracelayer.db").to_string_lossy().into_owned();
    let findings = api::dispatch("findings", &json!({ "db": db })).unwrap();
    let clock = findings.as_array().unwrap().iter().find(|f| f["rule"] == "clock-change").unwrap();
    assert!(clock["evidence"][0]["eventId"].is_i64(), "finding must link to its timeline event");
    let pf = findings.as_array().unwrap().iter().find(|f| f["rule"] == "prefetch-staging-path").unwrap();
    assert!(pf["evidence"][0]["eventId"].is_i64());
    // Prefetch shows up as inventory, and non-staging runs stay out of the default timeline
    let items = api::dispatch("items", &json!({ "db": db, "kind": "prefetch" })).unwrap();
    assert_eq!(items.as_array().unwrap().len(), 2);
    let visible = api::dispatch("timeline", &json!({ "db": db, "categories": ["process"] })).unwrap();
    let titles: Vec<String> = visible["rows"].as_array().unwrap().iter().map(|r| r["title"].as_str().unwrap().to_string()).collect();
    assert!(titles.iter().any(|t| t.contains("SETUP.TMP")) && !titles.iter().any(|t| t.contains("SVCHOST")), "{titles:?}");
}

/// Amcache entries are built by hand in the shape the reader produces (the reader itself is unit-tested and was checked
/// on a real hive): staging-path files that Prefetch does not explain, and unsigned drivers, become findings.
#[test]
fn amcache_findings_skip_what_prefetch_explains_and_link_to_their_entry() {
    use tl_core::case::Case;
    use tl_core::config::Config;
    use tl_core::parsers::{AmcacheEntry, Parsed, PfRun};

    let ms = |iso: &str| tl_core::timeutil::rfc3339_ms(iso).unwrap();
    let entry = |kind: &'static str, name: &str, path: &str, staging: bool, signed: Option<bool>| AmcacheEntry {
        kind,
        record: format!("Root\\Inventory{}\\{name}|1", if kind == "driver" { "DriverBinary" } else { "ApplicationFile" }),
        name: name.into(),
        path: path.into(),
        sha1: "4c896426610feedd3a0b198d564741c104a241e0".into(),
        publisher: "Acme".into(),
        version: "1.0".into(),
        size: Some(41472),
        updated_ms: Some(ms("2026-10-10T17:15:17Z")),
        os_component: Some(false),
        signed,
        in_box: if kind == "driver" { Some(false) } else { None },
        staging,
    };
    let mut parsed = Parsed::default();
    parsed.amcache = vec![
        entry("file", "cpuz154_x64.sys", r"c:\windows\temp\cpuz154\cpuz154_x64.sys", true, None),
        entry("file", "setup.tmp", r"c:\users\rdj\appdata\local\temp\is-1.tmp\setup.tmp", true, None),
        entry("file", "good.exe", r"c:\program files\good\good.exe", false, None),
        entry("driver", "evil.sys", "", false, Some(false)),
        entry("driver", "fine.sys", "", false, Some(true)),
        entry("program", "Some App", r"c:\program files\some app", false, None),
    ];
    // SETUP.TMP has a Prefetch record, so Amcache adds nothing for it
    parsed.prefetch = vec![PfRun { file: "SETUP.TMP-AAAA.pf".into(), exe: "SETUP.TMP".into(), version: 31, run_count: 1, runs_ms: vec![ms("2026-10-12T19:12:00Z")], image: None, staging: false, loaded_files: 3 }];

    let case = Case::open(&fixture()).unwrap();
    let a = tl_core::rules::run(&case, &Config::defaults(), &parsed);
    let rule = |r: &str| a.findings.iter().filter(|f| f.rule == r).collect::<Vec<_>>();

    let staged = rule("amcache-staging-path");
    assert_eq!(staged.len(), 1, "{:?}", staged.iter().map(|f| &f.summary).collect::<Vec<_>>());
    assert!(staged[0].summary.contains("cpuz154_x64.sys") && staged[0].summary.contains("SHA-1 4c896426610feedd3a0b198d564741c104a241e0"));
    assert!(staged[0].summary.contains("not that it ran"));
    assert_eq!(staged[0].evidence[0].source, "raw/Amcache.hve");
    let drivers = rule("amcache-unsigned-driver");
    assert_eq!(drivers.len(), 1);
    assert_eq!(drivers[0].severity, tl_schema::Severity::Medium);
    assert!(drivers[0].summary.contains("evil.sys") && !drivers[0].summary.contains("fine.sys"));
    assert!(a.findings.iter().all(|f| f.is_well_formed()));
    // the sample case has no Amcache.hve of its own, so nothing is reported as collected-but-unread because of it
    assert!(!a.gaps.iter().any(|g| g.contains("Amcache")));

    let out = scratch("amcache");
    tl_core::ingest::build(&case, &a, &out.join("tracelayer.db")).unwrap();
    let db = out.join("tracelayer.db").to_string_lossy().into_owned();
    let items = api::dispatch("items", &json!({ "db": db, "kind": "amcache" })).unwrap();
    assert_eq!(items.as_array().unwrap().len(), 6);
    let hash_search = api::dispatch("items", &json!({ "db": db, "kind": "amcache", "text": "4c896426610feedd" })).unwrap();
    assert_eq!(hash_search.as_array().unwrap().len(), 6, "the SHA-1 is searchable");
    let findings = api::dispatch("findings", &json!({ "db": db })).unwrap();
    let f = findings.as_array().unwrap().iter().find(|f| f["rule"] == "amcache-staging-path").unwrap();
    assert!(f["evidence"][0]["eventId"].is_i64(), "finding must link to its inventory event");
    // by default only the flagged entries appear in the timeline
    let tl = api::dispatch("timeline", &json!({ "db": db, "categories": ["file"] })).unwrap();
    let titles: Vec<String> = tl["rows"].as_array().unwrap().iter().map(|r| r["title"].as_str().unwrap().to_string()).collect();
    assert!(titles.iter().any(|t| t.contains("cpuz154_x64.sys")) && titles.iter().any(|t| t.contains("evil.sys")), "{titles:?}");
    assert!(!titles.iter().any(|t| t.contains("good.exe") || t.contains("fine.sys")), "{titles:?}");
}

/// On a Windows build whose Amcache stores only hashes (no paths), the hash still reaches the findings it belongs to.
#[test]
fn amcache_hashes_enrich_related_findings_by_file_name() {
    use tl_core::case::Case;
    use tl_core::config::Config;
    use tl_core::parsers::{AmcacheEntry, Parsed, PfRun};

    let ms = |iso: &str| tl_core::timeutil::rfc3339_ms(iso).unwrap();
    let bare = |name: &str, sha: &str, record: &str| AmcacheEntry {
        kind: "file", record: record.into(), name: name.into(), path: String::new(), sha1: sha.into(), publisher: String::new(), version: String::new(),
        size: None, updated_ms: Some(ms("2026-10-10T17:15:17Z")), os_component: None, signed: None, in_box: None, staging: false,
    };
    let mut parsed = Parsed::default();
    parsed.amcache = vec![
        bare("cpuzfix_x64.sys", "4c896426610feedd3a0b198d564741c104a241e0", "Root\\InventoryApplicationFile\\cpuzfix_x64.sys|1"),
        // Windows cuts the name at 16 characters
        bare("driver_booster_s", "1987e827393dbd6c2816f803eeb6ae658c77ea8f", "Root\\InventoryApplicationFile\\driver_booster_s|2"),
        // two different files share this name, so no hash may be attached to a Prefetch record by name alone
        bare("twin.exe", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Root\\InventoryApplicationFile\\twin.exe|3"),
        bare("twin.exe", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "Root\\InventoryApplicationFile\\twin.exe|4"),
    ];
    let pf = |exe: &str, file: &str| PfRun { file: file.into(), exe: exe.into(), version: 31, run_count: 1, runs_ms: vec![ms("2026-10-10T16:58:03Z")], image: Some(format!(r"\VOLUME{{01d}}\USERS\RDJ\APPDATA\LOCAL\TEMP\{exe}")), staging: true, loaded_files: 3 };
    parsed.prefetch = vec![pf("DRIVER_BOOSTER_SETUP.TMP", "DBS.pf"), pf("TWIN.EXE", "TWIN.pf")];

    let case = Case::open(&fixture()).unwrap();
    let a = tl_core::rules::run(&case, &Config::defaults(), &parsed);

    // the fixture's kernel driver (installed from a temp folder) gains the hash and a citation of the Amcache entry
    let drv = a.findings.iter().find(|f| f.rule == "service-from-writable-path").unwrap();
    assert!(drv.summary.contains("Amcache") && drv.summary.contains("SHA-1 4c896426610feedd3a0b198d564741c104a241e0"), "{}", drv.summary);
    assert!(drv.evidence.iter().any(|e| e.source == "raw/Amcache.hve" && e.record.contains("cpuzfix_x64.sys")));

    let pfs: Vec<_> = a.findings.iter().filter(|f| f.rule == "prefetch-staging-path").collect();
    let boost = pfs.iter().find(|f| f.summary.starts_with("DRIVER_BOOSTER_SETUP.TMP")).unwrap();
    assert!(boost.summary.contains("SHA-1 1987e827393dbd6c2816f803eeb6ae658c77ea8f"), "truncated 16-character names still match: {}", boost.summary);
    let twin = pfs.iter().find(|f| f.summary.starts_with("TWIN.EXE")).unwrap();
    assert!(!twin.summary.contains("SHA-1") && twin.evidence.len() == 1, "ambiguous names get no hash: {}", twin.summary);
    assert!(a.findings.iter().all(|f| f.is_well_formed()));
}

/// Registry-hive facts are built by hand in the shape the reader produces (the reader's decoders are unit-tested and were
/// checked against the live registry on a real case).
#[test]
fn registry_hive_artifacts_become_findings_inventory_and_timeline_events() {
    use tl_core::case::Case;
    use tl_core::config::Config;
    use tl_core::parsers::hive_reader::{BamEntry, NetProfile, UsbDevice, UserAssistEntry};
    use tl_core::parsers::{HiveFacts, Parsed, PfRun};

    let ms = |iso: &str| tl_core::timeutil::rfc3339_ms(iso).unwrap();
    let mut parsed = Parsed::default();
    parsed.hives = HiveFacts {
        usb: vec![UsbDevice {
            name: "SanDisk Ultra USB Device".into(),
            model: "SanDisk Ultra".into(),
            serial: "4C530001011006110371".into(),
            first_install_ms: Some(ms("2026-10-10T20:00:00Z")),
            last_arrival_ms: Some(ms("2026-10-20T09:30:00Z")),
            last_removal_ms: Some(ms("2026-10-20T10:05:00Z")),
            record: r"ControlSet001\Enum\USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C530001011006110371&0".into(),
        }],
        bam: vec![
            // explained by Prefetch: not repeated
            BamEntry { sid: "S-1-5-21-1".into(), path: r"\Users\RDJ\AppData\Local\Temp\IS-1.TMP\SETUP.TMP".into(), last_run_ms: ms("2026-10-12T19:12:00Z"), record: "bam setup".into(), staging: true },
            // new evidence
            BamEntry { sid: "S-1-5-21-1".into(), path: r"\Users\RDJ\Downloads\dropper.exe".into(), last_run_ms: ms("2026-10-21T08:00:00Z"), record: "bam dropper".into(), staging: true },
            // normal location: not flagged, but still inventory and (noise) timeline
            BamEntry { sid: "S-1-5-18".into(), path: r"\Windows\System32\cmd.exe".into(), last_run_ms: ms("2026-10-21T08:01:00Z"), record: "bam cmd".into(), staging: false },
        ],
        userassist: vec![
            // already reported through BAM: not repeated
            UserAssistEntry { name: r"\Users\*\Downloads\dropper.exe".into(), run_count: 2, focus_count: 1, focus_ms: 60_000, last_run_ms: Some(ms("2026-10-21T08:00:00Z")), record: "ua dropper".into(), staging: true },
            UserAssistEntry { name: r"\Users\*\Downloads\tool.exe".into(), run_count: 1, focus_count: 1, focus_ms: 120_000, last_run_ms: Some(ms("2026-10-22T08:00:00Z")), record: "ua tool".into(), staging: true },
        ],
        wifi: vec![NetProfile { name: "zolo_403".into(), kind: "wireless", created: Some("2026-10-10 14:23:08".into()), last_connected: Some("2026-10-22 08:45:55".into()), record: "profile".into() }],
        timezone: Some("Pacific Standard Time".into()),
    };
    parsed.prefetch = vec![PfRun { file: "SETUP.TMP-AAAA.pf".into(), exe: "SETUP.TMP".into(), version: 31, run_count: 1, runs_ms: vec![ms("2026-10-12T19:12:00Z")], image: None, staging: false, loaded_files: 3 }];

    let case = Case::open(&fixture()).unwrap();
    let a = tl_core::rules::run(&case, &Config::defaults(), &parsed);
    let rule = |r: &str| a.findings.iter().filter(|f| f.rule == r).collect::<Vec<_>>();

    let usb = rule("usb-storage-device");
    assert_eq!(usb.len(), 1);
    assert!(usb[0].summary.contains("SanDisk Ultra USB Device") && usb[0].summary.contains("last removed at 20 Oct 2026 10:05 UTC") && usb[0].summary.contains("not record which files"));
    assert_eq!(usb[0].kind.label(), "External device");
    assert_eq!(usb[0].evidence[0].source, "raw/SYSTEM.hiv");
    let bam = rule("bam-staging-path");
    assert_eq!(bam.len(), 1, "SETUP.TMP is explained by Prefetch and cmd.exe is a normal location");
    assert!(bam[0].summary.contains("dropper.exe") && bam[0].summary.contains("not what it did"));
    let ua = rule("userassist-staging-path");
    assert_eq!(ua.len(), 1, "dropper.exe was already reported through BAM");
    assert!(ua[0].summary.contains("tool.exe") && ua[0].summary.contains("launched 1 time,") || ua[0].summary.contains("launched 1 time"));
    assert!(a.findings.iter().all(|f| f.is_well_formed()));

    let out = scratch("hives");
    tl_core::ingest::build(&case, &a, &out.join("tracelayer.db")).unwrap();
    let db = out.join("tracelayer.db").to_string_lossy().into_owned();
    let count = |kind: &str| api::dispatch("items", &json!({ "db": db, "kind": kind })).unwrap().as_array().unwrap().len();
    assert_eq!((count("usb"), count("bam"), count("userassist"), count("wifi")), (1, 3, 2, 1));
    let ov = api::dispatch("overview", &json!({ "db": db })).unwrap();
    assert_eq!(ov["meta"]["computer_timezone"], "Pacific Standard Time");
    // USB first install, connect and removal are three timeline events, all linked to the finding
    let dev = api::dispatch("timeline", &json!({ "db": db, "categories": ["device"] })).unwrap();
    assert_eq!(dev["total"], 3);
    let findings = api::dispatch("findings", &json!({ "db": db })).unwrap();
    let f = findings.as_array().unwrap().iter().find(|f| f["rule"] == "usb-storage-device").unwrap();
    assert!(f["evidence"][0]["eventId"].is_i64(), "finding must link to its device events");
    // routine BAM runs (cmd.exe) are searchable but not in the default timeline
    let tl = api::dispatch("timeline", &json!({ "db": db, "categories": ["process"] })).unwrap();
    let titles: Vec<String> = tl["rows"].as_array().unwrap().iter().map(|r| r["title"].as_str().unwrap().to_string()).collect();
    assert!(titles.iter().any(|t| t.contains("dropper.exe")) && !titles.iter().any(|t| t.contains("cmd.exe")), "{titles:?}");
}

/// Times stamped just before the clock was set back are flagged; times after it are not.
#[test]
fn findings_in_the_pre_correction_clock_window_carry_a_warning() {
    use tl_core::case::Case;
    use tl_core::config::Config;
    use tl_core::parsers::{LogInfo, Parsed, PfRun};

    let ms = |iso: &str| tl_core::timeutil::rfc3339_ms(iso).unwrap();
    let ev = |id: i64, t: &str, msg: &str, rec: &str| {
        json!({ "Id": id, "LogName": "System", "Provider": "Microsoft-Windows-Kernel-General", "TimeCreated": format!("/Date({})/", ms(t)), "Message": msg, "_src": "evtx/System.evtx", "_rec": rec })
    };
    let mut parsed = Parsed::default();
    parsed.logs.push(LogInfo { name: "System".into(), file: "System.evtx".into(), records: 400, errors: 0, first: Some(ms("2026-10-10T16:53:38Z")), last: Some(ms("2026-10-22T18:10:05Z")) });
    parsed.events = vec![
        // record 1 was stamped by the fast clock at 21:16:26
        ev(12, "2026-10-10T21:16:26Z", "Operating system started", "record 1"),
        ev(1, "2026-10-10T16:53:40Z", "The system time was changed. | Old time:  2026-10-10T21:23:00Z | New time:  2026-10-10T16:53:00Z | Reason:  1 | Process:  svchost.exe", "record 362"),
    ];
    let pf = |exe: &str, t: &str| PfRun { file: format!("{exe}.pf"), exe: exe.into(), version: 31, run_count: 1, runs_ms: vec![ms(t)], image: Some(format!(r"\VOLUME{{01d}}\USERS\RDJ\APPDATA\LOCAL\TEMP\{exe}")), staging: true, loaded_files: 3 };
    parsed.prefetch = vec![pf("EARLY.TMP", "2026-10-10T21:19:00Z"), pf("AFTER.TMP", "2026-10-10T17:06:00Z"), pf("LATER.TMP", "2026-10-11T09:00:00Z")];

    let case = Case::open(&fixture()).unwrap();
    let a = tl_core::rules::run(&case, &Config::defaults(), &parsed);
    let text = |exe: &str| a.findings.iter().find(|f| f.rule == "prefetch-staging-path" && f.summary.starts_with(exe)).unwrap().summary.clone();
    assert!(text("EARLY.TMP").contains("may be wrong") && text("EARLY.TMP").contains("4 h 30 min"), "{}", text("EARLY.TMP"));
    assert!(!text("AFTER.TMP").contains("may be wrong"), "a run after the correction is fine: {}", text("AFTER.TMP"));
    assert!(!text("LATER.TMP").contains("may be wrong"));
    // the clock-change finding itself is not flagged
    let clock = a.findings.iter().find(|f| f.rule == "clock-change").unwrap();
    assert!(!clock.summary.contains("may be wrong"));
}

/// SRUM facts are built by hand in the shape the reader produces (the decoders and aggregation are unit-tested, and the
/// reader was run on a real database).
#[test]
fn srum_findings_inventory_and_timeline() {
    use tl_core::case::Case;
    use tl_core::config::Config;
    use tl_core::parsers::srum_reader::{SrumApp, SrumDay};
    use tl_core::parsers::{Parsed, SrumFacts};

    const MB: u64 = 1 << 20;
    let ms = |iso: &str| tl_core::timeutil::rfc3339_ms(iso).unwrap();
    let day = |iso: &str, sent: u64, recv: u64| SrumDay { day_ms: ms(iso), sent, recv };
    let app = |exe: &str, path: &str, staging: bool, days: Vec<SrumDay>| SrumApp {
        name: format!(r"\Device\HarddiskVolume3{path}"),
        exe: exe.into(),
        sent: days.iter().map(|d| d.sent).sum(),
        recv: days.iter().map(|d| d.recv).sum(),
        first_ms: days.first().unwrap().day_ms,
        last_ms: days.last().unwrap().day_ms,
        days,
        staging,
    };
    let mut parsed = Parsed::default();
    parsed.srum = SrumFacts {
        apps: vec![
            app("backup.exe", r"\Program Files\Backup\backup.exe", false, vec![day("2026-10-20T00:00:00Z", 300 * MB, 20 * MB), day("2026-10-21T00:00:00Z", 900 * MB, 10 * MB)]),
            app("dropper.exe", r"\Users\RDJ\Downloads\dropper.exe", true, vec![day("2026-10-21T00:00:00Z", 40 * MB, 1 * MB)]),
            app("browser.exe", r"\Program Files\Browser\browser.exe", false, vec![day("2026-10-20T00:00:00Z", 200 * MB, 3000 * MB)]),
            app("tiny.exe", r"\Program Files\Tiny\tiny.exe", false, vec![day("2026-10-20T00:00:00Z", 2 * MB, 1 * MB)]),
        ],
        records: 4000,
        first_ms: Some(ms("2026-09-20T00:00:00Z")),
        last_ms: Some(ms("2026-10-22T00:00:00Z")),
    };

    let case = Case::open(&fixture()).unwrap();
    let a = tl_core::rules::run(&case, &Config::defaults(), &parsed);
    let rule = |r: &str| a.findings.iter().filter(|f| f.rule == r).collect::<Vec<_>>();

    let big = rule("srum-large-upload");
    assert_eq!(big.len(), 1, "a download-heavy browser and a tiny program are not flagged");
    assert!(big[0].summary.starts_with("backup.exe") && big[0].summary.contains("1.2 GB") && big[0].summary.contains("2026-10-21 (900 MB sent)"), "{}", big[0].summary);
    assert!(big[0].summary.contains("does not record where the data went"));
    let staged = rule("srum-upload-from-staging-path");
    assert_eq!(staged.len(), 1);
    assert_eq!(staged[0].severity, tl_schema::Severity::Medium);
    assert!(staged[0].summary.contains("dropper.exe") && staged[0].summary.contains("temporary or download location"));
    assert_eq!(staged[0].kind.label(), "Potential exfiltration");
    assert!(a.coverage.iter().any(|c| c.source == "SRUM network usage" && c.first == Some(ms("2026-09-20T00:00:00Z"))));
    assert!(a.findings.iter().all(|f| f.is_well_formed()));

    let out = scratch("srum");
    tl_core::ingest::build(&case, &a, &out.join("tracelayer.db")).unwrap();
    let db = out.join("tracelayer.db").to_string_lossy().into_owned();
    let items = api::dispatch("items", &json!({ "db": db, "kind": "srum" })).unwrap();
    assert_eq!(items.as_array().unwrap().len(), 4);
    let findings = api::dispatch("findings", &json!({ "db": db })).unwrap();
    let f = findings.as_array().unwrap().iter().find(|f| f["rule"] == "srum-large-upload").unwrap();
    assert!(f["evidence"][0]["eventId"].is_i64(), "the finding links to its busiest day");
    // default timeline: only the big upload days and the staging-path program; the browser's download day and tiny.exe stay hidden
    let tl = api::dispatch("timeline", &json!({ "db": db, "categories": ["network"] })).unwrap();
    let titles: Vec<String> = tl["rows"].as_array().unwrap().iter().map(|r| r["title"].as_str().unwrap().to_string()).collect();
    assert!(titles.iter().any(|t| t.starts_with("backup.exe sent 900 MB")) && titles.iter().any(|t| t.starts_with("dropper.exe")), "{titles:?}");
    assert!(!titles.iter().any(|t| t.starts_with("browser.exe") || t.starts_with("tiny.exe")), "{titles:?}");
}

/// The Windows database engine can terminate its whole process on corrupt data, so SRUM is read in a helper process.
/// A damaged file must end that helper without a success line, and must never stop the analysis.
#[test]
fn a_damaged_srum_database_cannot_take_the_analyzer_down() {
    let dir = scratch("srumjunk");
    let junk = dir.join("SRUDB.dat");
    fs::write(&junk, vec![0x41u8; 8192]).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_tl")).arg("--srum-read").arg(&junk).arg(dir.join("engine")).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains(r#""t":"hello""#), "the helper starts: {text}");
    assert!(!text.contains(r#""t":"end""#), "a damaged database never reports success: {text}");

    // a whole case with such a file: the analysis still completes and says what could not be read
    let case = dir.join("HOST_20261022_100000");
    for sub in ["data", "raw"] {
        fs::create_dir_all(case.join(sub)).unwrap();
    }
    for f in fs::read_dir(fixture().join("data")).unwrap().flatten() {
        fs::copy(f.path(), case.join("data").join(f.file_name())).unwrap();
    }
    fs::copy(&junk, case.join("raw").join("SRUDB.dat")).unwrap();
    let out_dir = dir.join("analysis");
    analyze_case(&case, &out_dir).expect("analysis completes");
    let doc: Value = serde_json::from_str(&fs::read_to_string(out_dir.join("findings.json")).unwrap()).unwrap();
    assert!(doc["gaps"].as_array().unwrap().iter().any(|g| g.as_str().unwrap().contains("SRUDB.dat could not be read")), "{:?}", doc["gaps"]);
}

/// Browser facts are built by hand in the shape the reader produces (the reader's SQL is tested against a real SQLite file in
/// its own unit tests, and it was run on three real databases).
#[test]
fn browser_downloads_become_provenance_inventory_and_findings() {
    use tl_core::case::Case;
    use tl_core::config::Config;
    use tl_core::parsers::browser_reader::{Download, HistorySource, SiteStat};
    use tl_core::parsers::{BrowserFacts, Parsed, PfRun};

    let ms = |iso: &str| tl_core::timeutil::rfc3339_ms(iso).unwrap();
    let dl = |id: i64, file: &str, host: &str, page: &str, danger: i64, exe: bool, t: &str| Download {
        browser: "Edge".into(),
        profile: "Default".into(),
        source_file: "Edge_Default_History.sqlite".into(),
        id,
        file: file.into(),
        target_path: format!(r"C:\Users\RDJ\Downloads\{file}"),
        start_ms: Some(ms(t)),
        end_ms: Some(ms(t) + 5000),
        bytes: 3 << 20,
        danger,
        interrupted: false,
        url: format!("https://{host}/{file}"),
        host: host.into(),
        page_host: page.into(),
        mime: String::new(),
        executable_like: exe,
    };
    let mut parsed = Parsed::default();
    parsed.browser = BrowserFacts {
        downloads: vec![
            dl(1, "setup.exe", "release-assets.githubusercontent.com", "github.com", 4, true, "2026-10-10T17:28:51Z"),
            dl(2, "bad.scr", "files.example.net", "files.example.net", 1, true, "2026-10-11T08:00:00Z"),
            dl(3, "tool.exe", "203.0.113.7", "203.0.113.7", 0, true, "2026-10-12T09:00:00Z"),
            dl(4, "film.mkv", "cdn.example.org", "example.org", 0, false, "2026-10-13T10:00:00Z"),
        ],
        sites: vec![SiteStat { browser: "Edge".into(), profile: "Default".into(), host: "github.com".into(), visits: 42, last_ms: Some(ms("2026-10-22T10:00:00Z")) }],
        sources: vec![HistorySource { browser: "Edge".into(), profile: "Default".into(), file: "Edge_Default_History.sqlite".into(), visits: 1756, first_ms: Some(ms("2026-09-10T17:37:01Z")), last_ms: Some(ms("2026-10-22T17:04:14Z")) }],
    };
    // setup.exe ran from Downloads: its finding gains the download source
    parsed.prefetch = vec![PfRun { file: "SETUP.EXE-AAAA.pf".into(), exe: "SETUP.EXE".into(), version: 31, run_count: 1, runs_ms: vec![ms("2026-10-10T17:30:00Z")], image: Some(r"\VOLUME{01d}\USERS\RDJ\DOWNLOADS\SETUP.EXE".into()), staging: true, loaded_files: 5 }];

    let case = Case::open(&fixture()).unwrap();
    let a = tl_core::rules::run(&case, &Config::defaults(), &parsed);
    let rule = |r: &str| a.findings.iter().filter(|f| f.rule == r).collect::<Vec<_>>();

    let pf = rule("prefetch-staging-path");
    assert_eq!(pf.len(), 1);
    assert!(pf[0].summary.contains("Edge recorded downloading a file with this name from release-assets.githubusercontent.com, opened from a page on github.com at 10 Oct 2026 17:28 UTC"), "{}", pf[0].summary);
    assert!(pf[0].evidence.iter().any(|e| e.source == "raw/Edge_Default_History.sqlite" && e.record == "download 1"));

    let flagged = rule("browser-download-flagged");
    assert_eq!(flagged.len(), 1, "type 4 (the generic installer prompt) is not a warning");
    assert!(flagged[0].summary.contains("bad.scr") && flagged[0].summary.contains("a dangerous file type"));
    assert_eq!(flagged[0].severity, tl_schema::Severity::Medium);
    let ip = rule("browser-download-from-ip");
    assert_eq!(ip.len(), 1);
    assert!(ip[0].summary.contains("tool.exe") && ip[0].summary.contains("203.0.113.7"));
    assert!(a.coverage.iter().any(|c| c.source == "Edge history (Default)" && c.basis == "browser history database"));
    assert!(a.findings.iter().all(|f| f.is_well_formed()));

    let out = scratch("browser");
    tl_core::ingest::build(&case, &a, &out.join("tracelayer.db")).unwrap();
    let db = out.join("tracelayer.db").to_string_lossy().into_owned();
    assert_eq!(api::dispatch("items", &json!({ "db": db, "kind": "download" })).unwrap().as_array().unwrap().len(), 4);
    assert_eq!(api::dispatch("items", &json!({ "db": db, "kind": "history" })).unwrap().as_array().unwrap().len(), 1);
    let findings = api::dispatch("findings", &json!({ "db": db })).unwrap();
    let f = findings.as_array().unwrap().iter().find(|f| f["rule"] == "browser-download-flagged").unwrap();
    assert!(f["evidence"][0]["eventId"].is_i64(), "the finding links to its download event");
    // the movie file is searchable but not in the default timeline
    let tl = api::dispatch("timeline", &json!({ "db": db, "categories": ["file"] })).unwrap();
    let titles: Vec<String> = tl["rows"].as_array().unwrap().iter().map(|r| r["title"].as_str().unwrap().to_string()).collect();
    assert!(titles.iter().any(|t| t.contains("setup.exe")) && !titles.iter().any(|t| t.contains("film.mkv")), "{titles:?}");
}
