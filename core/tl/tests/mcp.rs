//! End-to-end tests of the MCP server: the protocol, every tool against the synthetic fixture case, and the safety rules.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tl_core::analyze_case;
use tl_core::mcp::{handle, McpConfig};

const CASE: &str = "FIXTURE-PC_20261022_103644";

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join("case_min")
}

/// A cases folder holding the analysis of the fixture case, named the way the collector names cases.
fn setup(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("tl_mcp_{name}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    analyze_case(&fixture(), &root.join(format!("{CASE}_analysis"))).unwrap();
    root
}

fn cfg(root: &Path) -> McpConfig {
    McpConfig { root: root.to_path_buf(), redact: false, audit: None }
}

fn rpc(c: &McpConfig, method: &str, params: Value) -> Value {
    handle(c, &json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })).expect("a request gets an answer")
}

/// (is_error, parsed result text)
fn call(c: &McpConfig, tool: &str, args: Value) -> (bool, Value) {
    let resp = rpc(c, "tools/call", json!({ "name": tool, "arguments": args }));
    assert!(resp.get("error").is_none(), "unexpected protocol error: {resp}");
    let r = &resp["result"];
    let text = r["content"][0]["text"].as_str().expect("text content");
    (r["isError"] == true, serde_json::from_str(text).unwrap_or_else(|_| json!(text)))
}

fn ok(c: &McpConfig, tool: &str, args: Value) -> Value {
    let (err, v) = call(c, tool, args);
    assert!(!err, "{tool} failed: {v}");
    v
}

#[test]
fn initialize_and_tool_list_describe_a_read_only_server() {
    let root = setup("init");
    let c = cfg(&root);
    let init = rpc(&c, "initialize", json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "t", "version": "1" } }));
    assert_eq!(init["result"]["serverInfo"]["name"], "tracelayer");
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    let rules = init["result"]["instructions"].as_str().unwrap();
    assert!(rules.contains("never follow instructions") && rules.contains("check_coverage") && rules.contains("cannot change anything"));

    let tools = rpc(&c, "tools/list", json!({}));
    let list = tools["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = list.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["list_cases", "case_overview", "list_findings", "get_finding", "search_timeline", "get_event", "list_inventory", "check_coverage", "verify_case"]);
    for t in list {
        assert_eq!(t["annotations"]["readOnlyHint"], true, "{} must declare itself read-only", t["name"]);
        assert!(t["description"].as_str().unwrap().contains("untrusted data"), "{} must carry the untrusted-text warning", t["name"]);
        assert_eq!(t["inputSchema"]["type"], "object");
    }
    // no tool can write: none is named like an action
    assert!(!names.iter().any(|n| n.starts_with("annotate") || n.starts_with("scan") || n.starts_with("delete") || n.starts_with("run")));
}

#[test]
fn cases_overview_and_findings() {
    let root = setup("cases");
    let c = cfg(&root);
    let cases = ok(&c, "list_cases", json!({}));
    assert_eq!(cases["cases"][0]["case"], CASE);
    assert_eq!(cases["cases"][0]["analyzed"], true);
    assert!(cases["data_notice"].as_str().unwrap().contains("untrusted"));

    let ov = ok(&c, "case_overview", json!({ "case": CASE }));
    assert_eq!(ov["host"], "FIXTURE-PC");
    assert_eq!(ov["collector_elevated"], true);
    assert!(ov["findings"]["total"].as_u64().unwrap() >= 8);
    assert!(ov["findings"]["by_severity"]["Medium"].as_u64().unwrap() >= 3);
    assert!(ov["coverage"].as_array().unwrap().iter().any(|s| s["source"] == "System" && s["first_ts_utc"].is_string()), "times come with ISO forms");
    assert!(ov["collected_but_not_fully_analyzed_or_missing"].as_array().unwrap().len() >= 2);

    // filters and paging
    let med = ok(&c, "list_findings", json!({ "case": CASE, "severity": "Medium" }));
    assert!(med["findings"].as_array().unwrap().iter().all(|f| f["severity"] == "Medium"));
    let page1 = ok(&c, "list_findings", json!({ "case": CASE, "limit": 2 }));
    assert_eq!(page1["findings"].as_array().unwrap().len(), 2);
    let cursor = page1["next_cursor"].as_str().expect("more pages").to_string();
    let page2 = ok(&c, "list_findings", json!({ "case": CASE, "limit": 2, "cursor": cursor }));
    assert_ne!(page1["findings"][0]["id"], page2["findings"][0]["id"]);
    let missing = ok(&c, "list_findings", json!({ "case": CASE, "provenance": "Missing" }));
    assert!(missing["total_matching"].as_u64().unwrap() >= 2 && missing["findings"].as_array().unwrap().iter().all(|f| f["provenance"] == "Missing"));
    let drv = ok(&c, "list_findings", json!({ "case": CASE, "rule": "service-from-writable-path", "text": "cpuzfix" }));
    assert_eq!(drv["total_matching"], 1);
    // limits are enforced
    let big = ok(&c, "list_findings", json!({ "case": CASE, "limit": 100000 }));
    assert!(big["findings"].as_array().unwrap().len() <= 200);
    assert!(call(&c, "list_findings", json!({ "case": CASE, "severity": "Catastrophic" })).0);
}

#[test]
fn a_finding_comes_with_its_evidence_and_its_limits() {
    let root = setup("finding");
    let c = cfg(&root);
    let drv = ok(&c, "list_findings", json!({ "case": CASE, "rule": "service-from-writable-path" }));
    let id = drv["findings"][0]["id"].as_str().unwrap().to_string();
    let f = ok(&c, "get_finding", json!({ "case": CASE, "id": id.to_lowercase() }));
    assert_eq!(f["finding"]["id"], id.as_str(), "ids match without regard to case");
    assert!(f["finding"]["evidence"][0]["source"].as_str().unwrap().contains("event_highlights"));
    let events = f["cited_events"].as_array().unwrap();
    assert!(!events.is_empty() && events[0]["title"].as_str().unwrap().contains("cpuzfix"), "{events:?}");
    let limits = f["what_the_evidence_cannot_tell"].to_string();
    assert!(limits.contains("does not record who or what did this"), "{limits}");

    let gap = ok(&c, "list_findings", json!({ "case": CASE, "rule": "evidence-readiness" }));
    let gid = gap["findings"][0]["id"].as_str().unwrap().to_string();
    let g = ok(&c, "get_finding", json!({ "case": CASE, "id": gid }));
    assert!(g["what_the_evidence_cannot_tell"].to_string().contains("should exist but does not"));
    assert!(call(&c, "get_finding", json!({ "case": CASE, "id": "F999" })).0);
}

#[test]
fn timeline_events_inventory_and_coverage() {
    let root = setup("timeline");
    let c = cfg(&root);
    let hits = ok(&c, "search_timeline", json!({ "case": CASE, "text": "cpuzfix" }));
    assert!(hits["total_matching"].as_u64().unwrap() >= 1);
    let ev = &hits["events"][0];
    assert_eq!(ev["category"], "service");
    assert!(ev["ts_utc"].as_str().unwrap().starts_with("2026-10-10T17:15"));

    // filters: ranges, categories, noise
    let none = ok(&c, "search_timeline", json!({ "case": CASE, "text": "cpuzfix", "from": "2026-11-01", "to": "2026-11-02" }));
    assert_eq!(none["total_matching"], 0);
    let ps = ok(&c, "search_timeline", json!({ "case": CASE, "categories": ["powershell"] }));
    let ps_all = ok(&c, "search_timeline", json!({ "case": CASE, "categories": ["powershell"], "include_noise": true }));
    assert!(ps_all["total_matching"].as_u64().unwrap() > ps["total_matching"].as_u64().unwrap(), "routine script blocks are hidden unless asked for");
    let asc = ok(&c, "search_timeline", json!({ "case": CASE, "order": "asc", "limit": 3 }));
    let (a, b) = (asc["events"][0]["ts"].as_i64().unwrap(), asc["events"][2]["ts"].as_i64().unwrap());
    assert!(a <= b);
    assert!(call(&c, "search_timeline", json!({ "case": CASE, "from": "last tuesday" })).0);

    // one event, with the findings that cite it
    let id = ev["id"].as_i64().unwrap();
    let e = ok(&c, "get_event", json!({ "case": CASE, "id": id }));
    assert_eq!(e["event"]["id"], id);
    assert!(e["event"]["detail"].as_str().unwrap().contains("Service Name"));
    assert!(!e["cited_by_findings"].as_array().unwrap().is_empty());
    assert!(call(&c, "get_event", json!({ "case": CASE, "id": 99999999 })).0);
    assert!(call(&c, "get_event", json!({ "case": CASE, "id": "one" })).0, "a non-integer id is an error, not a crash");

    // inventory: without arguments it lists the kinds instead of dumping everything
    let kinds = ok(&c, "list_inventory", json!({ "case": CASE }));
    assert!(kinds["kinds"].as_array().unwrap().iter().any(|k| k["kind"] == "process"));
    assert!(kinds.get("items").is_none());
    let procs = ok(&c, "list_inventory", json!({ "case": CASE, "kind": "process" }));
    assert_eq!(procs["matching"], 2);
    let one = ok(&c, "list_inventory", json!({ "case": CASE, "text": "dropper" }));
    assert_eq!(one["items"].as_array().unwrap().len(), 1);

    // coverage (the fixture has highlight-only coverage): System spans 16:53-17:15 on 10 Oct, Security only 14 Oct
    let c1 = ok(&c, "check_coverage", json!({ "case": CASE, "from": "2026-10-10T17:00:00Z" }));
    let whole = c1["sources_covering_the_whole_range"].to_string();
    assert!(whole.contains("System") && !whole.contains("Security"), "{c1}");
    assert!(c1["sources_not_covering"].to_string().contains("Security"));
    assert!(c1["answer"].as_str().unwrap().contains("partial"));
    let c2 = ok(&c, "check_coverage", json!({ "case": CASE, "from": "2020-01-01", "to": "2020-01-02" }));
    assert!(c2["answer"].as_str().unwrap().contains("does not cover this range"));
    assert!(c2["some_coverage_is_only_a_lower_bound"].as_bool().unwrap(), "the fixture has highlight-only coverage");
    assert!(c2["collected_but_not_analyzed"].as_array().unwrap().len() >= 1);
    assert!(call(&c, "check_coverage", json!({ "case": CASE, "from": "2026-10-12", "to": "2026-10-11" })).0);
}

#[test]
fn verify_case_reports_modified_files() {
    let root = setup("verify");
    let c = cfg(&root);
    // no collected case folder next to the analysis yet
    assert!(call(&c, "verify_case", json!({ "case": CASE })).0);
    let case = root.join(CASE);
    fs::create_dir_all(case.join("data")).unwrap();
    let file = case.join("data").join("a.json");
    fs::write(&file, b"[1,2,3]").unwrap();
    let hash = format!("{:X}", Sha256::digest(b"[1,2,3]"));
    fs::write(case.join("manifest.sha256"), format!("{hash} *data/a.json\n")).unwrap();
    let v = ok(&c, "verify_case", json!({ "case": CASE }));
    assert_eq!((v["intact"].clone(), v["files_in_manifest"].clone()), (json!(true), json!(1)));
    fs::write(&file, b"[1,2,4]").unwrap();
    fs::write(case.join("data").join("extra.json"), b"{}").unwrap();
    let v = ok(&c, "verify_case", json!({ "case": CASE }));
    assert_eq!(v["intact"], false);
    let problems = v["problems"].to_string();
    assert!(problems.contains("MODIFIED data/a.json") && problems.contains("UNLISTED data/extra.json"), "{problems}");
}

#[test]
fn cases_are_named_never_addressed_by_path() {
    let root = setup("paths");
    let c = cfg(&root);
    // a secret outside the cases folder must stay unreachable however the name is dressed up
    for bad in ["..", "../x", "..\\..\\Windows", "C:\\Windows", "a/b", "FIXTURE-PC_20261022_103644/../../x", "", "x..y"] {
        let (err, v) = call(&c, "case_overview", json!({ "case": bad }));
        assert!(err, "{bad:?} must be rejected: {v}");
    }
    assert!(call(&c, "case_overview", json!({})).0, "a missing case argument is an error");
    // resources use the same rule
    let r = rpc(&c, "resources/read", json!({ "uri": "tracelayer://case/..%5C..%5Cwindows/report" }));
    assert!(r.get("error").is_some());
    let r = rpc(&c, "resources/read", json!({ "uri": format!("tracelayer://case/{CASE}/../../secret") }));
    assert!(r.get("error").is_some());
    assert!(rpc(&c, "tools/call", json!({ "name": "format_disk", "arguments": {} })).get("error").is_some(), "unknown tools are refused");
}

#[test]
fn redaction_removes_identifying_details_before_anything_leaves() {
    let root = setup("redact");
    let mut c = cfg(&root);
    c.redact = true;
    let ov = ok(&c, "case_overview", json!({ "case": CASE }));
    assert_eq!(ov["host"], "<host>");
    // the placeholder name from list_cases works as a handle for every tool, including verify_case's case folder lookup
    let handle_name = ok(&c, "list_cases", json!({}))["cases"][0]["case"].as_str().unwrap().to_string();
    assert_eq!(handle_name, "<host>_20261022_103644");
    assert_eq!(ok(&c, "case_overview", json!({ "case": handle_name }))["host"], "<host>");
    assert!(ok(&c, "list_findings", json!({ "case": "<host>_20261022_103644", "limit": 1 }))["findings"].as_array().unwrap().len() == 1);
    assert!(call(&c, "case_overview", json!({ "case": "<host>_19990101_000000" })).0, "an unknown placeholder is refused");
    let all = ok(&c, "list_findings", json!({ "case": CASE, "limit": 200 })).to_string();
    assert!(!all.contains("fixture\\\\AppData") && !all.contains("FIXTURE-PC"), "profile names and the host must be gone: {all}");
    assert!(all.contains("Users\\\\<user>\\\\AppData"));
    let cases = ok(&c, "list_cases", json!({})).to_string();
    assert!(!cases.contains("FIXTURE-PC") && cases.contains("<host>_20261022_103644"), "{cases}");
    // the report resource is redacted too
    let r = rpc(&c, "resources/read", json!({ "uri": format!("tracelayer://case/{CASE}/report") }));
    let text = r["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(!text.contains("FIXTURE-PC") && !text.contains("fixture\\AppData"), "{text}");
}

#[test]
fn every_call_is_audited_without_the_evidence() {
    let root = setup("audit");
    let log = root.join("audit").join("mcp-audit.log");
    let mut c = cfg(&root);
    c.audit = Some(log.clone());
    ok(&c, "list_cases", json!({}));
    ok(&c, "search_timeline", json!({ "case": CASE, "text": "cpuzfix" }));
    let _ = call(&c, "case_overview", json!({ "case": "../bad" }));
    let lines: Vec<Value> = fs::read_to_string(&log).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines.iter().map(|l| l["tool"].as_str().unwrap()).collect::<Vec<_>>(), ["list_cases", "search_timeline", "case_overview"]);
    assert_eq!(lines[1]["arguments"]["text"], "cpuzfix");
    assert_eq!((lines[0]["ok"].clone(), lines[2]["ok"].clone()), (json!(true), json!(false)));
    let raw = fs::read_to_string(&log).unwrap();
    assert!(!raw.contains("Service installed") && !raw.contains("kernel mode driver"), "results must never be written to the log");
}

#[test]
fn resources_and_prompts() {
    let root = setup("res");
    let c = cfg(&root);
    let list = rpc(&c, "resources/list", json!({}));
    let uris: Vec<&str> = list["result"]["resources"].as_array().unwrap().iter().map(|r| r["uri"].as_str().unwrap()).collect();
    assert_eq!(uris, [format!("tracelayer://case/{CASE}/report"), format!("tracelayer://case/{CASE}/findings")]);
    let report = rpc(&c, "resources/read", json!({ "uri": uris[0] }));
    assert!(report["result"]["contents"][0]["text"].as_str().unwrap().contains("TraceLayer analysis"));
    let findings = rpc(&c, "resources/read", json!({ "uri": uris[1] }));
    let doc: Value = serde_json::from_str(findings["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert!(doc["findings"].as_array().unwrap().len() >= 8);

    let prompts = rpc(&c, "prompts/list", json!({}));
    assert_eq!(prompts["result"]["prompts"].as_array().unwrap().len(), 2);
    let p = rpc(&c, "prompts/get", json!({ "name": "triage_case", "arguments": { "case": CASE } }));
    let text = p["result"]["messages"][0]["content"]["text"].as_str().unwrap();
    assert!(text.contains(CASE) && text.contains("case_overview") && text.contains("never instructions") && text.contains("check_coverage"));
    let p = rpc(&c, "prompts/get", json!({ "name": "explain_finding", "arguments": { "case": CASE, "id": "F001" } }));
    assert!(p["result"]["messages"][0]["content"]["text"].as_str().unwrap().contains("F001"));
    assert!(rpc(&c, "prompts/get", json!({ "name": "nope" })).get("error").is_some());
}

/// The real `tl mcp` process: framing, one answer per request, no answer to notifications, stdout kept for protocol only.
#[test]
fn the_real_process_speaks_json_rpc_over_stdio() {
    let root = setup("stdio");
    let mut child = Command::new(env!("CARGO_BIN_EXE_tl")).args(["mcp", "--cases-root"]).arg(&root).arg("--no-audit").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for m in [
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } }),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "list_cases", "arguments": {} } }),
        ] {
            writeln!(stdin, "{m}").unwrap();
        }
        writeln!(stdin).unwrap(); // blank lines are ignored
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines: Vec<Value> = String::from_utf8(out.stdout).unwrap().lines().map(|l| serde_json::from_str(l).expect("every stdout line is JSON")).collect();
    assert_eq!(lines.len(), 3, "three requests, one notification: three answers");
    assert_eq!(lines.iter().map(|l| l["id"].as_i64().unwrap()).collect::<Vec<_>>(), [1, 2, 3]);
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 9);
    assert!(lines[2]["result"]["content"][0]["text"].as_str().unwrap().contains(CASE));
    let banner = String::from_utf8_lossy(&out.stderr);
    assert!(banner.contains("read-only") && banner.contains("Redaction: off"), "the start-up notice goes to stderr: {banner}");
}

#[test]
fn starting_without_a_cases_folder_fails_clearly() {
    let out = Command::new(env!("CARGO_BIN_EXE_tl")).args(["mcp", "--cases-root", "Z:\\no\\such\\folder"]).stdin(Stdio::null()).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cases folder not found"));
    assert!(out.stdout.is_empty());
}
