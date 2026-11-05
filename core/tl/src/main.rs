use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use tl_core::{analyze_case, default_out_dir, verify};

/// Accepts either a case folder or a folder that holds cases (the collector's output root);
/// in the second form the newest case is used and the choice is printed.
fn resolve_case(given: &str) -> PathBuf {
    let root = PathBuf::from(given);
    if root.join("data").is_dir() || root.join("manifest.sha256").is_file() {
        return root;
    }
    let newest = std::fs::read_dir(&root).ok().and_then(|rd| {
        rd.filter_map(Result::ok)
            .filter(|e| e.path().join("manifest.sha256").is_file())
            .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok())
            .map(|e| e.path())
    });
    match newest {
        Some(p) => {
            println!("{given} holds cases; using the newest: {}", p.display());
            p
        }
        None => root,
    }
}

fn usage() -> ExitCode {
    eprintln!("usage:\n  tl scan    <folder> [--quick]      collect + analyze (full scan asks for administrator)\n  tl verify  <case-folder>\n  tl analyze <case-folder> [--out <dir>]\n  tl mcp     [--cases-root <folder>] [--redact] [--audit-log <file> | --no-audit]   MCP server for AI clients (read-only, stdio)");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("verify") => match args.get(1) {
            Some(p) => verify::run(&resolve_case(p)),
            None => usage(),
        },
        // Helper process for reading SRUM databases in isolation (see parsers/srum_reader.rs).
        Some(tl_core::parsers::srum_reader::CHILD_FLAG) => ExitCode::from(tl_core::parsers::srum_reader::child_main(&args[1..]) as u8),
        Some("analyze") => analyze(&args[1..]),
        Some("mcp") => mcp_cmd(&args[1..]),
        Some("scan") => scan(&args[1..]),
        Some("dev-serve") => match tl_core::devserve::run(args.get(1).and_then(|p| p.parse().ok()).unwrap_or(7878)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        _ => usage(),
    }
}

/// `tl scan <folder> [--quick]`: runs the collector (as administrator unless --quick), prints live
/// progress, then analyzes the result. The desktop app drives the same functions.
fn scan(args: &[String]) -> ExitCode {
    let Some(root) = args.first() else { return usage() };
    let mode = if args.iter().any(|a| a == "--quick") { "quick" } else { "full" };
    let started = match tl_core::scan::start(root, mode) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let case_dir = started["caseDir"].as_str().unwrap_or("").to_string();
    println!("Scan started ({mode}). Case folder: {case_dir}");
    let mut last = String::new();
    loop {
        std::thread::sleep(std::time::Duration::from_millis(1000));
        let st = match tl_core::scan::status(&case_dir) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        };
        let state = st["state"].as_str().unwrap_or("?");
        let steps = st["progress"]["steps"].as_array().cloned().unwrap_or_default();
        let finished = steps.iter().filter(|s| matches!(s["state"].as_str(), Some("done" | "failed" | "skipped" | "cancelled"))).count();
        let current = steps.iter().find(|s| s["state"] == "running").and_then(|s| s["label"].as_str()).unwrap_or("");
        let line = format!("[{finished}/{}] {state} {current}  ({:.1} MB, {} files)", steps.len(), st["bytes"].as_f64().unwrap_or(0.0) / 1_048_576.0, st["files"]);
        if line != last {
            println!("{line}");
            last = line;
        }
        match state {
            "done" | "cancelled" => break,
            "failed_to_start" | "interrupted" => {
                eprintln!("scan did not complete ({state}): {}", st["error"].as_str().unwrap_or("no details"));
                return ExitCode::from(1);
            }
            _ => {}
        }
    }
    let _ = tl_core::scan::forget(&case_dir);
    let case = PathBuf::from(&case_dir);
    match analyze_case(&case, &default_out_dir(&case)) {
        Ok((findings, events, items)) => {
            println!("Analyzed: {findings} findings, {events} timeline events, {items} inventory items");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("analysis failed: {e}");
            ExitCode::from(1)
        }
    }
}

/// `tl mcp`: serves analyses to an AI client over MCP on stdin/stdout. Read-only; see mcp.rs for the safety rules.
fn mcp_cmd(args: &[String]) -> ExitCode {
    use tl_core::mcp::{default_audit_path, root_exists, serve, McpConfig};
    let mut root = env::var("TL_CASES_ROOT").unwrap_or_else(|_| "C:\\cases".to_string());
    let (mut redact, mut audit) = (false, Some(default_audit_path()));
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cases-root" => {
                root = args.get(i + 1).cloned().unwrap_or(root);
                i += 2;
            }
            "--redact" => {
                redact = true;
                i += 1;
            }
            "--audit-log" => {
                audit = args.get(i + 1).map(PathBuf::from);
                i += 2;
            }
            "--no-audit" => {
                audit = None;
                i += 1;
            }
            other => {
                eprintln!("unknown option: {other}");
                return usage();
            }
        }
    }
    let root = PathBuf::from(root);
    if !root_exists(&root) {
        eprintln!("cases folder not found: {}", root.display());
        return ExitCode::from(1);
    }
    // stderr only: stdout is reserved for protocol messages
    eprintln!(
        "TraceLayer MCP server (read-only). Cases folder: {}. Redaction: {}. Audit log: {}.",
        root.display(),
        if redact { "on" } else { "off (evidence goes to the AI client as is)" },
        audit.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "off".into())
    );
    match serve(&McpConfig { root, redact, audit }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn analyze(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else { return usage() };
    let mut out = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--out" {
            out = args.get(i + 1).map(PathBuf::from);
            i += 2;
        } else {
            i += 1;
        }
    }
    let root = resolve_case(path);
    let out_dir = out.unwrap_or_else(|| default_out_dir(&root));
    match analyze_case(&root, &out_dir) {
        Ok((findings, events, items)) => {
            println!("{findings} findings. Report: {}", out_dir.join("report.md").display());
            println!("Database: {} ({events} timeline events, {items} inventory items)", out_dir.join("tracelayer.db").display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
