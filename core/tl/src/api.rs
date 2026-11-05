//! One JSON command API used by both the desktop app and the dev test server.
//! `dispatch("timeline", {"db": "...", ...filters})` -> JSON. All database access is read-only.

use crate::{analyze_case, default_out_dir, notes, query};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

fn modified_ms(p: &Path) -> i64 {
    fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn text<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| format!("missing argument: {key}"))
}

/// Lists analyses (folders holding tracelayer.db) and cases that have not been analyzed yet.
fn list_analyses(root: &str) -> Result<Value, String> {
    let rd = fs::read_dir(root).map_err(|e| format!("cannot read {root}: {e}"))?;
    let mut out: Vec<Value> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if p.join("tracelayer.db").is_file() {
            out.push(json!({ "kind": "analysis", "name": name, "path": p.to_string_lossy(), "db": p.join("tracelayer.db").to_string_lossy(), "modified": modified_ms(&p.join("tracelayer.db")) }));
        } else if p.join("manifest.sha256").is_file() && !default_out_dir(&p).join("tracelayer.db").is_file() {
            out.push(json!({ "kind": "case", "name": name, "path": p.to_string_lossy(), "modified": modified_ms(&p) }));
        }
    }
    out.sort_by_key(|v| std::cmp::Reverse(v["modified"].as_i64().unwrap_or(0)));
    Ok(json!(out))
}

fn analysis_dir(args: &Value) -> Result<&Path, String> {
    Path::new(text(args, "db")?).parent().ok_or_else(|| "bad database path".to_string())
}

/// Sets the status and note of one finding. Stored in notes.json next to the database, never in the case folder.
fn annotate(conn: &rusqlite::Connection, args: &Value) -> Result<Value, String> {
    let id = text(args, "id")?;
    let (rule, summary, key): (String, String, String) = conn
        .query_row("SELECT rule, summary, key FROM findings WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(|_| format!("finding {id} not found"))?;
    let status = args.get("status").and_then(Value::as_str).unwrap_or("open");
    let note = args.get("note").and_then(Value::as_str).unwrap_or("");
    let n = notes::set(analysis_dir(args)?, &key, &rule, &summary, status, note)?;
    Ok(json!({ "id": id, "status": n.status, "note": n.note, "noteBy": n.by, "noteAt": n.at_ms }))
}

/// Brings an analysis built by an older version up to date by analysing its case again (annotations are kept).
/// If the case folder is gone, the old database still opens; only reviews are unavailable.
fn prepare(db: &str) -> Result<Value, String> {
    let current = query::open(Path::new(db)).map(|c| query::has_finding_keys(&c)).unwrap_or(false);
    if current {
        return Ok(json!({ "rebuilt": false }));
    }
    let dir = Path::new(db).parent().ok_or("bad database path")?;
    let name = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let case_dir = dir.parent().map(|p| p.join(name.trim_end_matches("_analysis")));
    match case_dir {
        Some(c) if c.join("data").is_dir() && name.ends_with("_analysis") => {
            analyze_case(&c, dir)?;
            Ok(json!({ "rebuilt": true }))
        }
        _ => Ok(json!({ "rebuilt": false, "stale": true })),
    }
}

pub fn dispatch(cmd: &str, args: &Value) -> Result<Value, String> {
    match cmd {
        "list_analyses" => list_analyses(text(args, "root")?),
        "prepare" => prepare(text(args, "db")?),
        "is_admin" => Ok(json!({ "admin": crate::elevate::is_elevated() })),
        "scan_start" => crate::scan::start(args.get("root").and_then(Value::as_str).unwrap_or(""), args.get("mode").and_then(Value::as_str).unwrap_or("full")),
        "scan_status" => crate::scan::status(text(args, "caseDir")?),
        "scan_cancel" => crate::scan::cancel(text(args, "caseDir")?),
        "scan_forget" => crate::scan::forget(text(args, "caseDir")?),
        "build_analysis" => {
            let case_dir = PathBuf::from(text(args, "caseDir")?);
            let out = default_out_dir(&case_dir);
            let (findings, events, items) = analyze_case(&case_dir, &out)?;
            Ok(json!({ "db": out.join("tracelayer.db").to_string_lossy(), "findings": findings, "events": events, "items": items }))
        }
        _ => {
            let conn = query::open(Path::new(text(args, "db")?))?;
            match cmd {
                "overview" => query::overview(&conn),
                "findings" => {
                    let mut v = query::findings(&conn)?;
                    notes::merge(&mut v, analysis_dir(args)?);
                    Ok(v)
                }
                "annotate" => annotate(&conn, args),
                "timeline" => query::timeline(&conn, args),
                "histogram" => query::histogram(&conn, args),
                "event" => query::event(&conn, args.get("id").and_then(Value::as_i64).ok_or("missing argument: id")?),
                "items" => query::items(&conn, args),
                other => Err(format!("unknown command: {other}")),
            }
        }
    }
}
