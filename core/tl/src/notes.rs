//! Analyst annotations on findings: a status and a free-text note, kept in `notes.json` beside `tracelayer.db`.
//!
//! The database is rebuilt on every analysis, so annotations live outside it. They are keyed by what a finding IS
//! (rule + the evidence it cites + its sentence), not by its F-number, which shifts when other findings appear.
//! The same case analysed again therefore keeps every annotation. The case folder is never touched.

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use tl_schema::Finding;

pub const FILE: &str = "notes.json";
pub const STATUSES: [&str; 4] = ["open", "explained", "benign", "needs_action"];

#[derive(Debug, Clone, PartialEq)]
pub struct Note {
    pub status: String,
    pub note: String,
    pub by: String,
    pub at_ms: i64,
    pub rule: String,
    /// Start of the finding's sentence, so the file is readable by a person.
    pub label: String,
}

/// Stable identity of a finding across re-analysis of the same case.
pub fn key_of(rule: &str, evidence: &[(String, String)], summary: &str) -> String {
    let mut h = Sha256::new();
    h.update(rule.as_bytes());
    for (s, r) in evidence {
        h.update(b"\n");
        h.update(s.as_bytes());
        h.update(b"#");
        h.update(r.as_bytes());
    }
    h.update(b"\n");
    h.update(summary.as_bytes());
    let hex: String = h.finalize().iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("{rule}:{hex}")
}

pub fn finding_key(f: &Finding) -> String {
    let ev: Vec<(String, String)> = f.evidence.iter().map(|e| (e.source.clone(), e.record.clone())).collect();
    key_of(&f.rule, &ev, &f.summary)
}

pub fn status_label(status: &str) -> &'static str {
    match status {
        "explained" => "Explained",
        "benign" => "Benign",
        "needs_action" => "Needs action",
        _ => "Open",
    }
}

/// Reads `<dir>/notes.json`. A missing file is an empty set; an unreadable one is an error so it is never overwritten blindly.
pub fn load(dir: &Path) -> Result<HashMap<String, Note>, String> {
    let path = dir.join(FILE);
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let text = fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let v: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| format!("{} is not valid JSON ({e}); fix or remove it", path.display()))?;
    let mut out = HashMap::new();
    if let Some(m) = v.get("notes").and_then(Value::as_object) {
        for (k, n) in m {
            let get = |f: &str| n.get(f).and_then(Value::as_str).unwrap_or("").to_string();
            out.insert(
                k.clone(),
                Note { status: get("status"), note: get("note"), by: get("by"), at_ms: n.get("at").and_then(Value::as_i64).unwrap_or(0), rule: get("rule"), label: get("label") },
            );
        }
    }
    Ok(out)
}

fn save(dir: &Path, notes: &HashMap<String, Note>) -> Result<(), String> {
    let mut sorted: Vec<_> = notes.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut m = Map::new();
    for (k, n) in sorted {
        m.insert(k.clone(), json!({ "status": n.status, "note": n.note, "by": n.by, "at": n.at_ms, "rule": n.rule, "label": n.label }));
    }
    let doc = json!({ "version": 1, "notes": m });
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!("{FILE}.tmp"));
    fs::write(&tmp, serde_json::to_string_pretty(&doc).unwrap_or_default()).map_err(|e| e.to_string())?;
    fs::rename(&tmp, dir.join(FILE)).map_err(|e| e.to_string())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Sets (or clears) the annotation of one finding. "open" with no note removes the entry.
pub fn set(dir: &Path, key: &str, rule: &str, summary: &str, status: &str, note: &str) -> Result<Note, String> {
    if !STATUSES.contains(&status) {
        return Err(format!("unknown status: {status}"));
    }
    let mut all = load(dir)?;
    let n = Note {
        status: status.to_string(),
        note: note.trim().chars().take(4000).collect(),
        by: std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_default(),
        at_ms: now_ms(),
        rule: rule.to_string(),
        label: summary.chars().take(100).collect(),
    };
    if status == "open" && n.note.is_empty() {
        all.remove(key);
    } else {
        all.insert(key.to_string(), n.clone());
    }
    save(dir, &all)?;
    Ok(n)
}

/// Adds `status`, `note`, `noteBy` and `noteAt` to each finding object returned by the query layer.
pub fn merge(findings: &mut Value, dir: &Path) {
    let notes = load(dir).unwrap_or_default();
    if let Some(list) = findings.as_array_mut() {
        for f in list {
            let n = f.get("key").and_then(Value::as_str).and_then(|k| notes.get(k));
            f["status"] = json!(n.map(|n| n.status.as_str()).unwrap_or("open"));
            f["note"] = json!(n.map(|n| n.note.as_str()).unwrap_or(""));
            f["noteBy"] = json!(n.map(|n| n.by.as_str()).unwrap_or(""));
            f["noteAt"] = json!(n.map(|n| n.at_ms));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("tl_notes_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn key_ignores_numbering_but_not_content() {
        let ev = vec![("data/a.json".to_string(), "#1".to_string())];
        let a = key_of("rule", &ev, "sentence");
        assert_eq!(a, key_of("rule", &ev, "sentence"));
        assert_ne!(a, key_of("rule", &ev, "another sentence"));
        assert_ne!(a, key_of("rule", &[("data/a.json".to_string(), "#2".to_string())], "sentence"));
        assert!(a.starts_with("rule:"));
    }

    #[test]
    fn annotations_round_trip_and_clear() {
        let d = temp("roundtrip");
        set(&d, "k1", "r", "Driver in temp", "explained", "  IObit Driver Booster, confirmed by owner ").unwrap();
        let all = load(&d).unwrap();
        assert_eq!(all["k1"].status, "explained");
        assert_eq!(all["k1"].note, "IObit Driver Booster, confirmed by owner");
        set(&d, "k1", "r", "Driver in temp", "open", "").unwrap();
        assert!(load(&d).unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn unknown_status_is_rejected_and_corrupt_file_is_not_overwritten() {
        let d = temp("bad");
        assert!(set(&d, "k", "r", "s", "maybe", "").is_err());
        fs::write(d.join(FILE), "{ not json").unwrap();
        assert!(set(&d, "k", "r", "s", "benign", "").is_err());
        assert_eq!(fs::read_to_string(d.join(FILE)).unwrap(), "{ not json");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn merge_defaults_to_open() {
        let d = temp("merge");
        set(&d, "k1", "r", "s", "benign", "fine").unwrap();
        let mut v = json!([{ "id": "F001", "key": "k1" }, { "id": "F002", "key": "other" }]);
        merge(&mut v, &d);
        assert_eq!(v[0]["status"], "benign");
        assert_eq!(v[0]["note"], "fine");
        assert_eq!(v[1]["status"], "open");
        let _ = fs::remove_dir_all(&d);
    }
}
