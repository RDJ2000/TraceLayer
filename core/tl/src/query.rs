//! Read-only queries over the case database, shared by the desktop app and the CLI.
//! Every function takes plain JSON parameters and returns JSON, so the UI layer stays thin.

use rusqlite::types::{Value as Sql, ValueRef};
use rusqlite::{params_from_iter, Connection, OpenFlags};
use serde_json::{json, Map, Value};
use std::path::Path;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

pub fn open(path: &Path) -> Result<Connection, String> {
    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(err)
}

fn collect(conn: &Connection, sql: &str, params: &[Sql]) -> Result<Vec<Value>, String> {
    let mut stmt = conn.prepare(sql).map_err(err)?;
    let names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let rows = stmt
        .query_map(params_from_iter(params.iter()), |r| {
            let mut m = Map::new();
            for (i, n) in names.iter().enumerate() {
                let v = match r.get_ref(i)? {
                    ValueRef::Null | ValueRef::Blob(_) => Value::Null,
                    ValueRef::Integer(x) => json!(x),
                    ValueRef::Real(x) => json!(x),
                    ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                };
                m.insert(n.clone(), v);
            }
            Ok(Value::Object(m))
        })
        .map_err(err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(err)
}

fn scalar(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0)
}

/// Turns user text into a safe FTS5 query: every word becomes a quoted prefix term.
fn fts_query(text: &str) -> Option<String> {
    let terms: Vec<String> = text
        .split_whitespace()
        .map(|w| w.chars().filter(|c| c.is_alphanumeric() || *c == '_' || *c == '.').collect::<String>())
        .filter(|w| !w.is_empty())
        .map(|w| format!("\"{w}\"*"))
        .collect();
    if terms.is_empty() { None } else { Some(terms.join(" AND ")) }
}

/// WHERE clause shared by the timeline list and histogram.
fn event_filter(p: &Value) -> (String, Vec<Sql>) {
    let mut clauses = vec!["1=1".to_string()];
    let mut args: Vec<Sql> = Vec::new();
    if let Some(v) = p.get("from").and_then(Value::as_i64) {
        clauses.push("ts >= ?".into());
        args.push(Sql::Integer(v));
    }
    if let Some(v) = p.get("to").and_then(Value::as_i64) {
        clauses.push("ts <= ?".into());
        args.push(Sql::Integer(v));
    }
    clauses.push("severity >= ?".into());
    args.push(Sql::Integer(p.get("minSeverity").and_then(Value::as_i64).unwrap_or(0)));
    if !p.get("includeNoise").and_then(Value::as_bool).unwrap_or(false) {
        clauses.push("noise = 0".into());
    }
    if let Some(Value::Array(cats)) = p.get("categories") {
        let cats: Vec<&str> = cats.iter().filter_map(Value::as_str).collect();
        if !cats.is_empty() {
            clauses.push(format!("category IN ({})", vec!["?"; cats.len()].join(",")));
            args.extend(cats.iter().map(|c| Sql::Text(c.to_string())));
        }
    }
    if let Some(q) = p.get("text").and_then(Value::as_str).and_then(fts_query) {
        clauses.push("id IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)".into());
        args.push(Sql::Text(q));
    }
    (clauses.join(" AND "), args)
}

pub fn overview(conn: &Connection) -> Result<Value, String> {
    let meta: Map<String, Value> = collect(conn, "SELECT key, value FROM meta", &[])?
        .into_iter()
        .filter_map(|r| Some((r["key"].as_str()?.to_string(), r["value"].clone())))
        .collect();
    Ok(json!({
        "meta": meta,
        "span": collect(conn, "SELECT MIN(ts) AS first, MAX(ts) AS last FROM events WHERE noise = 0", &[])?.first().cloned().unwrap_or(Value::Null),
        "events": scalar(conn, "SELECT COUNT(*) FROM events"),
        "eventsVisible": scalar(conn, "SELECT COUNT(*) FROM events WHERE noise = 0"),
        "findingsBySeverity": collect(conn, "SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity", &[])?,
        "findingsByProvenance": collect(conn, "SELECT provenance, COUNT(*) AS n FROM findings GROUP BY provenance", &[])?,
        "categories": collect(conn, "SELECT category, COUNT(*) AS n FROM events WHERE noise = 0 GROUP BY category ORDER BY n DESC", &[])?,
        "sources": collect(conn, "SELECT name, first_ts, last_ts, basis FROM sources ORDER BY name", &[])?,
        "gaps": collect(conn, "SELECT text FROM gaps", &[])?,
        "items": collect(conn, "SELECT kind, COUNT(*) AS n FROM items GROUP BY kind ORDER BY n DESC", &[])?,
    }))
}

/// True when the database was built by a version that stores finding keys (needed for reviews).
pub fn has_finding_keys(conn: &Connection) -> bool {
    conn.prepare("SELECT key FROM findings LIMIT 0").is_ok()
}

pub fn findings(conn: &Connection) -> Result<Value, String> {
    let key = if has_finding_keys(conn) { "key" } else { "'' AS key" };
    let mut rows = collect(conn, &format!("SELECT id, rule, kind, severity, provenance, summary, ts, tags, {key} FROM findings ORDER BY severity DESC, ts IS NULL, ts, id"), &[])?;
    for r in rows.iter_mut() {
        let id = r["id"].as_str().unwrap_or("").to_string();
        r["evidence"] = json!(collect(
            conn,
            "SELECT fe.source, fe.record, (SELECT e.id FROM events e WHERE e.ev_source = fe.source AND e.ev_record = fe.record LIMIT 1) AS eventId
             FROM finding_evidence fe WHERE fe.finding_id = ?",
            &[Sql::Text(id)]
        )?);
    }
    Ok(json!(rows))
}

pub fn timeline(conn: &Connection, p: &Value) -> Result<Value, String> {
    let (wh, args) = event_filter(p);
    let limit = p.get("limit").and_then(Value::as_i64).unwrap_or(200).clamp(1, 1000);
    let offset = p.get("offset").and_then(Value::as_i64).unwrap_or(0).max(0);
    let order = if p.get("order").and_then(Value::as_str) == Some("asc") { "ASC" } else { "DESC" };
    let total = conn.query_row(&format!("SELECT COUNT(*) FROM events WHERE {wh}"), params_from_iter(args.iter()), |r| r.get::<_, i64>(0)).map_err(err)?;
    let mut a = args.clone();
    a.push(Sql::Integer(limit));
    a.push(Sql::Integer(offset));
    let rows = collect(
        conn,
        &format!("SELECT id, ts, source, category, action, severity, noise, title, entity FROM events WHERE {wh} ORDER BY ts {order}, id {order} LIMIT ? OFFSET ?"),
        &a,
    )?;
    Ok(json!({ "total": total, "rows": rows }))
}

pub fn histogram(conn: &Connection, p: &Value) -> Result<Value, String> {
    let (wh, args) = event_filter(p);
    let span = collect(conn, "SELECT MIN(ts) AS a, MAX(ts) AS b FROM events WHERE noise = 0", &[])?;
    let first = p.get("from").and_then(Value::as_i64).or_else(|| span.first().and_then(|r| r["a"].as_i64())).unwrap_or(0);
    let last = p.get("to").and_then(Value::as_i64).or_else(|| span.first().and_then(|r| r["b"].as_i64())).unwrap_or(first + 1);
    let n = p.get("buckets").and_then(Value::as_i64).unwrap_or(120).clamp(10, 400);
    let width = ((last - first) / n).max(1);
    let mut a = vec![Sql::Integer(first), Sql::Integer(width)];
    a.extend(args);
    let rows = collect(
        conn,
        &format!("SELECT (ts - ?) / ? AS i, COUNT(*) AS count, MAX(severity) AS severity FROM events WHERE {wh} GROUP BY i ORDER BY i"),
        &a,
    )?;
    Ok(json!({ "from": first, "to": last, "bucketMs": width, "buckets": rows }))
}

pub fn event(conn: &Connection, id: i64) -> Result<Value, String> {
    let ev = collect(conn, "SELECT * FROM events WHERE id = ?", &[Sql::Integer(id)])?.into_iter().next().ok_or("event not found")?;
    let ts = ev["ts"].as_i64().unwrap_or(0);
    let linked = collect(
        conn,
        "SELECT DISTINCT f.id, f.severity, f.kind, f.provenance, f.summary FROM findings f
         JOIN finding_evidence fe ON fe.finding_id = f.id WHERE fe.source = ? AND fe.record = ?",
        &[Sql::Text(ev["ev_source"].as_str().unwrap_or("").into()), Sql::Text(ev["ev_record"].as_str().unwrap_or("").into())],
    )?;
    let around = collect(
        conn,
        "SELECT id, ts, category, severity, title FROM events WHERE noise = 0 AND ts BETWEEN ? AND ? AND id <> ? ORDER BY ABS(ts - ?) LIMIT 30",
        &[Sql::Integer(ts - 300_000), Sql::Integer(ts + 300_000), Sql::Integer(id), Sql::Integer(ts)],
    )?;
    Ok(json!({ "event": ev, "findings": linked, "around": around }))
}

pub fn items(conn: &Connection, p: &Value) -> Result<Value, String> {
    let mut wh = vec!["1=1".to_string()];
    let mut args: Vec<Sql> = Vec::new();
    if let Some(k) = p.get("kind").and_then(Value::as_str).filter(|k| !k.is_empty()) {
        wh.push("kind = ?".into());
        args.push(Sql::Text(k.into()));
    }
    if let Some(t) = p.get("text").and_then(Value::as_str).filter(|t| !t.trim().is_empty()) {
        wh.push("(name LIKE ? OR path LIKE ? OR detail LIKE ? OR signer LIKE ?)".into());
        let like = Sql::Text(format!("%{}%", t.trim()));
        args.extend([like.clone(), like.clone(), like.clone(), like]);
    }
    if p.get("unsignedOnly").and_then(Value::as_bool).unwrap_or(false) {
        wh.push("signature <> 'Valid' AND signature <> ''".into());
    }
    let sql = format!("SELECT id, kind, name, path, state, signer, signature, sha256, ts, detail FROM items WHERE {} ORDER BY kind, name LIMIT 500", wh.join(" AND "));
    Ok(json!(collect(conn, &sql, &args)?))
}
