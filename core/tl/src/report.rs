//! Writes report.md (for people) and findings.json (the only input an AI explainer may use).

use crate::case::Case;
use crate::notes::{self, Note};
use crate::rules::Analysis;
use std::collections::HashMap;
use crate::timeutil::iso;
use serde_json::json;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::Path;

pub fn write(case: &Case, a: &Analysis, out: &Path, annotations: &HashMap<String, Note>) -> io::Result<()> {
    fs::create_dir_all(out)?;
    let findings: Vec<_> = a
        .findings
        .iter()
        .map(|f| {
            json!({
                "id": f.id, "rule": f.rule, "kind": f.kind.label(), "severity": f.severity.label(),
                "provenance": f.provenance.label(), "summary": f.summary, "time_utc": f.time_utc,
                "tags": f.tags,
                "status": annotations.get(&notes::finding_key(f)).map(|n| n.status.as_str()).unwrap_or("open"),
                "note": annotations.get(&notes::finding_key(f)).map(|n| n.note.as_str()).unwrap_or(""),
                "evidence": f.evidence.iter().map(|e| json!({"source": e.source, "record": e.record})).collect::<Vec<_>>(),
            })
        })
        .collect();
    let doc = json!({
        "tool": format!("tl {}", env!("CARGO_PKG_VERSION")),
        "host": a.host, "collected_utc": a.collected, "elevated": a.elevated,
        "coverage": a.coverage.iter().map(|c| json!({
            "source": c.source, "first_utc": c.first.map(iso), "last_utc": c.last.map(iso), "basis": c.basis})).collect::<Vec<_>>(),
        "gaps": a.gaps,
        "rules_config": a.config_source,
        "findings": findings,
    });
    fs::write(out.join("findings.json"), serde_json::to_string_pretty(&doc).unwrap_or_default())?;

    let mut md = String::new();
    let _ = writeln!(md, "# TraceLayer analysis: {}\n", a.host);
    let _ = writeln!(md, "- Collected (UTC): {}", a.collected);
    let _ = writeln!(md, "- Collector elevated: {}", if a.elevated { "yes" } else { "no, admin-only evidence is missing" });
    let _ = writeln!(md, "- Analyzer: tl {} ({} rule groups)", env!("CARGO_PKG_VERSION"), a.rules_run);
    let _ = writeln!(md, "- Rules: {}", a.config_source);
    for n in &a.notes {
        let _ = writeln!(md, "- {n}");
    }
    let open = a.findings.iter().filter(|f| annotations.get(&notes::finding_key(f)).map(|n| n.status == "open").unwrap_or(true)).count();
    let _ = writeln!(md, "- Findings: {} total, {} still open (not marked explained, benign or needs action)", a.findings.len(), open);
    let _ = writeln!(md, "- Times are UTC. Every finding cites its evidence; \"Missing\" findings describe what cannot be known.\n");

    let _ = writeln!(md, "## What this case covers\n");
    let _ = writeln!(md, "| Source | First record (UTC) | Last record (UTC) | Basis |\n|---|---|---|---|");
    for c in &a.coverage {
        let _ = writeln!(md, "| {} | {} | {} | {} |", c.source, c.first.map(iso).unwrap_or_default(), c.last.map(iso).unwrap_or_default(), c.basis);
    }
    let _ = writeln!(md, "\nClaims about times outside these ranges are not supported by this case.\n");

    let _ = writeln!(md, "## Findings ({})\n", a.findings.len());
    for f in &a.findings {
        let when = f.time_utc.as_deref().unwrap_or("time unknown");
        let _ = writeln!(md, "### {} [{}] {} - {} ({})\n", f.id, f.severity.label(), f.kind.label(), f.provenance.label(), when);
        let _ = writeln!(md, "{}\n", f.summary);
        if !f.evidence.is_empty() {
            let refs: Vec<String> = f.evidence.iter().map(|e| format!("`{}` {}", e.source, e.record)).collect();
            let _ = writeln!(md, "Evidence: {}\n", refs.join(", "));
        }
        if let Some(n) = annotations.get(&notes::finding_key(f)) {
            let who = if n.by.is_empty() { String::new() } else { format!(" by {}", n.by) };
            let when = if n.at_ms > 0 { format!(" on {}", crate::timeutil::human(n.at_ms)) } else { String::new() };
            let _ = writeln!(md, "**Reviewed: {}**{}{}.{}\n", notes::status_label(&n.status), who, when, if n.note.is_empty() { String::new() } else { format!(" Note: {}", n.note) });
        }
        if !f.tags.is_empty() {
            let _ = writeln!(md, "Tags: {}\n", f.tags.join(", "));
        }
    }

    let _ = writeln!(md, "## What this analysis cannot tell you\n");
    let _ = writeln!(md, "- It reads one snapshot and the event logs that existed at collection time. Anything deleted, cleared or never logged is invisible.");
    let _ = writeln!(md, "- Online account compromises (email, games, cloud) are not visible from the PC; use the provider's security emails and sign-in history.");
    let _ = writeln!(md, "- This version does not read ShellBags, recent documents, the pages, titles or searches in browser history, or the contents of files, so what a person browsed or opened and what any program actually sent cannot be answered from it.");
    for g in &a.gaps {
        let _ = writeln!(md, "- {g}");
    }
    let _ = writeln!(md, "\n_Case folder verified with `tl verify` before analysis is recommended. Source: {}_", case_label(case));
    fs::write(out.join("report.md"), md)
}

fn case_label(_case: &Case) -> &'static str {
    "collector case folder"
}
