//! TraceLayer core library: case reading, analysis rules, the case database and its queries.
//! Used by the `tl` command-line tool and the desktop app.

pub mod api;
pub mod case;
pub mod config;
pub mod notes;
pub mod parsers;
pub mod devserve;
pub mod elevate;
pub mod ingest;
pub mod mcp;
pub mod query;
pub mod report;
pub mod rules;
pub mod scan;
pub mod timeutil;
pub mod verify;

use std::path::{Path, PathBuf};

/// Analyzes a case folder and writes report.md, findings.json and tracelayer.db into `out_dir`.
/// Returns (findings, events, inventory items).
pub fn analyze_case(case_dir: &Path, out_dir: &Path) -> Result<(usize, usize, usize), String> {
    let case = case::Case::open(case_dir)?;
    // Custom rules may sit inside the analysis folder or beside the case folders.
    let mut dirs: Vec<&Path> = vec![out_dir];
    if let Some(p) = case_dir.parent() {
        dirs.push(p);
    }
    let (cfg, cfg_problem) = config::Config::load(&dirs);
    let parsed = parsers::Parsed::read(&case, &cfg);
    let mut analysis = rules::run(&case, &cfg, &parsed);
    analysis.gaps.extend(cfg_problem);
    // Annotations from earlier runs of the same case; an unreadable file is left alone (never overwritten here).
    let annotations = match notes::load(out_dir) {
        Ok(n) => n,
        Err(e) => {
            analysis.gaps.push(format!("Annotations were not applied to the report: {e}"));
            Default::default()
        }
    };
    report::write(&case, &analysis, out_dir, &annotations).map_err(|e| e.to_string())?;
    let (events, items) = ingest::build(&case, &analysis, &out_dir.join("tracelayer.db"))?;
    Ok((analysis.findings.len(), events, items))
}

/// Default analysis folder for a case: a sibling named `<case>_analysis`. Never inside the case,
/// which would invalidate its manifest.
pub fn default_out_dir(case_dir: &Path) -> PathBuf {
    let mut name = case_dir.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push("_analysis");
    case_dir.parent().map(|p| p.join(&name)).unwrap_or_else(|| PathBuf::from(&name))
}
