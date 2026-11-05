//! Readers for the raw evidence in a case (full event logs, Prefetch). They wrap vetted third-party parsers
//! (see docs/VETTING-parsers.md) behind our own types: nothing outside this module sees a crate type.
//!
//! Case files come from a machine that may be compromised, so they are treated as hostile input: every call is size
//! capped and runs inside `catch_unwind`, and any failure becomes a plain-language problem that the analysis turns
//! into a gap. A parser failure is never reported as "nothing found" and can never take the app down.

pub mod amcache_reader;
pub mod browser_reader;
#[cfg(windows)]
pub mod esent;
pub mod evtx_reader;
pub mod hive_reader;
pub mod prefetch_reader;
pub mod srum_reader;

use crate::case::Case;
use crate::config::Config;
use serde_json::Value;
use std::panic::{catch_unwind, AssertUnwindSafe};

pub use amcache_reader::AmcacheEntry;
pub use browser_reader::BrowserFacts;
pub use evtx_reader::LogInfo;
pub use hive_reader::HiveFacts;
pub use srum_reader::SrumFacts;
pub use prefetch_reader::PfRun;

/// Everything read from the raw evidence of one case.
#[derive(Default)]
pub struct Parsed {
    /// Event-log records in the shape the rules use (`Id`, `LogName`, `TimeCreated`, `Message`, plus `_src`/`_rec` citations).
    pub events: Vec<Value>,
    /// One entry per exported event log that could be opened, with exact first/last record times.
    pub logs: Vec<LogInfo>,
    pub prefetch: Vec<PfRun>,
    /// Windows application inventory (files, drivers, programs with SHA-1 and first-seen time).
    pub amcache: Vec<AmcacheEntry>,
    /// USB history, BAM / UserAssist program launches, network profiles, time zone (registry hives).
    pub hives: HiveFacts,
    /// Network bytes sent and received per program (SRUM).
    pub srum: SrumFacts,
    /// Browser downloads (with where each came from) and a per-site visit summary.
    pub browser: BrowserFacts,
    /// Files that could not be read, and why. Become gaps in the report.
    pub problems: Vec<String>,
    /// What was read, in one sentence each. Shown in the report.
    pub notes: Vec<String>,
}

impl Parsed {
    pub fn read(case: &Case, cfg: &Config) -> Parsed {
        let mut p = Parsed::default();
        evtx_reader::read_all(case, &mut p);
        prefetch_reader::read_all(case, cfg, &mut p);
        amcache_reader::read_all(case, cfg, &mut p);
        hive_reader::read_all(case, cfg, &mut p);
        srum_reader::read_all(case, cfg, &mut p);
        browser_reader::read_all(case, &mut p);
        p
    }
}

/// Runs a parser call so that a panic inside third-party code becomes an error message.
pub(crate) fn guarded<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => Err("the parser crashed on this file".to_string()),
    }
}

/// Windows FILETIME (100 ns ticks since 1601) to Unix milliseconds. None for unset values and sentinel dates before 2000.
pub(crate) fn filetime_ms(ft: i64) -> Option<i64> {
    if ft <= 0 {
        return None;
    }
    let ms = ft / 10_000 - 11_644_473_600_000;
    (ms >= 946_684_800_000).then_some(ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_conversion_and_sentinels() {
        // 2026-10-10T17:06:18Z
        assert_eq!(filetime_ms(134_361_255_780_000_000), Some(1_791_651_978_000));
        assert_eq!(filetime_ms(0), None);
        assert_eq!(filetime_ms(-5), None);
        // 1999-11-30, the "never run" sentinel Windows uses
        assert_eq!(filetime_ms(125_883_936_000_000_000), None);
    }

    #[test]
    fn a_panic_inside_a_parser_becomes_an_error() {
        let r: Result<u8, String> = guarded(|| panic!("boom"));
        assert!(r.unwrap_err().contains("crashed"));
        assert_eq!(guarded(|| Ok::<_, String>(7)).unwrap(), 7);
    }
}
