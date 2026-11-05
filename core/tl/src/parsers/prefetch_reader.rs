//! Prefetch files (`<case>/raw/Prefetch/*.pf`) through `prefetch-core` (vetted and cross-checked against a second
//! implementation on 359 real files: docs/VETTING-parsers.md).
//!
//! Prefetch proves a program ran, how often, and when (the last eight starts). It does not say who started it or what it did.

use super::{filetime_ms, guarded, Parsed};
use crate::case::Case;
use crate::config::Config;

const MAX_FILE_BYTES: u64 = 8 << 20;

#[derive(Debug, Clone)]
pub struct PfRun {
    /// The .pf file name, e.g. "DRIVER_BOOSTER_SETUP.TMP-605B8DB5.pf".
    pub file: String,
    /// Executable name, as Windows records it (upper case).
    pub exe: String,
    pub version: u32,
    pub run_count: u32,
    /// Up to eight run times (Unix ms), newest first.
    pub runs_ms: Vec<i64>,
    /// Where the executable was loaded from, e.g. "\VOLUME{...}\USERS\X\APPDATA\LOCAL\TEMP\SETUP.TMP", when it is among the loaded files.
    pub image: Option<String>,
    /// True when the image path is in a place malware commonly runs from (temporary folders, downloads, ...).
    pub staging: bool,
    pub loaded_files: usize,
}

pub fn read_all(case: &Case, cfg: &Config, out: &mut Parsed) {
    let files = case.files("raw/Prefetch", "pf");
    if files.is_empty() {
        return;
    }
    let mut failed = 0usize;
    for path in &files {
        let file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let p = path.clone();
        match guarded(move || parse_file(&p)) {
            Ok(info) => out.prefetch.push(to_run(&file, info, cfg)),
            Err(e) => {
                failed += 1;
                if failed <= 5 {
                    out.problems.push(format!("Prefetch file {file} could not be read ({e})."));
                }
            }
        }
    }
    if failed > 5 {
        out.problems.push(format!("{} more Prefetch files could not be read.", failed - 5));
    }
    if !out.prefetch.is_empty() {
        out.notes.push(format!("Read {} Prefetch files (program run history).", out.prefetch.len()));
    }
}

fn parse_file(path: &std::path::Path) -> Result<prefetch_core::PrefetchInfo, String> {
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if size > MAX_FILE_BYTES {
        return Err(format!("file is {} KB, over the limit", size >> 10));
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    prefetch_core::parse(&bytes).map_err(|e| format!("{e:?}"))
}

fn to_run(file: &str, info: prefetch_core::PrefetchInfo, cfg: &Config) -> PfRun {
    let exe = info.executable.clone();
    let image = info
        .filenames
        .iter()
        .find(|f| f.rsplit('\\').next().map(|n| n.eq_ignore_ascii_case(&exe)).unwrap_or(false))
        .cloned();
    let staging = image.as_deref().map(|p| cfg.staging(p)).unwrap_or(false);
    PfRun {
        file: file.to_string(),
        exe,
        version: info.version,
        run_count: info.run_count,
        runs_ms: info.last_run_times.iter().filter_map(|t| filetime_ms(*t)).collect(),
        image,
        staging,
        loaded_files: info.filenames.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(exe: &str, files: &[&str], times: &[i64]) -> prefetch_core::PrefetchInfo {
        prefetch_core::PrefetchInfo { version: 31, executable: exe.into(), run_count: 3, last_run_times: times.to_vec(), volumes: vec![], filenames: files.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn image_path_comes_from_the_loaded_files_and_staging_is_flagged() {
        let cfg = Config::defaults();
        let i = info(
            "DRIVER_BOOSTER_SETUP.TMP",
            &[r"\VOLUME{01d}\WINDOWS\SYSTEM32\NTDLL.DLL", r"\VOLUME{01d}\USERS\RDJ\APPDATA\LOCAL\TEMP\IS-ABC\DRIVER_BOOSTER_SETUP.TMP"],
            &[134_361_255_780_000_000, 0, 125_883_936_000_000_000],
        );
        let r = to_run("X.pf", i, &cfg);
        assert!(r.image.as_deref().unwrap().ends_with("DRIVER_BOOSTER_SETUP.TMP"));
        assert!(r.staging);
        assert_eq!(r.runs_ms, vec![1_791_651_978_000], "unset and sentinel times are dropped");
        assert_eq!(r.loaded_files, 2);
    }

    #[test]
    fn normal_programs_are_not_staging_and_a_missing_image_is_unknown() {
        let cfg = Config::defaults();
        let sys = to_run("A.pf", info("SVCHOST.EXE", &[r"\VOLUME{01d}\WINDOWS\SYSTEM32\SVCHOST.EXE"], &[134_361_255_780_000_000]), &cfg);
        assert!(!sys.staging);
        let unknown = to_run("B.pf", info("MYSTERY.EXE", &[r"\VOLUME{01d}\WINDOWS\SYSTEM32\NTDLL.DLL"], &[]), &cfg);
        assert!(unknown.image.is_none() && !unknown.staging);
    }

    #[test]
    fn garbage_is_an_error_not_a_crash() {
        let dir = std::env::temp_dir().join(format!("tl_pf_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("BAD.EXE-00000000.pf");
        std::fs::write(&p, b"not a prefetch file at all").unwrap();
        assert!(guarded(|| parse_file(&p)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
