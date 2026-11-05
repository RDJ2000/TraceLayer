//! Read-only access to a collector case folder.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

pub struct Case {
    root: PathBuf,
}

impl Case {
    pub fn open(root: &Path) -> Result<Case, String> {
        if !root.join("data").is_dir() {
            return Err(format!("{} has no data folder; is this a TraceLayer case?", root.display()));
        }
        Ok(Case { root: root.to_path_buf() })
    }

    /// Reads data/<name>.json as a list of records. A missing or unreadable file gives None,
    /// which callers report as an evidence gap rather than treating it as "nothing found".
    pub fn records(&self, name: &str) -> Option<Vec<Value>> {
        let text = fs::read_to_string(self.root.join("data").join(format!("{name}.json"))).ok()?;
        match serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')).ok()? {
            Value::Array(a) => Some(a),
            Value::Null => Some(Vec::new()),
            v => Some(vec![v]),
        }
    }

    /// Files with the given extension in `<case>/<dir>`, sorted by name.
    pub fn files(&self, dir: &str, ext: &str) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(self.root.join(dir))
            .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file() && p.extension().map(|x| x.eq_ignore_ascii_case(ext)).unwrap_or(false)).collect())
            .unwrap_or_default();
        v.sort();
        v
    }

    /// `<case>/raw/<name>` if that file exists.
    pub fn raw_file(&self, name: &str) -> Option<PathBuf> {
        let p = self.root.join("raw").join(name);
        p.is_file().then_some(p)
    }

    pub fn raw_text(&self, name: &str) -> Option<String> {
        let text = fs::read_to_string(self.root.join("raw").join(name)).ok()?;
        Some(text.trim_start_matches('\u{feff}').to_string())
    }

    pub fn top_text(&self, name: &str) -> Option<String> {
        let text = fs::read_to_string(self.root.join(name)).ok()?;
        Some(text.trim_start_matches('\u{feff}').to_string())
    }

    /// Number of files in `<case>/<dir>` whose name satisfies `keep`.
    fn count_files(&self, dir: &str, keep: impl Fn(&str) -> bool) -> usize {
        fs::read_dir(self.root.join(dir))
            .map(|rd| rd.flatten().filter(|e| e.path().is_file() && keep(&e.file_name().to_string_lossy().to_ascii_lowercase())).count())
            .unwrap_or(0)
    }

    /// Evidence that was collected but that this version of the analyzer does not read, one plain sentence each.
    /// This keeps the report honest: what is not analyzed is named, not silently absent.
    /// Sources that were read successfully (`prefetch_read`, `evtx_read`, `amcache_read`) are left out.
    pub fn unanalyzed_sources(&self, prefetch_read: bool, evtx_read: bool, amcache_read: bool, hives_read: bool, srum_read: bool, browser_read: bool) -> Vec<String> {
        let mut out = Vec::new();
        let mut add = |n: usize, what: &str, lacks: &str| {
            if n > 0 {
                out.push(format!("Collected but not analyzed by this version: {n} {what}{}. So {lacks} is not part of these findings.", if n == 1 { "" } else { "s" }));
            }
        };
        if !prefetch_read {
            add(self.count_files("raw/Prefetch", |n| n.ends_with(".pf")), "Prefetch file", "program execution history (what ran, how often, when)");
        }
        if !amcache_read {
            add(self.count_files("raw", |n| n == "amcache.hve"), "Amcache hive", "the application inventory (files and drivers Windows has seen, with hashes)");
        }
        if !srum_read {
            add(self.count_files("raw", |n| n == "srudb.dat"), "SRUM database", "per-application network usage");
        }
        if !hives_read {
            add(self.count_files("raw", |n| n.ends_with(".hiv")), "registry hive", "USB history, Wi-Fi profiles and user launch history");
        }
        if !browser_read {
            add(self.count_files("raw", |n| n.ends_with("_history.sqlite")), "browser history database", "download and browsing history");
        }
        if !evtx_read {
            add(self.count_files("evtx", |n| n.ends_with(".evtx")), "full event log", "anything outside the sampled highlight events");
        }
        out
    }
}
