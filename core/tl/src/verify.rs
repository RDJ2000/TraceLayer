//! Native replacement for Verify-Case.ps1: re-hash every file against manifest.sha256.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn hash_file(path: &Path) -> io::Result<String> {
    let mut hasher = Sha256::new();
    io::copy(&mut File::open(path)?, &mut hasher)?;
    Ok(format!("{:X}", hasher.finalize()))
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        if p.is_dir() {
            walk(&p, out)?;
        } else {
            out.push(p);
        }
    }
    Ok(())
}

/// Result of checking a case folder against its manifest.
pub struct Report {
    /// Files listed in the manifest.
    pub checked: usize,
    /// One line per problem, e.g. "MODIFIED data/x.json", "MISSING  data/y.json", "UNLISTED raw/z.bin".
    pub problems: Vec<String>,
    pub manifest_sha256: String,
}

/// Re-hashes every listed file and looks for files the manifest does not list. Read-only.
pub fn check(root: &Path) -> Result<Report, String> {
    let manifest = root.join("manifest.sha256");
    let text = fs::read_to_string(&manifest).map_err(|e| format!("cannot read {}: {e}", manifest.display()))?;
    let mut listed: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        if let Some((hash, rel)) = line.split_once(" *") {
            if hash.len() == 64 {
                // paths are compared with forward slashes so a manifest written either way matches the files on disk
                listed.insert(rel.trim().replace('\\', "/"), hash.to_ascii_uppercase());
            }
        }
    }
    let mut problems = Vec::new();
    for (rel, expected) in &listed {
        match hash_file(&root.join(rel)) {
            Ok(actual) if actual == *expected => {}
            Ok(_) => problems.push(format!("MODIFIED {rel}")),
            Err(_) => problems.push(format!("MISSING  {rel}")),
        }
    }
    let mut files = Vec::new();
    walk(root, &mut files).map_err(|e| format!("cannot list case folder: {e}"))?;
    for f in files {
        let rel = f.strip_prefix(root).unwrap_or(&f).to_string_lossy().replace('\\', "/");
        if rel != "manifest.sha256" && !listed.contains_key(&rel) {
            problems.push(format!("UNLISTED {rel}"));
        }
    }
    problems.sort();
    Ok(Report { checked: listed.len(), problems, manifest_sha256: hash_file(&manifest).unwrap_or_default() })
}

pub fn run(root: &Path) -> ExitCode {
    match check(root) {
        Ok(r) => {
            for p in &r.problems {
                println!("{p}");
            }
            println!("Checked {} files. Problems: {}. Manifest SHA-256: {}", r.checked, r.problems.len(), r.manifest_sha256);
            if r.problems.is_empty() { ExitCode::SUCCESS } else { ExitCode::from(1) }
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}
