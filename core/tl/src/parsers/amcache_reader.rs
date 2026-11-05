//! Amcache (`<case>/raw/Amcache.hve`) through `notatin` (vetted: docs/VETTING-parsers.md; it reads offline registry hives
//! and was checked against the live registry).
//!
//! Windows' application inventory records files, drivers and programs it has seen, with SHA-1 hashes and when each entry
//! was last written. Presence in the Amcache means Windows saw the file, not necessarily that it ran: findings built from
//! it say so.
//!
//! Only the inventory layout of Windows 10 1709 and later is read (`Root\InventoryApplicationFile`, `InventoryDriverBinary`,
//! `InventoryApplication`). The older `Root\File` layout is not.

use super::{guarded, Parsed};
use crate::case::Case;
use crate::config::Config;
use notatin::parser::ParserIterator;
use notatin::parser_builder::ParserBuilder;
use std::collections::HashMap;
use std::path::Path;

const MAX_FILE_BYTES: u64 = 256 << 20;

#[derive(Debug, Clone, PartialEq)]
pub struct AmcacheEntry {
    /// "file", "driver" or "program".
    pub kind: &'static str,
    /// Key path inside the hive, e.g. `Root\InventoryApplicationFile\setup.exe|1a2b3c`. Used as the citation.
    pub record: String,
    pub name: String,
    /// Lower-case full path (files and programs). Empty for drivers.
    pub path: String,
    /// SHA-1 of the file, lower-case hex, when the entry carries one.
    pub sha1: String,
    pub publisher: String,
    pub version: String,
    pub size: Option<u64>,
    /// When the inventory entry was last written (the key's last-write time), Unix ms. Not the first time the file was seen.
    pub updated_ms: Option<i64>,
    pub os_component: Option<bool>,
    /// Drivers only: signed, and shipped with Windows.
    pub signed: Option<bool>,
    pub in_box: Option<bool>,
    /// The path is in a typical malware staging location (temporary folder, downloads...).
    pub staging: bool,
}

pub fn read_all(case: &Case, cfg: &Config, out: &mut Parsed) {
    let Some(path) = case.raw_file("Amcache.hve") else { return };
    match guarded(move || read_hive(&path)) {
        Ok(mut rows) => {
            for e in rows.iter_mut() {
                e.staging = !e.path.is_empty() && cfg.staging(&e.path);
            }
            let count = |k: &str| rows.iter().filter(|e| e.kind == k).count();
            out.notes.push(format!("Read the Amcache: {} inventoried files, {} drivers, {} programs.", count("file"), count("driver"), count("program")));
            let files: Vec<&AmcacheEntry> = rows.iter().filter(|e| e.kind == "file").collect();
            if !files.is_empty() && files.iter().all(|e| e.path.is_empty()) {
                out.problems.push("In this case the Amcache holds only file hashes and last-updated times: this Windows build does not store paths or publishers there. Entries can be matched to other evidence by file name and searched by hash, but not located on disk.".into());
            }
            out.amcache = rows;
        }
        Err(e) => out.problems.push(format!("Amcache.hve could not be read ({e}), so the application inventory is not part of these findings.")),
    }
}

fn read_hive(path: &Path) -> Result<Vec<AmcacheEntry>, String> {
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if size > MAX_FILE_BYTES {
        return Err(format!("file is {} MB, over the limit", size >> 20));
    }
    let parser = ParserBuilder::from_path(path.to_path_buf()).recover_deleted(false).build().map_err(|e| format!("{e:?}"))?;
    let mut out = Vec::new();
    for k in ParserIterator::new(&parser).iter() {
        let Some((kind, record, leaf)) = locate(&k.path) else { continue };
        let vals: HashMap<String, String> = k.value_iter().map(|v| (v.get_pretty_name().to_ascii_lowercase(), v.get_content().0.to_string())).collect();
        out.push(entry_from(kind, &record, &leaf, &vals, Some(k.last_key_written_date_and_time().timestamp_millis())));
    }
    Ok(out)
}

/// Recognises an inventory entry key: `\{guid}\Root\InventoryApplicationFile\<leaf>` -> ("file", "Root\...\<leaf>", "<leaf>").
pub fn locate(key_path: &str) -> Option<(&'static str, String, String)> {
    let rel = key_path.split("\\Root\\").nth(1)?;
    let parts: Vec<&str> = rel.split('\\').collect();
    if parts.len() != 2 || parts[1].is_empty() {
        return None;
    }
    let kind = match parts[0] {
        "InventoryApplicationFile" => "file",
        "InventoryDriverBinary" => "driver",
        "InventoryApplication" => "program",
        _ => return None,
    };
    Some((kind, format!("Root\\{rel}"), parts[1].to_string()))
}

fn pick<'a>(v: &'a HashMap<String, String>, names: &[&str]) -> &'a str {
    names.iter().find_map(|n| v.get(*n).map(|s| s.trim()).filter(|s| !s.is_empty())).unwrap_or("")
}

fn flag(v: &HashMap<String, String>, names: &[&str]) -> Option<bool> {
    match pick(v, names) {
        "1" | "true" | "True" => Some(true),
        "0" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// File ids look like "0000" + 40 hex digits (a SHA-1).
pub fn sha1_from(id: &str) -> String {
    let t = id.trim();
    if t.len() == 44 && t.starts_with("0000") && t[4..].chars().all(|c| c.is_ascii_hexdigit()) { t[4..].to_ascii_lowercase() } else { String::new() }
}

/// Builds an entry from the value names Windows writes (matched case-insensitively). Missing values stay empty:
/// the entry is still useful with just a name and a last-updated time.
pub fn entry_from(kind: &'static str, record: &str, leaf: &str, v: &HashMap<String, String>, written_ms: Option<i64>) -> AmcacheEntry {
    let from_key = leaf.split('|').next().unwrap_or(leaf);
    let name = match kind {
        "driver" => pick(v, &["drivername", "name"]),
        _ => pick(v, &["name", "originalfilename"]),
    };
    let name = if name.is_empty() { from_key } else { name };
    let path = match kind {
        "file" => pick(v, &["lowercaselongpath", "path"]),
        "program" => pick(v, &["rootdirpath"]),
        _ => "",
    };
    let id = match kind {
        "file" => pick(v, &["fileid"]),
        "driver" => pick(v, &["driverid"]),
        _ => "",
    };
    AmcacheEntry {
        kind,
        record: record.to_string(),
        name: name.to_string(),
        path: path.to_string(),
        sha1: sha1_from(id),
        publisher: pick(v, &["publisher", "drivercompany"]).to_string(),
        version: pick(v, &["version", "driverversion", "binfileversion"]).to_string(),
        size: pick(v, &["size", "imagesize"]).parse().ok(),
        updated_ms: written_ms,
        os_component: flag(v, &["isoscomponent"]),
        signed: if kind == "driver" { flag(v, &["driversigned"]) } else { None },
        in_box: if kind == "driver" { flag(v, &["driverinbox"]) } else { None },
        staging: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vals(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn only_inventory_entries_are_recognised() {
        let (kind, rec, leaf) = locate(r"\{abe9105a-4c27-1db7-bca9-4e4a97c02d84}\Root\InventoryApplicationFile\cpuz154_x64.sys|2347c5b068e6350c").unwrap();
        assert_eq!((kind, leaf.as_str()), ("file", "cpuz154_x64.sys|2347c5b068e6350c"));
        assert_eq!(rec, r"Root\InventoryApplicationFile\cpuz154_x64.sys|2347c5b068e6350c");
        assert_eq!(locate(r"\{g}\Root\InventoryDriverBinary\x.sys").unwrap().0, "driver");
        assert_eq!(locate(r"\{g}\Root\InventoryApplication\0006ab").unwrap().0, "program");
        // the container keys and deeper keys are not entries
        assert!(locate(r"\{g}\Root\InventoryApplicationFile").is_none());
        assert!(locate(r"\{g}\Root\InventoryApplicationFile\a|b\Extra").is_none());
        assert!(locate(r"\{g}\Root\InventoryDeviceContainer\x").is_none());
        assert!(locate(r"\{g}\Root").is_none());
    }

    #[test]
    fn hashes_are_taken_from_file_ids_only_when_well_formed() {
        assert_eq!(sha1_from("00004c896426610feedd3a0b198d564741c104a241e0"), "4c896426610feedd3a0b198d564741c104a241e0");
        assert_eq!(sha1_from("0000ABCDEF426610feedd3a0b198d564741c104a241e0"), "", "wrong length");
        assert_eq!(sha1_from("1111ca4e90b2752beb3da9f8c1f90af22a426ce7e86a"), "", "wrong prefix");
        assert_eq!(sha1_from(""), "");
    }

    #[test]
    fn a_file_entry_uses_documented_names_and_falls_back_to_the_key() {
        let full = vals(&[
            ("lowercaselongpath", r"c:\windows\temp\cpuz154\cpuz154_x64.sys"),
            ("name", "cpuz154_x64.sys"),
            ("publisher", "cpuid"),
            ("version", "1.0.0.0"),
            ("fileid", "00004c896426610feedd3a0b198d564741c104a241e0"),
            ("size", "41472"),
            ("isoscomponent", "0"),
        ]);
        let e = entry_from("file", "Root\\InventoryApplicationFile\\x|1", "cpuz154_x64.sys|2347", &full, Some(1_791_652_517_000));
        assert_eq!((e.name.as_str(), e.publisher.as_str(), e.size, e.os_component), ("cpuz154_x64.sys", "cpuid", Some(41472), Some(false)));
        assert!(e.path.ends_with(r"cpuz154\cpuz154_x64.sys"));
        assert_eq!(e.sha1, "4c896426610feedd3a0b198d564741c104a241e0");
        assert_eq!(e.updated_ms, Some(1_791_652_517_000));

        // only the id and program id are present: the name comes from the key, nothing is invented
        let sparse = vals(&[("programid", "0006ab"), ("fileid", "00004c896426610feedd3a0b198d564741c104a241e0")]);
        let s = entry_from("file", "r", "hwinfo.exe|8a33a5be7b6ae720", &sparse, None);
        assert_eq!((s.name.as_str(), s.path.as_str(), s.publisher.as_str()), ("hwinfo.exe", "", ""));
        assert_eq!(s.sha1, "4c896426610feedd3a0b198d564741c104a241e0");
    }

    #[test]
    fn driver_entries_carry_signing_state() {
        let v = vals(&[("drivername", "evil.sys"), ("drivercompany", "Unknown"), ("driversigned", "0"), ("driverinbox", "0"), ("driverid", "00004c896426610feedd3a0b198d564741c104a241e0")]);
        let d = entry_from("driver", "Root\\InventoryDriverBinary\\evil.sys", "evil.sys", &v, None);
        assert_eq!((d.signed, d.in_box, d.name.as_str()), (Some(false), Some(false), "evil.sys"));
        // non-drivers never claim a signing state
        let f = entry_from("file", "r", "a|b", &vals(&[("driversigned", "0")]), None);
        assert_eq!(f.signed, None);
    }

    #[test]
    fn a_missing_or_corrupt_hive_is_an_error_not_a_crash() {
        let dir = std::env::temp_dir().join(format!("tl_amcache_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("Amcache.hve");
        std::fs::write(&p, b"regf but not really a hive").unwrap();
        assert!(guarded(|| read_hive(&p)).is_err());
        assert!(guarded(|| read_hive(&dir.join("missing.hve"))).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
