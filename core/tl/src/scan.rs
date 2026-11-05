//! Starts, watches and cancels collector scans.
//!
//! The collector script is embedded in the binary. To scan as administrator the app launches a small
//! PowerShell stub through UAC; the stub reads the script bytes ONCE, checks their SHA-256 against the
//! hash the app computed, and runs them from memory. A user-level program that swaps the script file
//! after it is written therefore cannot get its code run elevated.
//!
//! Progress is read from `.scan_<case>.json`, which the collector keeps OUTSIDE the case folder so it
//! never ends up in (or breaks) the case manifest.

use chrono::Local;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const COLLECTOR: &str = include_str!("../../../collector/Collect-TraceLayer.ps1");

fn launchers() -> &'static Mutex<HashMap<String, Child>> {
    static L: OnceLock<Mutex<HashMap<String, Child>>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// PowerShell -EncodedCommand wants base64 of UTF-16LE.
pub(crate) fn encode_command(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    base64(&bytes)
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// Single-quote a value for a PowerShell string literal.
pub(crate) fn ps(v: &str) -> String {
    format!("'{}'", v.replace('\'', "''"))
}

fn sha256_hex(data: &[u8]) -> String {
    format!("{:X}", Sha256::digest(data))
}

fn stub(script: &Path, hash: &str, root: &str, case_dir: &str, err_path: &str) -> String {
    format!(
        "$ErrorActionPreference='Stop'\n\
         try {{\n\
           $b=[IO.File]::ReadAllBytes({script})\n\
           $h=([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b))).Replace('-','')\n\
           if($h -ne '{hash}'){{ throw 'collector script failed its integrity check' }}\n\
           $t=[Text.Encoding]::UTF8.GetString($b).TrimStart([char]0xFEFF)\n\
           $sb=[ScriptBlock]::Create($t)\n\
           & $sb -OutRoot {root} -CaseDir {case} -Quiet\n\
         }} catch {{ Set-Content -LiteralPath {err} -Value $_.Exception.Message; exit 1 }}\n",
        script = ps(&script.to_string_lossy()),
        root = ps(root),
        case = ps(case_dir),
        err = ps(err_path),
    )
}

fn elevate_wrapper(encoded_stub: &str, err_path: &str) -> String {
    format!(
        "$ErrorActionPreference='Stop'\n\
         try {{ Start-Process -FilePath powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','{encoded_stub}' }}\n\
         catch {{ Set-Content -LiteralPath {err} -Value $_.Exception.Message; exit 2 }}\n",
        err = ps(err_path),
    )
}

/// `.scan_<name>.<ext>` next to the case folder.
fn side_file(case_dir: &Path, ext: &str) -> PathBuf {
    let name = case_dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    case_dir.parent().unwrap_or(Path::new(".")).join(format!(".scan_{name}.{ext}"))
}

fn script_home() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join("TraceLayer").join("scan")
}

pub fn start(root: &str, mode: &str) -> Result<Value, String> {
    if root.trim().is_empty() {
        return Err("choose a folder to save the scan in".into());
    }
    let full = match mode {
        "full" => true,
        "quick" => false,
        other => return Err(format!("unknown scan mode: {other}")),
    };
    let root_path = PathBuf::from(root);
    fs::create_dir_all(&root_path).map_err(|e| format!("cannot create {root}: {e}"))?;
    let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "HOST".into());
    let case_dir = root_path.join(format!("{host}_{}", Local::now().format("%Y%m%d_%H%M%S")));
    fs::create_dir_all(&case_dir).map_err(|e| e.to_string())?;
    let case_str = case_dir.to_string_lossy().into_owned();

    let hash = sha256_hex(COLLECTOR.as_bytes());
    let home = script_home();
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    let script_path = home.join(format!("Collect-{}.ps1", &hash[..12]));
    fs::write(&script_path, COLLECTOR).map_err(|e| e.to_string())?;

    let err_path = side_file(&case_dir, "error");
    let _ = fs::remove_file(&err_path);
    let stub_text = stub(&script_path, &hash, root, &case_str, &err_path.to_string_lossy());
    let encoded_stub = encode_command(&stub_text);
    let encoded = if full { encode_command(&elevate_wrapper(&encoded_stub, &err_path.to_string_lossy())) } else { encoded_stub };

    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let child = cmd.spawn().map_err(|e| format!("cannot start PowerShell: {e}"))?;
    launchers().lock().map_err(|e| e.to_string())?.insert(case_str.clone(), child);

    Ok(json!({ "caseDir": case_str, "mode": mode, "startedMs": now_ms() }))
}

fn dir_stats(dir: &Path) -> (u64, u64) {
    let (mut bytes, mut files) = (0u64, 0u64);
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            match e.metadata() {
                Ok(m) if m.is_dir() => stack.push(e.path()),
                Ok(m) => {
                    bytes += m.len();
                    files += 1;
                }
                Err(_) => {}
            }
        }
    }
    (bytes, files)
}

fn tail_log(case_dir: &Path, n: usize) -> Vec<String> {
    let text = fs::read_to_string(case_dir.join("collection_log.txt")).unwrap_or_default();
    let lines: Vec<&str> = text.trim_start_matches('\u{feff}').lines().collect();
    lines[lines.len().saturating_sub(n)..]
        .iter()
        .map(|l| {
            // "[2026-10-22T10:36:44.55-07:00] START system" -> "10:36:44 START system"
            match l.strip_prefix('[').and_then(|r| r.split_once("] ")) {
                Some((ts, rest)) => format!("{} {}", ts.get(11..19).unwrap_or(""), rest),
                None => l.to_string(),
            }
        })
        .collect()
}

pub fn status(case_dir: &str) -> Result<Value, String> {
    let dir = PathBuf::from(case_dir);
    let progress: Option<Value> = fs::read_to_string(side_file(&dir, "json")).ok().and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok());
    let error = fs::read_to_string(side_file(&dir, "error")).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    let launcher = {
        let mut map = launchers().lock().map_err(|e| e.to_string())?;
        match map.get_mut(case_dir) {
            Some(child) => match child.try_wait() {
                Ok(Some(status)) => json!({ "running": false, "exitCode": status.code() }),
                Ok(None) => json!({ "running": true }),
                Err(_) => json!({ "running": false }),
            },
            None => json!({ "running": false, "unknown": true }),
        }
    };
    let launcher_running = launcher["running"].as_bool().unwrap_or(false);
    let phase = progress.as_ref().and_then(|p| p["phase"].as_str()).unwrap_or("");

    let state = match phase {
        "done" => "done",
        "cancelled" => "cancelled",
        "sealing" if launcher_running => "sealing",
        _ if launcher_running && progress.is_none() => "starting",
        _ if launcher_running => "collecting",
        _ if progress.is_none() => "failed_to_start",
        _ => "interrupted",
    };
    let (bytes, files) = dir_stats(&dir);
    Ok(json!({
        "state": state, "caseDir": case_dir, "progress": progress, "launcher": launcher,
        "bytes": bytes, "files": files, "tail": tail_log(&dir, 14), "error": error, "nowMs": now_ms(),
    }))
}

/// Asks the collector to stop after the current step; the partial case is still sealed with a manifest.
pub fn cancel(case_dir: &str) -> Result<Value, String> {
    fs::write(side_file(Path::new(case_dir), "cancel"), b"cancel").map_err(|e| e.to_string())?;
    Ok(json!({ "requested": true }))
}

/// Cleans up the side files once the UI has finished with a scan.
pub fn forget(case_dir: &str) -> Result<Value, String> {
    let dir = Path::new(case_dir);
    for ext in ["json", "json.tmp", "cancel", "error"] {
        let _ = fs::remove_file(side_file(dir, ext));
    }
    if let Ok(mut map) = launchers().lock() {
        map.remove(case_dir);
    }
    Ok(json!({ "forgotten": true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn encoded_command_is_utf16le() {
        // "Hi" in UTF-16LE is 48 00 69 00 -> SABpAA==
        assert_eq!(encode_command("Hi"), "SABpAA==");
    }

    #[test]
    fn single_quotes_are_doubled() {
        assert_eq!(ps("C:\\it's"), "'C:\\it''s'");
    }

    #[test]
    fn stub_pins_the_hash_and_quotes_paths() {
        let s = stub(Path::new("C:\\a b\\x.ps1"), "ABC123", "C:\\cases", "C:\\cases\\H_1", "C:\\cases\\.e");
        assert!(s.contains("-ne 'ABC123'"));
        assert!(s.contains("-CaseDir 'C:\\cases\\H_1'"));
    }

    #[test]
    fn side_files_live_beside_the_case_not_inside() {
        let p = side_file(Path::new("C:\\cases\\H_1"), "json");
        assert_eq!(p, PathBuf::from("C:\\cases\\.scan_H_1.json"));
    }

    #[test]
    fn embedded_collector_supports_progress() {
        assert!(COLLECTOR.contains("-CaseDir") || COLLECTOR.contains("$CaseDir"));
        assert!(COLLECTOR.contains("progPath"));
    }
}
