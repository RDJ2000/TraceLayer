//! Full event logs (`<case>/evtx/*.evtx`) through the `evtx` crate (vetted: docs/VETTING-parsers.md).
//!
//! Every record counts toward exact coverage (first/last time per log). Only records worth keeping for rules and the
//! timeline are converted, to the same JSON shape the collector's highlights use, so the existing rules run on the
//! full logs unchanged. Each kept record carries `_src` / `_rec` so findings can cite the exact record.

use super::{guarded, Parsed};
use crate::case::Case;
use evtx::EvtxParser;
use serde_json::{json, Value};
use std::path::Path;

/// Larger files are skipped (reported as a gap) rather than risking memory exhaustion.
const MAX_FILE_BYTES: u64 = 1 << 30;
const MAX_RECORDS: u64 = 5_000_000;
const MAX_FIELD_CHARS: usize = 600;

#[derive(Debug, Clone)]
pub struct LogInfo {
    /// Channel name as Windows writes it, e.g. "Microsoft-Windows-Windows Defender/Operational".
    pub name: String,
    pub file: String,
    pub records: u64,
    pub errors: u64,
    pub first: Option<i64>,
    pub last: Option<i64>,
}

/// "Microsoft-Windows-WMI-Activity%4Operational.evtx" -> "Microsoft-Windows-WMI-Activity/Operational"
pub fn channel_from_file(file: &str) -> String {
    file.trim_end_matches(".evtx").trim_end_matches(".EVTX").replace("%4", "/")
}

pub fn read_all(case: &Case, out: &mut Parsed) {
    let files = case.files("evtx", "evtx");
    if files.is_empty() {
        return;
    }
    let mut kept = 0usize;
    let mut total = 0u64;
    for path in &files {
        let file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let p = path.clone();
        let f = file.clone();
        match guarded(move || read_one(&p, &f)) {
            Ok((info, events)) => {
                total += info.records;
                kept += events.len();
                if info.errors > 0 {
                    out.problems.push(format!("{file}: {} of {} records could not be decoded and are not included.", info.errors, info.records + info.errors));
                }
                out.events.extend(events);
                out.logs.push(info);
            }
            Err(e) => out.problems.push(format!("Event log {file} could not be read ({e}); only the collector's highlight events are used for it.")),
        }
    }
    if !out.logs.is_empty() {
        out.notes.push(format!("Read {} full event logs: {total} records, of which {kept} were kept for the rules and the timeline.", out.logs.len()));
    }
}

fn read_one(path: &Path, file: &str) -> Result<(LogInfo, Vec<Value>), String> {
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if size > MAX_FILE_BYTES {
        return Err(format!("file is {} MB, over the {} MB limit", size >> 20, MAX_FILE_BYTES >> 20));
    }
    let mut parser = EvtxParser::from_path(path).map_err(|e| e.to_string())?;
    let mut info = LogInfo { name: channel_from_file(file), file: file.to_string(), records: 0, errors: 0, first: None, last: None };
    let mut events = Vec::new();
    for r in parser.records_json_value() {
        match r {
            Ok(rec) => {
                info.records += 1;
                let ms = rec.timestamp.as_millisecond();
                info.first = Some(info.first.map_or(ms, |f| f.min(ms)));
                info.last = Some(info.last.map_or(ms, |l| l.max(ms)));
                if let Some(e) = convert(&rec.data, rec.event_record_id, ms, file) {
                    events.push(e);
                }
            }
            Err(_) => info.errors += 1,
        }
        if info.records >= MAX_RECORDS {
            return Err(format!("more than {MAX_RECORDS} records"));
        }
    }
    Ok((info, events))
}

fn event_id(sys: &Value) -> i64 {
    match &sys["EventID"] {
        Value::Number(n) => n.as_i64().unwrap_or(0),
        o => o["#text"].as_i64().unwrap_or(0),
    }
}

/// Which records are kept. Chatty ones (service state changes, logon noise, per-connection audits) only count toward coverage.
fn keep(channel: &str, provider: &str, id: i64) -> bool {
    let p = |name: &str| provider == name;
    match channel {
        "System" => match id {
            7045 => p("Service Control Manager"),
            1 | 12 | 13 => p("Microsoft-Windows-Kernel-General"),
            41 => p("Microsoft-Windows-Kernel-Power"),
            104 | 6005 | 6006 => p("Microsoft-Windows-Eventlog") || p("EventLog"),
            1074 => p("User32"),
            _ => false,
        },
        "Security" => matches!(id, 1102 | 4688 | 4697 | 4698..=4702 | 4719 | 4720 | 4722..=4724 | 4728 | 4732 | 4756),
        "Microsoft-Windows-PowerShell/Operational" => id == 4104,
        "Microsoft-Windows-Windows Defender/Operational" => matches!(id, 1006..=1008 | 1116..=1122 | 5001 | 5004 | 5007 | 5008 | 5010 | 5012),
        "Microsoft-Windows-TaskScheduler/Operational" => matches!(id, 106 | 140 | 141 | 142),
        "Microsoft-Windows-Bits-Client/Operational" => id == 3,
        "Microsoft-Windows-CodeIntegrity/Operational" => matches!(id, 3004 | 3023 | 3033 | 3077),
        "Microsoft-Windows-AppLocker/EXE and DLL" => true,
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" => matches!(id, 21..=25),
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational" => id == 1149,
        "Microsoft-Windows-WinRM/Operational" => true,
        "Microsoft-Windows-WMI-Activity/Operational" => matches!(id, 5860 | 5861),
        "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall" => matches!(id, 2004..=2006 | 2033),
        _ => false,
    }
}

fn text(v: &Value) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    };
    let s: String = s.chars().filter(|c| !c.is_control() || *c == '\n' || *c == '\t').collect();
    if s.chars().count() > MAX_FIELD_CHARS { format!("{}…", s.chars().take(MAX_FIELD_CHARS).collect::<String>()) } else { s }
}

/// Named data fields of the event (EventData, or UserData/EventXML), in file order.
fn data_fields(ev: &Value) -> Vec<(String, String)> {
    let obj = if ev["EventData"].is_object() {
        ev["EventData"].as_object()
    } else if ev["UserData"].is_object() {
        // UserData wraps one element such as {"EventXML": {...}}
        ev["UserData"].as_object().and_then(|m| m.values().find_map(|v| v.as_object()).or(Some(m)))
    } else {
        None
    };
    let Some(obj) = obj else { return Vec::new() };
    obj.iter().filter(|(k, _)| !k.starts_with('#') && k.as_str() != "Binary").map(|(k, v)| (k.clone(), text(v))).collect()
}

fn get<'a>(fields: &'a [(String, String)], key: &str) -> &'a str {
    fields.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).unwrap_or("")
}

/// Rebuilds the text shape the rules and the timeline already understand ("Key:  value" parts joined by " | ").
fn render(channel: &str, provider: &str, id: i64, f: &[(String, String)]) -> String {
    match (channel, id) {
        ("System", 7045) => format!(
            "A service was installed in the system. | Service Name:  {} | Service File Name:  {} | Service Type:  {} | Service Start Type:  {} | Service Account:  {}",
            get(f, "ServiceName"), get(f, "ImagePath"), get(f, "ServiceType"), get(f, "StartType"), get(f, "AccountName")
        ),
        ("System", 1) => format!(
            "The system time was changed. | Old time:  {} | New time:  {} | Reason:  {} | Process:  {}",
            get(f, "OldTime"), get(f, "NewTime"), get(f, "Reason"), get(f, "ProcessName")
        ),
        ("Microsoft-Windows-Windows Defender/Operational", 5007) => format!(
            "Microsoft Defender Antivirus Configuration has changed. | Old value:  {} | New value:  {}",
            get(f, "Old Value"), get(f, "New Value")
        ),
        ("Microsoft-Windows-PowerShell/Operational", 4104) => format!(
            "Creating Scriptblock text ({} of {}): | {}",
            get(f, "MessageNumber"), get(f, "MessageTotal"), get(f, "ScriptBlockText")
        ),
        ("Security", 4688) => format!(
            "A new process has been created. | New Process Name:  {} | Process Command Line:  {} | Parent Process Name:  {} | Creator Subject:  {}\\{}",
            get(f, "NewProcessName"), get(f, "CommandLine"), get(f, "ParentProcessName"), get(f, "SubjectDomainName"), get(f, "SubjectUserName")
        ),
        ("Security", 1102) | ("System", 104) => format!("The audit or event log was cleared. | Account:  {}\\{}", get(f, "SubjectDomainName"), get(f, "SubjectUserName")),
        ("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", 21..=25) => format!(
            "Remote Desktop Services session event {id}. | User:  {} | Session:  {} | Address:  {}",
            get(f, "User"), get(f, "SessionID"), get(f, "Address")
        ),
        _ => {
            let mut s = format!("{provider}: event {id}");
            for (k, v) in f {
                if !v.is_empty() {
                    s.push_str(&format!(" | {k}:  {v}"));
                }
            }
            s
        }
    }
}

/// Converts one parsed record to the rule/timeline shape, or None when the record is not kept.
pub fn convert(data: &Value, record_id: u64, ms: i64, file: &str) -> Option<Value> {
    let ev = &data["Event"];
    let sys = &ev["System"];
    let id = event_id(sys);
    let channel = sys["Channel"].as_str()?;
    let provider = sys["Provider"]["#attributes"]["Name"].as_str().unwrap_or("");
    if !keep(channel, provider, id) {
        return None;
    }
    let fields = data_fields(ev);
    Some(json!({
        "Id": id,
        "LogName": channel,
        "Provider": provider,
        "TimeCreated": format!("/Date({ms})/"),
        "Message": render(channel, provider, id, &fields),
        "_src": format!("evtx/{file}"),
        "_rec": format!("record {record_id}"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(channel: &str, provider: &str, id: Value, data: Value) -> Value {
        json!({ "Event": { "System": { "Provider": { "#attributes": { "Name": provider } }, "EventID": id, "Channel": channel }, "EventData": data } })
    }

    #[test]
    fn file_names_become_channel_names() {
        assert_eq!(channel_from_file("System.evtx"), "System");
        assert_eq!(channel_from_file("Microsoft-Windows-Windows Defender%4Operational.evtx"), "Microsoft-Windows-Windows Defender/Operational");
        assert_eq!(channel_from_file("Windows PowerShell.evtx"), "Windows PowerShell");
    }

    #[test]
    fn service_install_matches_the_text_the_rules_parse() {
        // shape copied from a real System log record: EventID carries Qualifiers
        let d = rec(
            "System",
            "Service Control Manager",
            json!({ "#attributes": { "Qualifiers": 16384 }, "#text": 7045 }),
            json!({ "ServiceName": "cpuz154", "ImagePath": "C:\\WINDOWS\\temp\\cpuz154\\cpuz154_x64.sys", "ServiceType": "kernel mode driver", "StartType": "demand start", "AccountName": "" }),
        );
        let e = convert(&d, 99, 1_791_652_517_000, "System.evtx").unwrap();
        assert_eq!(e["Id"], 7045);
        assert_eq!(e["TimeCreated"], "/Date(1791652517000)/");
        assert_eq!(e["_src"], "evtx/System.evtx");
        assert_eq!(e["_rec"], "record 99");
        let msg = e["Message"].as_str().unwrap();
        assert!(msg.contains("Service Name:  cpuz154 | Service File Name:  C:\\WINDOWS\\temp\\cpuz154\\cpuz154_x64.sys | Service Type:  kernel mode driver"));
    }

    #[test]
    fn same_event_id_from_another_provider_is_not_kept() {
        // System event 1 is a clock change only from Kernel-General; FilterManager also uses id 1
        let d = rec("System", "Microsoft-Windows-FilterManager", json!(1), json!({ "DeviceName": "CldFlt" }));
        assert!(convert(&d, 1, 0, "System.evtx").is_none());
        let t = rec("System", "Microsoft-Windows-Kernel-General", json!(1), json!({ "OldTime": "2026-10-10T21:19:29Z", "NewTime": "2026-10-10T16:49:29Z" }));
        let e = convert(&t, 2, 0, "System.evtx").unwrap();
        assert!(e["Message"].as_str().unwrap().contains("Old time:  2026-10-10T21:19:29Z | New time:  2026-10-10T16:49:29Z"));
    }

    #[test]
    fn defender_exclusion_and_powershell_render_for_existing_rules() {
        let d = rec(
            "Microsoft-Windows-Windows Defender/Operational",
            "Microsoft-Windows-Windows Defender",
            json!(5007),
            json!({ "Old Value": "", "New Value": "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\D:\\ = 0x0" }),
        );
        let m = convert(&d, 5, 0, "x.evtx").unwrap()["Message"].as_str().unwrap().to_string();
        assert!(m.contains("Exclusions\\Paths\\D:\\") && m.contains("New value:"));
        let p = rec("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", json!(4104), json!({ "MessageNumber": 1, "MessageTotal": 1, "ScriptBlockText": "Get-Date" }));
        let m = convert(&p, 6, 0, "x.evtx").unwrap()["Message"].as_str().unwrap().to_string();
        assert_eq!(m, "Creating Scriptblock text (1 of 1): | Get-Date");
    }

    #[test]
    fn rdp_user_data_and_chatty_events() {
        let r = json!({ "Event": { "System": { "Provider": { "#attributes": { "Name": "Microsoft-Windows-TerminalServices-LocalSessionManager" } }, "EventID": 21, "Channel": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" },
            "UserData": { "EventXML": { "#attributes": { "xmlns": "Event_NS" }, "User": "PC\\RDJ", "SessionID": 2, "Address": "203.0.113.7" } } } });
        let m = convert(&r, 3, 0, "x.evtx").unwrap()["Message"].as_str().unwrap().to_string();
        assert!(m.contains("User:  PC\\RDJ") && m.contains("Address:  203.0.113.7") && !m.contains("xmlns"));
        // 4624 logons and service state changes are counted for coverage but not kept
        assert!(convert(&rec("Security", "Microsoft-Windows-Security-Auditing", json!(4624), json!({})), 1, 0, "Security.evtx").is_none());
        assert!(convert(&rec("System", "Service Control Manager", json!(7036), json!({})), 1, 0, "System.evtx").is_none());
    }

    #[test]
    fn control_characters_and_huge_values_are_neutralised() {
        let d = rec("Security", "Microsoft-Windows-Security-Auditing", json!(4688), json!({ "NewProcessName": "a\u{0}b\u{1b}c", "CommandLine": "x".repeat(5000) }));
        let m = convert(&d, 1, 0, "Security.evtx").unwrap()["Message"].as_str().unwrap().to_string();
        assert!(!m.contains('\u{0}') && !m.contains('\u{1b}'));
        assert!(m.chars().count() < 1200);
    }
}
