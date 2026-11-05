//! Registry hives (`<case>/raw/SYSTEM.hiv`, `SOFTWARE.hiv`, `HKCU_current_user.hiv`) through `notatin` (vetted:
//! docs/VETTING-parsers.md; checked against the live registry). Only the subtrees below are walked.
//!
//! * USB storage history      SYSTEM    `ControlSet001\Enum\USBSTOR`   (first install, last connect, last removal)
//! * BAM (last run per program) SYSTEM  `ControlSet001\Services\bam\State\UserSettings`
//! * Network profiles         SOFTWARE  `Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles`
//! * UserAssist (launches)    HKCU      `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist`
//! * Time zone                SYSTEM    `ControlSet001\Control\TimeZoneInformation`
//!
//! What a hive entry proves is limited, and the findings built from it say so: BAM and UserAssist show that a program was
//! launched and when, not what it did; a USB entry shows a device was connected, not which files moved.

use super::{filetime_ms, guarded, Parsed};
use crate::case::Case;
use crate::config::Config;
use notatin::cell_key_node::CellKeyNode;
use notatin::cell_value::CellValue;
use notatin::filter::FilterBuilder;
use notatin::parser::{Parser, ParserIterator};
use notatin::parser_builder::ParserBuilder;
use std::collections::HashMap;
use std::path::Path;

const MAX_FILE_BYTES: u64 = 512 << 20;
const MAX_ENTRIES: usize = 20_000;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct UsbDevice {
    /// Friendly name when Windows has one, e.g. "SanDisk Ultra USB Device".
    pub name: String,
    /// Vendor and product from the device class key, e.g. "SanDisk Ultra".
    pub model: String,
    pub serial: String,
    pub first_install_ms: Option<i64>,
    pub last_arrival_ms: Option<i64>,
    pub last_removal_ms: Option<i64>,
    /// Key path under the hive root; used as the citation.
    pub record: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BamEntry {
    pub sid: String,
    /// Path with the `\Device\HarddiskVolumeN` prefix removed (the drive letter is not recorded).
    pub path: String,
    pub last_run_ms: i64,
    pub record: String,
    pub staging: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NetProfile {
    pub name: String,
    /// "wireless", "wired", "VPN", "mobile broadband" or "network".
    pub kind: &'static str,
    /// As stored: the computer's local time, not UTC.
    pub created: Option<String>,
    pub last_connected: Option<String>,
    pub record: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UserAssistEntry {
    /// Decoded name with known-folder GUIDs expanded, e.g. `\Users\*\Downloads\setup.exe`.
    pub name: String,
    pub run_count: u32,
    pub focus_count: u32,
    pub focus_ms: u32,
    pub last_run_ms: Option<i64>,
    pub record: String,
    pub staging: bool,
}

#[derive(Debug, Clone, Default)]
pub struct HiveFacts {
    pub usb: Vec<UsbDevice>,
    pub bam: Vec<BamEntry>,
    pub wifi: Vec<NetProfile>,
    pub userassist: Vec<UserAssistEntry>,
    /// Windows time zone key name, e.g. "Pacific Standard Time".
    pub timezone: Option<String>,
}

impl HiveFacts {
    pub fn is_empty(&self) -> bool {
        self.usb.is_empty() && self.bam.is_empty() && self.wifi.is_empty() && self.userassist.is_empty() && self.timezone.is_none()
    }
}

pub fn read_all(case: &Case, cfg: &Config, out: &mut Parsed) {
    let mut facts = HiveFacts::default();
    let mut read_any = false;
    for (file, kind) in [("SYSTEM.hiv", Hive::System), ("SOFTWARE.hiv", Hive::Software), ("HKCU_current_user.hiv", Hive::User)] {
        let Some(path) = case.raw_file(file) else { continue };
        match guarded(move || read_one(&path, kind)) {
            Ok(part) => {
                read_any = true;
                facts.usb.extend(part.usb);
                facts.bam.extend(part.bam);
                facts.wifi.extend(part.wifi);
                facts.userassist.extend(part.userassist);
                facts.timezone = facts.timezone.or(part.timezone);
            }
            Err(e) => out.problems.push(format!("Registry hive {file} could not be read ({e}), so its artifacts are not part of these findings.")),
        }
    }
    if !read_any {
        return;
    }
    for b in facts.bam.iter_mut() {
        b.staging = cfg.staging(&b.path);
    }
    for u in facts.userassist.iter_mut() {
        u.staging = cfg.staging(&u.name);
    }
    out.notes.push(format!(
        "Read registry hives: {} USB storage devices, {} program-launch records (BAM {}, UserAssist {}), {} network profiles{}.",
        facts.usb.len(),
        facts.bam.len() + facts.userassist.len(),
        facts.bam.len(),
        facts.userassist.len(),
        facts.wifi.len(),
        facts.timezone.as_ref().map(|t| format!("; the computer's time zone setting is {t}")).unwrap_or_default()
    ));
    out.problems.push("Registry hives are read only for USB storage history, BAM and UserAssist program launches and network profiles. Other registry evidence (ShellBags, recent documents, per-user settings, services configuration) is not analyzed. Network profile times are the computer's local time as stored, not UTC.".into());
    out.hives = facts;
}

#[derive(Clone, Copy)]
enum Hive {
    System,
    Software,
    User,
}

fn read_one(path: &Path, kind: Hive) -> Result<HiveFacts, String> {
    let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
    if size > MAX_FILE_BYTES {
        return Err(format!("file is {} MB, over the limit", size >> 20));
    }
    let mut parser = ParserBuilder::from_path(path.to_path_buf()).recover_deleted(false).build().map_err(|e| format!("{e:?}"))?;
    let mut f = HiveFacts::default();
    match kind {
        Hive::System => {
            if let Ok(Some(k)) = parser.get_key("ControlSet001\\Control\\TimeZoneInformation", false) {
                f.timezone = k.get_value("TimeZoneKeyName").map(|v| v.get_content().0.to_string()).filter(|s| !s.is_empty());
            }
            f.usb = read_usb(&parser)?;
            f.bam = read_bam(&parser)?;
        }
        Hive::Software => f.wifi = read_wifi(&parser)?,
        Hive::User => f.userassist = read_userassist(&parser)?,
    }
    Ok(f)
}

/// Visits every key under `path` (relative to the hive root).
fn walk(parser: &Parser, path: &str, mut visit: impl FnMut(CellKeyNode)) -> Result<(), String> {
    let filter = FilterBuilder::new().add_key_path(path).return_child_keys(true).build().map_err(|e| format!("{e:?}"))?;
    let mut it = ParserIterator::new(parser);
    it.with_filter(filter);
    for k in it {
        visit(k);
    }
    Ok(())
}

fn values(k: &CellKeyNode) -> Vec<(String, CellValue)> {
    k.value_iter().map(|v| (v.get_pretty_name(), v.get_content().0)).collect()
}

fn parts(path: &str) -> Vec<&str> {
    path.split('\\').filter(|p| !p.is_empty()).collect()
}

fn rel(path: &str) -> String {
    let p = parts(path);
    if p.first().map(|f| f.eq_ignore_ascii_case("ROOT")).unwrap_or(false) { p[1..].join("\\") } else { p.join("\\") }
}

// ---------------------------------------------------------------- USB

#[derive(Debug, PartialEq)]
pub enum UsbKey {
    /// `USBSTOR\<class>\<instance>`
    Instance { class: String, instance: String },
    /// `USBSTOR\<class>\<instance>\Properties\{83da6326-...}\00NN`
    Time { class: String, instance: String, id: String },
    Other,
}

pub fn usb_key(path: &str) -> UsbKey {
    let p = parts(path);
    let Some(i) = p.iter().position(|s| s.eq_ignore_ascii_case("USBSTOR")) else { return UsbKey::Other };
    let rest = &p[i + 1..];
    match rest.len() {
        2 => UsbKey::Instance { class: rest[0].to_string(), instance: rest[1].to_string() },
        5 if rest[2].eq_ignore_ascii_case("Properties") && rest[3].eq_ignore_ascii_case("{83da6326-97a6-4088-9453-a1923f573b29}") => {
            UsbKey::Time { class: rest[0].to_string(), instance: rest[1].to_string(), id: rest[4].to_string() }
        }
        _ => UsbKey::Other,
    }
}

/// "Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00" -> "SanDisk Ultra"
pub fn model_from_class(class: &str) -> String {
    let get = |tag: &str| class.split('&').find_map(|s| s.strip_prefix(tag)).unwrap_or("").replace('_', " ");
    let m = format!("{} {}", get("Ven_"), get("Prod_")).trim().to_string();
    if m.is_empty() { class.to_string() } else { m }
}

fn read_usb(parser: &Parser) -> Result<Vec<UsbDevice>, String> {
    let mut devices: HashMap<String, UsbDevice> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    walk(parser, "ControlSet001\\Enum\\USBSTOR", |k| match usb_key(&k.path) {
        UsbKey::Instance { class, instance } => {
            let v: HashMap<String, CellValue> = values(&k).into_iter().map(|(n, c)| (n.to_ascii_lowercase(), c)).collect();
            let text = |n: &str| v.get(n).map(|c| c.to_string()).unwrap_or_default();
            let desc = text("devicedesc");
            let name = [text("friendlyname"), desc.rsplit(';').next().unwrap_or("").to_string()].into_iter().find(|s| !s.trim().is_empty()).unwrap_or_else(|| model_from_class(&class));
            let key = format!("{class}\\{instance}");
            order.push(key.clone());
            devices.insert(
                key,
                UsbDevice { name, model: model_from_class(&class), serial: instance.trim_end_matches("&0").to_string(), record: rel(&k.path), ..Default::default() },
            );
        }
        UsbKey::Time { class, instance, id } => {
            let ft = values(&k).into_iter().find_map(|(_, c)| if let CellValue::U64(n) = c { filetime_ms(n as i64) } else { None });
            if let Some(d) = devices.get_mut(&format!("{class}\\{instance}")) {
                match id.as_str() {
                    "0064" | "0065" => d.first_install_ms = d.first_install_ms.or(ft),
                    "0066" => d.last_arrival_ms = ft,
                    "0067" => d.last_removal_ms = ft,
                    _ => {}
                }
            }
        }
        UsbKey::Other => {}
    })?;
    Ok(order.into_iter().filter_map(|k| devices.remove(&k)).take(MAX_ENTRIES).collect())
}

// ---------------------------------------------------------------- BAM

/// `\Device\HarddiskVolume3\Windows\System32\cmd.exe` -> `\Windows\System32\cmd.exe`
pub fn bam_path(device_path: &str) -> String {
    const PREFIX: &str = "\\device\\harddiskvolume";
    let lower = device_path.to_ascii_lowercase();
    if lower.starts_with(PREFIX) {
        let rest = &device_path[PREFIX.len()..];
        let digits = rest.chars().take_while(|c| c.is_ascii_digit()).count();
        return rest[digits..].to_string();
    }
    device_path.to_string()
}

fn read_bam(parser: &Parser) -> Result<Vec<BamEntry>, String> {
    let mut out = Vec::new();
    walk(parser, "ControlSet001\\Services\\bam\\State\\UserSettings", |k| {
        let p = parts(&k.path);
        let (Some(sid), Some(parent)) = (p.last(), p.len().checked_sub(2).and_then(|i| p.get(i))) else { return };
        if !parent.eq_ignore_ascii_case("UserSettings") || !sid.starts_with("S-1-") {
            return;
        }
        for (name, content) in values(&k) {
            if !name.to_ascii_lowercase().starts_with("\\device\\") {
                continue;
            }
            let CellValue::Binary(b) = content else { continue };
            let Some(ft) = b.get(0..8).map(|s| i64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])) else { continue };
            if let Some(ms) = filetime_ms(ft) {
                out.push(BamEntry { sid: sid.to_string(), path: bam_path(&name), last_run_ms: ms, record: format!("{} :: {}", rel(&k.path), name), staging: false });
            }
        }
    })?;
    out.truncate(MAX_ENTRIES);
    Ok(out)
}

// ---------------------------------------------------------------- network profiles

/// 16-byte SYSTEMTIME -> "2026-10-14 02:18:38" (no zone: the registry stores the computer's local time).
pub fn systemtime_text(b: &[u8]) -> Option<String> {
    if b.len() < 16 {
        return None;
    }
    let w = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
    let (y, mo, d, h, mi, s) = (w(0), w(2), w(6), w(8), w(10), w(12));
    if !(1990..=2200).contains(&y) || mo == 0 || mo > 12 || d == 0 || d > 31 || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    Some(format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}"))
}

pub fn net_kind(name_type: u32) -> &'static str {
    match name_type {
        71 => "wireless",
        6 => "wired",
        23 => "VPN",
        243 => "mobile broadband",
        _ => "network",
    }
}

fn read_wifi(parser: &Parser) -> Result<Vec<NetProfile>, String> {
    let mut out = Vec::new();
    walk(parser, "Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles", |k| {
        let p = parts(&k.path);
        if p.len() < 2 || !p[p.len() - 2].eq_ignore_ascii_case("Profiles") {
            return;
        }
        let v: HashMap<String, CellValue> = values(&k).into_iter().map(|(n, c)| (n.to_ascii_lowercase(), c)).collect();
        let name = v.get("profilename").map(|c| c.to_string()).unwrap_or_default();
        if name.is_empty() {
            return;
        }
        let time = |n: &str| match v.get(n) {
            Some(CellValue::Binary(b)) => systemtime_text(b),
            _ => None,
        };
        let name_type = match v.get("nametype") {
            Some(CellValue::U32(n)) => *n,
            _ => 0,
        };
        out.push(NetProfile { name, kind: net_kind(name_type), created: time("datecreated"), last_connected: time("datelastconnected"), record: rel(&k.path) });
    })?;
    Ok(out)
}

// ---------------------------------------------------------------- UserAssist

pub fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            other => other,
        })
        .collect()
}

/// `{GUID}\rest` -> a readable folder (known folders used in UserAssist names); other names are returned unchanged.
pub fn expand_known_folder(name: &str) -> String {
    const FOLDERS: [(&str, &str); 13] = [
        ("1AC14E77-02E7-4E5D-B744-2EB1AE5198B7", "\\Windows\\System32"),
        ("D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27", "\\Windows\\SysWOW64"),
        ("F38BF404-1D43-42F2-9305-67DE0B28FC23", "\\Windows"),
        ("6D809377-6AF0-444B-8957-A3773F02200E", "\\Program Files"),
        ("905E63B6-C1BF-494E-B29C-65B732D3D21A", "\\Program Files"),
        ("7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E", "\\Program Files (x86)"),
        ("F1B32785-6FBA-4FCF-9D55-7B8E7F157091", "\\Users\\*\\AppData\\Local"),
        ("3EB685DB-65F9-4CF6-A03A-E3EF65729F3D", "\\Users\\*\\AppData\\Roaming"),
        ("374DE290-123F-4565-9164-39C4925E467B", "\\Users\\*\\Downloads"),
        ("B4BFCC3A-DB2C-424C-B029-7FE99A87C641", "\\Users\\*\\Desktop"),
        ("FDD39AD0-238F-46AF-ADB4-6C85480369C7", "\\Users\\*\\Documents"),
        ("5E6C858F-0E22-4760-9AFE-EA3317B67173", "\\Users\\*"),
        ("62AB5D82-FDC1-4DC3-A9DD-070D1D495D97", "\\ProgramData"),
    ];
    let Some(rest) = name.strip_prefix('{') else { return name.to_string() };
    let Some((guid, tail)) = rest.split_once('}') else { return name.to_string() };
    match FOLDERS.iter().find(|(g, _)| g.eq_ignore_ascii_case(guid)) {
        Some((_, folder)) => format!("{folder}{tail}"),
        None => name.to_string(),
    }
}

/// Windows 7 and later UserAssist value: run count at 4, focus count at 8, focus time (ms) at 12, last run FILETIME at 60.
pub fn userassist_parse(d: &[u8]) -> Option<(u32, u32, u32, Option<i64>)> {
    if d.len() < 68 {
        return None;
    }
    let u32_at = |o: usize| u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]);
    let ft = i64::from_le_bytes([d[60], d[61], d[62], d[63], d[64], d[65], d[66], d[67]]);
    Some((u32_at(4), u32_at(8), u32_at(12), filetime_ms(ft)))
}

fn read_userassist(parser: &Parser) -> Result<Vec<UserAssistEntry>, String> {
    let mut out = Vec::new();
    walk(parser, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist", |k| {
        let p = parts(&k.path);
        if !p.last().map(|l| l.eq_ignore_ascii_case("Count")).unwrap_or(false) {
            return;
        }
        for (raw, content) in values(&k) {
            let name = rot13(&raw);
            if name.starts_with("UEME_") {
                continue;
            }
            let CellValue::Binary(b) = content else { continue };
            let Some((run_count, focus_count, focus_ms, last)) = userassist_parse(&b) else { continue };
            if run_count == 0 && last.is_none() {
                continue; // listed but never launched
            }
            let name = expand_known_folder(&name);
            out.push(UserAssistEntry { record: format!("{} :: {}", rel(&k.path), name), name, run_count, focus_count, focus_ms, last_run_ms: last, staging: false });
        }
    })?;
    out.truncate(MAX_ENTRIES);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rot13_decodes_userassist_names() {
        assert_eq!(rot13("HRZR_PGYFRFFVBA"), "UEME_CTLSESSION");
        assert_eq!(rot13("Zvpebfbsg.JvaqbjfPnyphyngbe_8jrxlo3q8oojr!Ncc"), "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App");
        assert_eq!(rot13(&rot13("C:\\Users\\x")), "C:\\Users\\x");
    }

    #[test]
    fn known_folder_guids_become_readable_paths_that_the_staging_check_understands() {
        let cfg = Config::defaults();
        let dl = expand_known_folder("{374DE290-123F-4565-9164-39C4925E467B}\\setup.exe");
        assert_eq!(dl, "\\Users\\*\\Downloads\\setup.exe");
        assert!(cfg.staging(&dl));
        let tmp = expand_known_folder("{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}\\Temp\\x.exe");
        assert!(cfg.staging(&tmp));
        let sys = expand_known_folder("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\cmd.exe");
        assert_eq!(sys, "\\Windows\\System32\\cmd.exe");
        assert!(!cfg.staging(&sys));
        // unknown guids and ordinary names are left alone
        assert_eq!(expand_known_folder("{00000000-0000-0000-0000-000000000000}\\a.exe"), "{00000000-0000-0000-0000-000000000000}\\a.exe");
        assert_eq!(expand_known_folder("Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"), "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App");
    }

    #[test]
    fn userassist_values_use_the_documented_offsets() {
        let mut d = vec![0u8; 72];
        d[4..8].copy_from_slice(&5u32.to_le_bytes());
        d[8..12].copy_from_slice(&3u32.to_le_bytes());
        d[12..16].copy_from_slice(&90_000u32.to_le_bytes());
        d[60..68].copy_from_slice(&134_361_255_780_000_000i64.to_le_bytes());
        assert_eq!(userassist_parse(&d), Some((5, 3, 90_000, Some(1_791_651_978_000))));
        // never launched: zero counts and no time
        assert_eq!(userassist_parse(&vec![0u8; 72]), Some((0, 0, 0, None)));
        assert_eq!(userassist_parse(&[1, 2, 3]), None, "too short is rejected, not read out of bounds");
    }

    #[test]
    fn system_time_values_are_validated() {
        // bytes copied from a real NetworkList profile: 2026-10-14 02:18:38
        assert_eq!(systemtime_text(&[234, 7, 10, 0, 3, 0, 14, 0, 2, 0, 18, 0, 38, 0, 143, 1]).as_deref(), Some("2026-10-14 02:18:38"));
        assert_eq!(systemtime_text(&[0; 16]), None);
        assert_eq!(systemtime_text(&[1, 2]), None);
        assert_eq!((net_kind(71), net_kind(6), net_kind(23), net_kind(1)), ("wireless", "wired", "VPN", "network"));
    }

    #[test]
    fn bam_device_paths_lose_the_volume_prefix() {
        assert_eq!(bam_path("\\Device\\HarddiskVolume3\\Windows\\System32\\winlogon.exe"), "\\Windows\\System32\\winlogon.exe");
        assert_eq!(bam_path("\\Device\\HarddiskVolume12\\Users\\x\\Downloads\\a.exe"), "\\Users\\x\\Downloads\\a.exe");
        assert_eq!(bam_path("C:\\already\\plain.exe"), "C:\\already\\plain.exe");
        assert!(Config::defaults().staging(&bam_path("\\Device\\HarddiskVolume3\\Users\\x\\Downloads\\a.exe")));
    }

    #[test]
    fn usb_keys_are_classified_and_models_named() {
        let inst = r"\ROOT\ControlSet001\Enum\USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C530001011006110371&0";
        assert_eq!(usb_key(inst), UsbKey::Instance { class: "Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00".into(), instance: "4C530001011006110371&0".into() });
        let t = format!("{inst}\\Properties\\{{83da6326-97a6-4088-9453-a1923f573b29}}\\0066");
        assert!(matches!(usb_key(&t), UsbKey::Time { id, .. } if id == "0066"));
        assert_eq!(usb_key(&format!("{inst}\\Device Parameters")), UsbKey::Other);
        assert_eq!(usb_key(r"\ROOT\ControlSet001\Enum\USBSTOR"), UsbKey::Other);
        assert_eq!(usb_key(r"\ROOT\ControlSet001\Enum\ACPI\ACPI0003\2&daba3ff&0"), UsbKey::Other);
        assert_eq!(model_from_class("Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00"), "SanDisk Ultra");
        assert_eq!(model_from_class("Weird"), "Weird");
        assert_eq!(rel(inst), r"ControlSet001\Enum\USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\4C530001011006110371&0");
    }

    #[test]
    fn a_corrupt_or_missing_hive_is_an_error_not_a_crash() {
        let dir = std::env::temp_dir().join(format!("tl_hive_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("SYSTEM.hiv");
        std::fs::write(&p, b"regf this is not a hive").unwrap();
        assert!(guarded(|| read_one(&p, Hive::System)).is_err());
        assert!(guarded(|| read_one(&dir.join("missing.hiv"), Hive::User)).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
