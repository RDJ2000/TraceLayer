//! Analysis settings: the pattern lists the rules use and the known-software baseline.
//!
//! Built-in defaults ship inside the program (`rules.default.json`). To change them without rebuilding, put a
//! `tracelayer.rules.json` next to the case folders (or inside the analysis folder). A list in that file replaces
//! the built-in list of the same name; `baseline` entries are added to the built-in ones.
//!
//! The baseline never hides anything. A matching finding is demoted (tagged `baseline:<label>`) and keeps its evidence.

use serde_json::Value;
use std::fs;
use std::path::Path;
use tl_schema::Severity;

const DEFAULTS: &str = include_str!("rules.default.json");
pub const CUSTOM_FILE: &str = "tracelayer.rules.json";

#[derive(Debug, Clone, PartialEq)]
pub enum BaselineAction {
    /// Severity becomes Info.
    Demote,
    /// Severity is capped at Low.
    CapLow,
}

#[derive(Debug, Clone)]
pub struct BaselineRule {
    pub label: String,
    /// Empty = any rule.
    pub rule: String,
    /// All of these (lower-case) must appear in the finding summary.
    pub contains: Vec<String>,
    pub action: BaselineAction,
    pub tag: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub writable_markers: Vec<String>,
    pub writable_exempt: Vec<String>,
    pub suspicious_cmd: Vec<String>,
    /// Places malware commonly runs from (temporary folders, downloads, the recycle bin).
    pub staging_markers: Vec<String>,
    pub ps_keywords: Vec<String>,
    pub lolbins: Vec<String>,
    pub baseline: Vec<BaselineRule>,
    /// Human-readable origin, e.g. "built-in defaults" or "built-in defaults + C:\cases\tracelayer.rules.json".
    pub source: String,
}

fn strings(v: &Value, key: &str) -> Option<Vec<String>> {
    v.get(key)?.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_ascii_lowercase())).collect())
}

fn baseline(v: &Value) -> Vec<BaselineRule> {
    let Some(list) = v.get("baseline").and_then(Value::as_array) else { return Vec::new() };
    list.iter()
        .filter_map(|e| {
            let label = e.get("label")?.as_str()?.to_string();
            let contains = strings(e, "contains")?;
            if contains.is_empty() {
                return None; // an entry that matches everything would silence the analysis
            }
            let action = match e.get("action").and_then(Value::as_str) {
                Some("demote") => BaselineAction::Demote,
                Some("cap_low") => BaselineAction::CapLow,
                _ => return None,
            };
            Some(BaselineRule {
                label,
                rule: e.get("rule").and_then(Value::as_str).unwrap_or("").to_string(),
                contains,
                action,
                tag: e.get("tag").and_then(Value::as_str).map(String::from),
                reason: e.get("reason").and_then(Value::as_str).unwrap_or("").to_string(),
            })
        })
        .collect()
}

impl Config {
    pub fn defaults() -> Config {
        let v: Value = serde_json::from_str(DEFAULTS).expect("built-in rules.default.json is valid");
        Config {
            writable_markers: strings(&v, "writable_markers").unwrap_or_default(),
            writable_exempt: strings(&v, "writable_exempt").unwrap_or_default(),
            suspicious_cmd: strings(&v, "suspicious_cmd").unwrap_or_default(),
            staging_markers: strings(&v, "staging_markers").unwrap_or_default(),
            ps_keywords: strings(&v, "ps_keywords").unwrap_or_default(),
            lolbins: strings(&v, "lolbins").unwrap_or_default(),
            baseline: baseline(&v),
            source: "built-in defaults".into(),
        }
    }

    /// Applies a custom file on top of the defaults. Returns Err with a readable reason when the file is unusable.
    pub fn with_custom(mut self, path: &Path) -> Result<Config, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let v: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| format!("{} is not valid JSON: {e}", path.display()))?;
        if let Some(x) = strings(&v, "writable_markers") { self.writable_markers = x; }
        if let Some(x) = strings(&v, "writable_exempt") { self.writable_exempt = x; }
        if let Some(x) = strings(&v, "suspicious_cmd") { self.suspicious_cmd = x; }
        if let Some(x) = strings(&v, "staging_markers") { self.staging_markers = x; }
        if let Some(x) = strings(&v, "ps_keywords") { self.ps_keywords = x; }
        if let Some(x) = strings(&v, "lolbins") { self.lolbins = x; }
        self.baseline.extend(baseline(&v));
        self.source = format!("built-in defaults + {}", path.display());
        Ok(self)
    }

    /// Loads defaults plus the first custom file found in `dirs`. A broken custom file is reported, never silently ignored.
    pub fn load(dirs: &[&Path]) -> (Config, Option<String>) {
        let base = Config::defaults();
        for d in dirs {
            let p = d.join(CUSTOM_FILE);
            if p.is_file() {
                return match base.clone().with_custom(&p) {
                    Ok(c) => (c, None),
                    Err(e) => (base, Some(format!("{e}; the built-in rules were used instead"))),
                };
            }
        }
        (base, None)
    }

    /// True for paths a normal user (or any program they run) can write to, excluding well-known benign locations.
    pub fn writable(&self, path: &str) -> bool {
        let l = path.to_ascii_lowercase().replace('/', "\\");
        self.writable_markers.iter().any(|k| l.contains(k.as_str())) && !self.writable_exempt.iter().any(|k| l.contains(k.as_str()))
    }

    /// True for paths in typical malware staging locations. Works on `\\VOLUME{...}\\USERS\\...` style Prefetch paths too.
    pub fn staging(&self, path: &str) -> bool {
        let l = path.to_ascii_lowercase().replace('/', "\\");
        self.staging_markers.iter().any(|k| l.contains(k.as_str()))
    }

    pub fn suspicious_command(&self, text: &str) -> bool {
        let l = text.to_ascii_lowercase();
        self.suspicious_cmd.iter().any(|k| l.contains(k.as_str()))
    }

    /// First baseline entry that matches a finding, if any.
    pub fn baseline_match(&self, rule: &str, summary: &str) -> Option<&BaselineRule> {
        let s = summary.to_ascii_lowercase();
        self.baseline.iter().find(|b| (b.rule.is_empty() || b.rule == rule) && b.contains.iter().all(|c| s.contains(c.as_str())))
    }
}

impl BaselineRule {
    pub fn apply(&self, sev: Severity) -> Severity {
        match self.action {
            BaselineAction::Demote => Severity::Info,
            BaselineAction::CapLow => sev.min(Severity::Low),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_parse_and_classify_paths() {
        let c = Config::defaults();
        assert!(c.writable(r"C:\WINDOWS\temp\cpuz154\cpuz154_x64.sys"));
        assert!(c.writable("C:/Users/x/AppData/Roaming/a.exe"));
        assert!(!c.writable(r"C:\Program Files\Brave\brave.exe"));
        assert!(!c.writable(r"C:\Program Files\WindowsApps\x\app.exe"));
        assert!(c.suspicious_command("powershell -EncodedCommand AAA"));
        assert!(c.staging(r"\VOLUME{01d}\USERS\RDJ\APPDATA\LOCAL\TEMP\IS-1\SETUP.TMP"));
        assert!(c.staging(r"C:\Users\x\Downloads\a.exe"));
        assert!(!c.staging(r"\VOLUME{01d}\WINDOWS\SYSTEM32\SVCHOST.EXE"));
        assert!(!c.baseline.is_empty());
    }

    #[test]
    fn baseline_demotes_but_needs_every_term() {
        let c = Config::defaults();
        let hit = c.baseline_match("autorun-entry", r#"Startup entry "Discord" in HKCU\Run launches: C:\Users\x\AppData\Local\Discord\Update.exe --processStart"#);
        assert_eq!(hit.map(|b| b.label.as_str()), Some("Discord"));
        assert_eq!(hit.unwrap().apply(Severity::Low), Severity::Info);
        assert!(c.baseline_match("autorun-entry", r"launches: C:\Users\x\AppData\Local\Discord\other.exe").is_none());
        assert!(c.baseline_match("scheduled-task", r"C:\Users\x\AppData\Local\Discord\Update.exe").is_none());
    }

    #[test]
    fn cap_low_never_raises() {
        let b = Config::defaults().baseline.into_iter().find(|b| b.label == "IObit").unwrap();
        assert_eq!(b.apply(Severity::Medium), Severity::Low);
        assert_eq!(b.apply(Severity::Info), Severity::Info);
    }

    #[test]
    fn empty_baseline_entries_are_ignored() {
        let v: Value = serde_json::from_str(r#"{"baseline":[{"label":"x","contains":[],"action":"demote"},{"label":"y","contains":["a"],"action":"explode"}]}"#).unwrap();
        assert!(baseline(&v).is_empty());
    }
}
