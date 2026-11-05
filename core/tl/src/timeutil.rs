//! Timestamps are normalized to UTC milliseconds since the Unix epoch.

use chrono::{DateTime, SecondsFormat};
use serde_json::Value;

/// Parses PowerShell 5.1 JSON dates, e.g. "\/Date(1791651228955)\/".
pub fn ps_date_ms(v: &Value) -> Option<i64> {
    let s = v.as_str()?;
    let start = s.find("Date(")? + 5;
    let rest = &s[start..];
    let end = rest.find(|c: char| !(c.is_ascii_digit() || c == '-'))?;
    rest[..end].parse().ok()
}

pub fn rfc3339_ms(s: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(s).ok().map(|d| d.timestamp_millis())
}

/// "14 Oct 2026 13:19 UTC", for sentences people read.
pub fn human(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms).map(|d| d.format("%-d %b %Y %H:%M UTC").to_string()).unwrap_or_default()
}

pub fn iso(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms)
        .map(|d| d.to_rfc3339_opts(SecondsFormat::Secs, true))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_powershell_dates() {
        let v = Value::String("\\/Date(1791651228955)\\/".into());
        assert_eq!(ps_date_ms(&v), Some(1791651228955));
        assert_eq!(ps_date_ms(&Value::Null), None);
    }

    #[test]
    fn formats_for_people() {
        assert_eq!(human(1_791_651_228_955), "10 Oct 2026 16:53 UTC");
    }

    #[test]
    fn formats_utc() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn parses_offsets() {
        let a = rfc3339_ms("2026-10-22T10:36:44.5563820-07:00").unwrap();
        let b = rfc3339_ms("2026-10-22T17:36:44Z").unwrap();
        assert_eq!(a / 1000, b / 1000);
    }
}
