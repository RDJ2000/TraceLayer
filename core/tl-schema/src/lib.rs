//! Core evidence model. Every claim TraceLayer makes carries its provenance and the
//! evidence it rests on, so a reader can tell observed facts from inference and gaps.

/// How strongly the claim is supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Directly recorded by a log, artifact or live sensor.
    Observed,
    /// Derived by correlation or rule; the evidence list shows what it was derived from.
    Inferred,
    /// Evidence that should exist but does not (cleared log, logging off, collection gap).
    Missing,
}

impl Provenance {
    pub fn label(self) -> &'static str {
        match self {
            Provenance::Observed => "Observed",
            Provenance::Inferred => "Inferred",
            Provenance::Missing => "Missing",
        }
    }
}

/// Stable pointer into a case: which file, and which record within it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRef {
    pub source: String,
    pub record: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    /// A benign-looking app is behaving abnormally (injected, sideloaded, spawning shells).
    CompromisedApp,
    /// A binary that is itself the threat (new, unsigned, user-writable path).
    MaliciousBinary,
    /// Sensitive access followed by outbound transfer.
    PotentialExfiltration,
    /// Evidence that a program ran (Prefetch, Amcache, SRUM).
    Execution,
    /// A USB drive or other external device was connected.
    ExternalDevice,
    Persistence,
    DefenseEvasion,
    /// Remote or unusual account activity.
    AccountActivity,
    CollectionGap,
    /// Activity caused by the investigation itself.
    InvestigatorActivity,
}

impl FindingKind {
    pub fn label(self) -> &'static str {
        match self {
            FindingKind::CompromisedApp => "Compromised app",
            FindingKind::MaliciousBinary => "Suspicious binary",
            FindingKind::PotentialExfiltration => "Potential exfiltration",
            FindingKind::Execution => "Program execution",
            FindingKind::ExternalDevice => "External device",
            FindingKind::Persistence => "Persistence",
            FindingKind::DefenseEvasion => "Defense evasion",
            FindingKind::AccountActivity => "Account activity",
            FindingKind::CollectionGap => "Evidence gap",
            FindingKind::InvestigatorActivity => "Investigator activity",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub id: String,
    pub rule: String,
    pub kind: FindingKind,
    pub severity: Severity,
    pub provenance: Provenance,
    pub summary: String,
    pub time_utc: Option<String>,
    pub evidence: Vec<EvidenceRef>,
    pub tags: Vec<String>,
}

impl Finding {
    /// Inferred and observed findings must cite evidence; only gaps may stand alone.
    pub fn is_well_formed(&self) -> bool {
        self.provenance == Provenance::Missing || !self.evidence.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(p: Provenance, evidence: usize) -> Finding {
        Finding {
            id: "f1".into(),
            rule: "test".into(),
            kind: FindingKind::Persistence,
            severity: Severity::Medium,
            provenance: p,
            summary: "new service".into(),
            time_utc: None,
            evidence: (0..evidence)
                .map(|i| EvidenceRef { source: "data/services.json".into(), record: i.to_string() })
                .collect(),
            tags: vec![],
        }
    }

    #[test]
    fn observed_without_evidence_is_rejected() {
        assert!(!finding(Provenance::Observed, 0).is_well_formed());
        assert!(finding(Provenance::Observed, 1).is_well_formed());
    }

    #[test]
    fn gaps_may_stand_alone() {
        assert!(finding(Provenance::Missing, 0).is_well_formed());
    }

    #[test]
    fn severity_orders_low_to_high() {
        assert!(Severity::High > Severity::Medium && Severity::Low > Severity::Info);
    }
}
