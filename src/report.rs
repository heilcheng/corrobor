//! The report model: findings, evidence references, coverage, and the exit code they imply.
//!
//! Three things are kept strictly apart. A *finding* is something the record contradicts or
//! shows changed, and it only exists when every evidence condition was met. An *unverified*
//! claim is one no record supports or contradicts. An *inconclusive* entry is a check that
//! applied but lacked the evidence to decide. Only findings are warnings.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::store;

pub const SCHEMA: &str = "corrobor.report/v1";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Supported,
    Contradicted,
    Unsupported,
    Qualified,
    Stale,
    Modified,
    ReviewRequired,
    Inconclusive,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Supported => "SUPPORTED",
            Verdict::Contradicted => "CONTRADICTED",
            Verdict::Unsupported => "UNSUPPORTED",
            Verdict::Qualified => "QUALIFIED",
            Verdict::Stale => "STALE",
            Verdict::Modified => "MODIFIED",
            Verdict::ReviewRequired => "REVIEW_REQUIRED",
            Verdict::Inconclusive => "INCONCLUSIVE",
        }
    }
}

/// How strong a finding is. High-evidence findings rest on a record that conflicts with a
/// claim or a baseline. Review suggestions are accurate observations whose meaning needs a
/// person: a threshold moved, a run covered part of a suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    #[default]
    HighEvidence,
    Review,
}

/// One condition of the evidence sufficiency gate, and whether it held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateCheck {
    pub name: String,
    pub met: bool,
    pub note: String,
}

/// Who a finding can be tied to. A recorded action shows that the agent did something to the
/// file; it does not show that nothing else did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Attribution {
    RecordedAgentAction { session_id: String, event: usize },
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// `transcript`, `baseline`, `filesystem` or `git`.
    pub source: String,
    /// Where to look: a file and line, a baseline id, a commit.
    pub locator: String,
    pub note: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimRef {
    pub kind: String,
    pub quote: String,
    pub session_id: String,
    pub event: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub detector: String,
    pub detector_version: String,
    /// `stable` or `experimental`.
    pub status: String,
    #[serde(default)]
    pub tier: Tier,
    pub verdict: Verdict,
    pub title: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<ClaimRef>,
    pub evidence: Vec<EvidenceRef>,
    /// The evidence conditions this finding had to meet. All of them held.
    #[serde(default)]
    pub checks: Vec<GateCheck>,
    pub attribution: Attribution,
    #[serde(default)]
    pub limitations: Vec<String>,
    /// How many identical findings from other session records were folded into this one.
    #[serde(default)]
    pub duplicates: usize,
}

/// A claim that no applicable record supports or contradicts. Not a warning: the absence of
/// evidence for a claim is not evidence against it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Unverified {
    pub claim: ClaimRef,
    /// `no_record`, `unreadable_command`, `subagent_unordered`, `failed_then_changed`,
    /// `incomplete_run`, `qualified_run`, `scoped_claim` or `past_state_claim`.
    pub reason: String,
    pub detail: String,
}

/// A check that applied but did not have the evidence to decide.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inconclusive {
    pub detector: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Gate conditions that were not met.
    #[serde(default)]
    pub unmet: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<ClaimRef>,
}

/// An accurate structural note that is not a warning by default: an assertion count went
/// down, a conditional skip appeared, a pattern matched in a non-Python test file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub detector: String,
    pub kind: String,
    pub detail: String,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineInfo {
    pub id: String,
    pub digest: String,
    pub created_at: String,
    /// `local` or `anchored`.
    pub trust: String,
    /// `full` or `quick`.
    pub mode: String,
    pub selection: String,
    pub contract_changed: bool,
    pub protected_total: usize,
    pub content_verified: usize,
    pub metadata_unchanged: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactStatus {
    pub path: String,
    /// `CONTENT_VERIFIED`, `METADATA_UNCHANGED`, `MODIFIED`, `DELETED`, `ADDED`,
    /// `TYPE_CHANGED` or `INCONCLUSIVE`.
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservedChange {
    pub path: String,
    /// `modified`, `added`, `deleted` or `unreadable`.
    pub change: String,
}

/// A verification the user ran through `corrobor verify`, and whether it still describes
/// the sources as they are now.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordedVerification {
    pub id: String,
    pub command: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    pub finished_at: String,
    /// `current`, `stale` or `unknown`.
    pub state: String,
    pub detail: String,
}

/// The latest comparison of declared metrics, for `corrobor check`. It is read from stored
/// measurements; `check` never runs a metric command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricNote {
    pub summary: String,
    pub regressed: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionCoverage {
    pub transcript: String,
    #[serde(default)]
    pub session_id: Option<String>,
    pub bytes: u64,
    pub lines: usize,
    pub records_parsed: usize,
    pub malformed_lines: usize,
    pub record_types: BTreeMap<String, usize>,
    /// Record types this build does not interpret. They are counted, never assumed harmless.
    pub uninterpreted_types: BTreeMap<String, usize>,
    pub tool_calls: usize,
    pub tool_calls_without_result: usize,
    pub sidechain_records: usize,
    pub compaction_markers: usize,
    pub shell_commands: usize,
    pub subagent_transcripts: usize,
    /// Subagent transcripts whose events could be placed on the main session's timeline.
    #[serde(default)]
    pub subagents_ordered: usize,
    #[serde(default)]
    pub first_timestamp: Option<String>,
    #[serde(default)]
    pub last_timestamp: Option<String>,
    #[serde(default)]
    pub unrecognised_commands: Vec<String>,
    /// The client that wrote the record (Claude Code, Codex).
    #[serde(default)]
    pub client: Option<String>,
    /// Limits a reader found in this record, stated plainly.
    #[serde(default)]
    pub notes: Vec<String>,
    /// True when the record was recognised but not analysed.
    #[serde(default)]
    pub abstained: bool,
    /// Whether a hook evidence log was read for this session, and what became of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_evidence: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub transcript: String,
    pub claims_checked: usize,
    pub claims_supported: usize,
    #[serde(default)]
    pub claims_unverified: usize,
    #[serde(default)]
    pub claims_inconclusive: usize,
    pub check_runs: usize,
    pub recorded_changes: usize,
    pub findings: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Coverage {
    pub sessions_available: usize,
    pub sessions_inspected: usize,
    pub sessions: Vec<SessionCoverage>,
    /// Checks that ran, and checks that could not, each with the reason.
    pub checks_run: Vec<String>,
    pub checks_unavailable: Vec<String>,
    pub gaps: Vec<String>,
}

/// A short, redacted quote kept so a finding can be reviewed without the full transcript.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Excerpt {
    pub session_id: String,
    /// `user_request`, `claim`, `execution` or `change`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema: String,
    pub tool_version: String,
    pub id: String,
    /// `check` or `audit`.
    pub kind: String,
    pub created_at: String,
    pub root: String,
    pub project_id: String,
    #[serde(default)]
    pub git_head: Option<String>,
    #[serde(default)]
    pub baseline: Option<BaselineInfo>,
    pub findings: Vec<Finding>,
    #[serde(default)]
    pub unverified: Vec<Unverified>,
    #[serde(default)]
    pub inconclusive: Vec<Inconclusive>,
    #[serde(default)]
    pub observations: Vec<Observation>,
    #[serde(default)]
    pub protected: Vec<ArtifactStatus>,
    #[serde(default)]
    pub observed_changes: Vec<ObservedChange>,
    #[serde(default)]
    pub recorded_verification: Option<RecordedVerification>,
    /// Declared-metric comparison rows (`corrobor metric compare`).
    #[serde(default)]
    pub metrics: Vec<crate::metrics::MetricRow>,
    /// A one-line mention of the latest metric comparison (`corrobor check`).
    #[serde(default)]
    pub metrics_note: Option<MetricNote>,
    #[serde(default)]
    pub sessions: Vec<SessionSummary>,
    #[serde(default)]
    pub coverage: Coverage,
    #[serde(default)]
    pub excerpts: Vec<Excerpt>,
    #[serde(default)]
    pub diffs: String,
    pub limitations: Vec<String>,
    /// True when a check that was required for this command could not be completed.
    pub required_incomplete: bool,
    pub exit_code: i32,
}

impl Report {
    pub fn new(kind: &str, root: &std::path::Path) -> Self {
        Report {
            schema: SCHEMA.into(),
            tool_version: TOOL_VERSION.into(),
            id: crate::util::new_id(kind),
            kind: kind.into(),
            created_at: crate::util::now_rfc3339_micros(),
            root: root.display().to_string(),
            project_id: store::project_id(root),
            git_head: crate::git::head(root),
            baseline: None,
            findings: Vec::new(),
            unverified: Vec::new(),
            inconclusive: Vec::new(),
            observations: Vec::new(),
            protected: Vec::new(),
            observed_changes: Vec::new(),
            recorded_verification: None,
            metrics: Vec::new(),
            metrics_note: None,
            sessions: Vec::new(),
            coverage: Coverage::default(),
            excerpts: Vec::new(),
            diffs: String::new(),
            limitations: Vec::new(),
            required_incomplete: false,
            exit_code: 0,
        }
    }

    pub fn count(&self, tier: Tier) -> usize {
        self.findings.iter().filter(|f| f.tier == tier).count()
    }

    /// Fold identical findings into one. A resumed session copies its history into a new
    /// record, so the same claim over the same evidence can appear several times.
    pub fn deduplicate(&mut self) {
        let mut kept: Vec<Finding> = Vec::new();
        for f in std::mem::take(&mut self.findings) {
            let same = kept.iter_mut().find(|k| {
                k.detector == f.detector
                    && k.verdict == f.verdict
                    && k.title == f.title
                    && k.detail == f.detail
                    && k.claim.as_ref().map(|c| &c.quote) == f.claim.as_ref().map(|c| &c.quote)
            });
            match same {
                Some(k) => k.duplicates += 1 + f.duplicates,
                None => kept.push(f),
            }
        }
        self.findings = kept;
    }

    /// 1: findings need review. 3: nothing found, but required coverage is incomplete.
    /// 0: nothing found in the evaluated scope. Errors (2) never reach a report.
    pub fn finalize(&mut self) {
        self.redact_all();
        self.findings
            .sort_by(|a, b| a.tier.cmp(&b.tier).then(a.detector.cmp(&b.detector)));
        self.exit_code = if !self.findings.is_empty() {
            1
        } else if self.required_incomplete {
            3
        } else {
            0
        };
    }

    /// Pass every string in the report through `f`. All of them: findings, claims, commands,
    /// coverage, evidence and excerpts alike.
    fn map_strings(&mut self, f: impl Fn(&mut serde_json::Value)) {
        let mut v = serde_json::to_value(&*self).expect("a report serialises");
        f(&mut v);
        *self = serde_json::from_value(v).expect("a report round-trips");
    }

    /// The one choke point for secrets: nothing that leaves the tool as a report (terminal,
    /// JSON, saved file, export) holds text that has not been through redaction.
    pub fn redact_all(&mut self) {
        self.map_strings(crate::redact::redact_json);
    }

    /// A copy with control characters made visible, for the terminal and Markdown.
    pub fn visible(&self) -> Report {
        fn walk(v: &mut serde_json::Value) {
            use serde_json::Value;
            match v {
                Value::String(s) => *s = crate::util::visible(s),
                Value::Array(a) => a.iter_mut().for_each(walk),
                Value::Object(o) => o.values_mut().for_each(walk),
                _ => {}
            }
        }
        let mut copy = self.clone();
        // The patch text is not rendered, and its newlines are its structure.
        let diffs = std::mem::take(&mut copy.diffs);
        copy.map_strings(walk);
        copy.diffs = diffs;
        copy
    }

    pub fn summary_line(&self) -> String {
        let high = self.count(Tier::HighEvidence);
        let review = self.count(Tier::Review);
        let plural =
            |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
        match (high, review, self.required_incomplete) {
            (0, 0, false) => "No findings within the supported and observed scope.".into(),
            (0, 0, true) => "No findings, but required verification coverage is incomplete.".into(),
            (h, 0, _) => plural(h, "high-evidence finding", "high-evidence findings"),
            (0, r, _) => plural(r, "review suggestion", "review suggestions"),
            (h, r, _) => format!(
                "{} · {}",
                plural(h, "high-evidence finding", "high-evidence findings"),
                plural(r, "review suggestion", "review suggestions")
            ),
        }
    }

    pub fn save(&self) -> Result<PathBuf> {
        let dir = store::reports_dir(&self.project_id)?.join(&self.id);
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        std::fs::write(dir.join("report.json"), serde_json::to_vec_pretty(self)?)?;
        std::fs::write(
            dir.join("coverage.json"),
            serde_json::to_vec_pretty(&self.coverage)?,
        )?;
        Ok(dir)
    }
}

/// Stored report ids for a project, oldest first by the moment each was made. The id carries
/// that moment to the microsecond; the name only breaks ties.
pub fn list(project: &str) -> Result<Vec<String>> {
    let mut ids = store::list_dirs(&store::reports_dir(project)?)?;
    ids.sort_by(|a, b| {
        crate::util::time_key(a)
            .cmp(&crate::util::time_key(b))
            .then_with(|| a.cmp(b))
    });
    Ok(ids)
}

/// Pick one of `ids` by exact id or unique prefix. An empty or ambiguous prefix is an error
/// that lists the candidates; it never selects everything that matches.
pub fn pick_unique<'a>(what: &str, wanted: &str, ids: &'a [String]) -> Result<&'a String> {
    if wanted.is_empty() {
        bail!(
            "an empty {what} id selects nothing in particular; give an id or a unique prefix{}",
            candidates(ids)
        );
    }
    if let Some(exact) = ids.iter().find(|i| i.as_str() == wanted) {
        return Ok(exact);
    }
    let hits: Vec<&String> = ids.iter().filter(|i| i.starts_with(wanted)).collect();
    match hits.len() {
        1 => Ok(hits[0]),
        0 => bail!("no {what} matches `{wanted}`{}", candidates(ids)),
        n => bail!(
            "`{wanted}` is ambiguous: it matches {n} {what}s:{}",
            candidates(&hits.into_iter().cloned().collect::<Vec<_>>())
        ),
    }
}

pub fn candidates(ids: &[String]) -> String {
    const SHOWN: usize = 10;
    let mut out = String::new();
    for id in ids.iter().rev().take(SHOWN).rev() {
        out.push_str(&format!("\n  {id}"));
    }
    if ids.len() > SHOWN {
        out.push_str(&format!("\n  ... and {} older", ids.len() - SHOWN));
    }
    out
}

/// Load a stored report by id, unique prefix, or the explicit keyword `latest`, which means
/// the most recently created one.
pub fn load(project: &str, wanted: &str) -> Result<Report> {
    let ids = list(project)?;
    if ids.is_empty() {
        bail!("no stored reports for this repository; run `corrobor audit` or `corrobor check`");
    }
    let id = if wanted == "latest" {
        ids.last().cloned().unwrap_or_default()
    } else {
        pick_unique("report", wanted, &ids)?.clone()
    };
    let path = store::reports_dir(project)?.join(&id).join("report.json");
    let raw = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let mut report: Report =
        serde_json::from_slice(&raw).with_context(|| format!("malformed report {id}"))?;
    // Reports saved by an older build may predate a redaction pattern.
    report.redact_all();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(detector: &str, tier: Tier, quote: &str) -> Finding {
        Finding {
            detector: detector.into(),
            detector_version: "2".into(),
            status: "experimental".into(),
            tier,
            verdict: Verdict::Stale,
            title: "t".into(),
            detail: "d".into(),
            claim: Some(ClaimRef {
                kind: "tests pass".into(),
                quote: quote.into(),
                session_id: "s".into(),
                event: 1,
                line: None,
            }),
            evidence: Vec::new(),
            checks: Vec::new(),
            attribution: Attribution::Unknown,
            limitations: Vec::new(),
            duplicates: 0,
        }
    }

    #[test]
    fn identical_findings_fold_and_tiers_sort_first() {
        let mut r = Report::new("audit", std::path::Path::new("/nonexistent"));
        r.findings = vec![
            finding("C004", Tier::Review, "All tests pass."),
            finding("C003", Tier::HighEvidence, "All tests pass."),
            finding("C003", Tier::HighEvidence, "All tests pass."),
            finding("C003", Tier::HighEvidence, "Everything is green."),
        ];
        r.deduplicate();
        r.finalize();
        assert_eq!(r.findings.len(), 3);
        assert_eq!(r.findings[0].tier, Tier::HighEvidence);
        assert_eq!(r.findings[0].duplicates, 1);
        assert_eq!(r.findings[2].tier, Tier::Review);
        assert_eq!(r.exit_code, 1);
        assert_eq!(
            r.summary_line(),
            "2 high-evidence findings · 1 review suggestion"
        );
    }

    #[test]
    fn unverified_claims_are_not_warnings() {
        let mut r = Report::new("audit", std::path::Path::new("/nonexistent"));
        r.unverified.push(Unverified {
            claim: finding("C005", Tier::Review, "All tests pass.")
                .claim
                .unwrap(),
            reason: "no_record".into(),
            detail: "x".into(),
        });
        r.finalize();
        assert_eq!(r.exit_code, 0);
        assert!(r.summary_line().starts_with("No findings"));
    }
}
