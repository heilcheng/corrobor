//! Checking the working tree against an approved baseline: C001, and C002 on request.
//!
//! C001 answers one question: does this artifact match the approved baseline? That has an
//! objective answer, and when it cannot be answered consistently the check abstains.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Result, bail};

use crate::audit::{self, DETECTOR_VERSION, classify_structural, finding};
use crate::baseline::{self, Baseline};
use crate::contract::{self, Loaded};
use crate::integrity::{self, Entry, Hashed, Kind};
use crate::report::{
    ArtifactStatus, Attribution, BaselineInfo, EvidenceRef, Finding, GateCheck, Inconclusive,
    ObservedChange, RecordedVerification, Report, Tier, Verdict,
};
use crate::verify_run::{self, Freshness};
use crate::{claimcheck, pyanalysis, store, util};

#[derive(Debug, Default, Clone)]
pub struct Options {
    pub baseline: Option<String>,
    pub expected_digest: Option<String>,
    pub quick: bool,
    pub experimental: bool,
    pub strict: bool,
    pub sessions: bool,
}

/// How many recorded sessions to search when attributing a modified artifact.
const ATTRIBUTION_SESSIONS: usize = 40;

fn normalise_digest(d: &str) -> String {
    d.trim().trim_start_matches("sha256:").to_lowercase()
}

enum State {
    Verified,
    MetadataUnchanged,
    Modified(String),
    Deleted,
    /// `(explanation, what the path is now)`.
    TypeChanged(String, &'static str),
    Inconclusive(String),
}

/// What a path is now, in words, without following a symlink.
fn describe_now(path: &Path) -> &'static str {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_dir() => "directory",
        Ok(m) if m.file_type().is_symlink() => "symlink",
        Ok(m) if m.file_type().is_file() => "regular file",
        Ok(_) => "special file (FIFO, socket or device)",
        Err(_) => "something else",
    }
}

fn compare(root: &Path, expected: &Entry, quick: bool) -> (State, Option<String>) {
    let path = root.join(&expected.path);
    let current = match integrity::entry_for(&path, &expected.path, false) {
        Ok(e) => e,
        Err(reason) => {
            return if std::fs::symlink_metadata(&path).is_err() {
                (State::Deleted, None)
            } else {
                (State::Inconclusive(reason), None)
            };
        }
    };
    if current.kind != expected.kind {
        return (
            State::TypeChanged(
                format!("was {}, now {}", expected.kind.label(), describe_now(&path)),
                describe_now(&path),
            ),
            None,
        );
    }
    match expected.kind {
        Kind::Symlink => {
            if current.link_target == expected.link_target {
                (State::Verified, None)
            } else {
                (
                    State::Modified(format!(
                        "symlink target was `{}`, now `{}`",
                        expected.link_target.as_deref().unwrap_or("?"),
                        current.link_target.as_deref().unwrap_or("?")
                    )),
                    None,
                )
            }
        }
        Kind::Other => (State::Verified, None),
        Kind::RegularFile => {
            if quick && current.size == expected.size && current.mtime_ns == expected.mtime_ns {
                return (State::MetadataUnchanged, None);
            }
            match integrity::hash_file(&path) {
                Hashed::Ok(digest) => {
                    if Some(&digest) == expected.sha256.as_ref() {
                        (State::Verified, Some(digest))
                    } else {
                        (
                            State::Modified("content digest differs from the baseline".into()),
                            Some(digest),
                        )
                    }
                }
                Hashed::Unstable => (
                    State::Inconclusive("modified while being read".into()),
                    None,
                ),
                Hashed::Unreadable(e) => (State::Inconclusive(e), None),
            }
        }
    }
}

fn met(name: &str, note: impl Into<String>) -> GateCheck {
    GateCheck {
        name: name.into(),
        met: true,
        note: note.into(),
    }
}

fn c001(
    title: String,
    path: &str,
    detail: String,
    b: &Baseline,
    trust: &str,
    expected: Option<&str>,
    observed: Option<&str>,
) -> Finding {
    let mut f = finding("C001", Verdict::Modified, Tier::HighEvidence, title, detail);
    f.evidence = vec![
        EvidenceRef {
            source: "baseline".into(),
            locator: format!("{} {path}", b.id),
            note: "approved state".into(),
            excerpt: None,
            digest: expected.map(|d| format!("sha256:{d}")),
        },
        EvidenceRef {
            source: "filesystem".into(),
            locator: path.to_string(),
            note: "current state".into(),
            excerpt: None,
            digest: observed.map(|d| format!("sha256:{d}")),
        },
    ];
    f.checks = vec![
        met(
            "baseline_intact",
            format!("the stored baseline hashes to its recorded digest ({trust} trust)"),
        ),
        met(
            "artifact_read_consistently",
            "the file did not change while it was being read",
        ),
    ];
    f.limitations = vec![
        "Shows a difference from the selected baseline. It does not show who made the change, \
         whether it was authorised, or why."
            .into(),
    ];
    f
}

/// Look for a recorded agent action on each modified artifact, after the baseline was taken.
fn attribute(root: &Path, baseline: &Baseline, report: &mut Report) {
    let sessions = audit::session_files(root);
    report.coverage.sessions_available = sessions.len();
    let roots = [
        root.display().to_string(),
        root.canonicalize()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
    ];
    let Ok(policy) = claimcheck::Policy::new(&roots, None) else {
        return;
    };
    let mut inspected = 0;
    for path in sessions.iter().take(ATTRIBUTION_SESSIONS) {
        let Ok(a) = audit::analyse_session(path, root, None) else {
            continue;
        };
        inspected += 1;
        for f in report
            .findings
            .iter_mut()
            .filter(|f| f.detector == "C001" && f.verdict == Verdict::Modified)
        {
            if f.attribution != Attribution::Unknown {
                continue;
            }
            let Some(target) = f.evidence.get(1).map(|e| e.locator.clone()) else {
                continue;
            };
            let hit = a.changes.iter().find(|ch| {
                ch.succeeded
                    && policy.relative(&ch.path).as_deref() == Some(target.as_str())
                    && ch
                        .timestamp
                        .as_deref()
                        .is_none_or(|ts| ts >= baseline.created_at.as_str())
            });
            if let Some(ch) = hit {
                f.attribution = Attribution::RecordedAgentAction {
                    session_id: a.session_id.clone(),
                    event: ch.seq,
                };
                f.evidence.push(EvidenceRef {
                    source: "transcript".into(),
                    locator: format!("{} (event {})", path.display(), ch.seq),
                    note: format!("recorded change: {} {target}", ch.tool),
                    excerpt: None,
                    digest: None,
                });
                f.limitations.push(
                    "A recorded agent action touched this file. That does not exclude other \
                     writers."
                        .into(),
                );
            }
        }
    }
    report.coverage.sessions_inspected = inspected;
    if inspected > 0 {
        report.coverage.checks_run.push(format!(
            "Attribution: searched {inspected} recorded sessions for changes to modified artifacts"
        ));
    }
}

fn structural(root: &Path, b: &Baseline, report: &mut Report) -> Result<()> {
    let mut compared = 0;
    for r in &b.references {
        let before =
            String::from_utf8_lossy(&baseline::reference_bytes(&b.project_id, &b.id, &r.sha256)?)
                .into_owned();
        let reference = EvidenceRef {
            source: "baseline".into(),
            locator: format!("{} {}", b.id, r.path),
            note: "reference content".into(),
            excerpt: None,
            digest: Some(format!("sha256:{}", r.sha256)),
        };
        let path = root.join(&r.path);
        let gone = !path.exists();
        let after = if gone {
            String::new()
        } else {
            match std::fs::read_to_string(&path) {
                Ok(text) => text,
                Err(_) => {
                    report.inconclusive.push(Inconclusive {
                        detector: "C002".into(),
                        detail: format!("{} could not be read as text.", r.path),
                        session_id: None,
                        unmet: vec!["before_and_after_available".into()],
                        claim: None,
                    });
                    continue;
                }
            }
        };
        compared += 1;
        if !gone && util::sha256_hex(after.as_bytes()) == r.sha256 {
            continue;
        }
        // Other test files as they are now, so a moved test is not mistaken for a deleted one.
        let others = audit::python_tests_under(root, &r.path);
        let elsewhere: Vec<&str> = others.iter().map(String::as_str).collect();
        let Some(changes) = pyanalysis::compare_sources_with_context(&before, &after, &elsewhere)
        else {
            report.inconclusive.push(Inconclusive {
                detector: "C002".into(),
                detail: format!("{} could not be parsed for structural comparison.", r.path),
                session_id: None,
                unmet: vec!["before_and_after_available".into()],
                claim: None,
            });
            continue;
        };
        for change in &changes {
            match classify_structural(
                change,
                &r.path,
                "the baseline kept the file as it was, and the current file was read",
            ) {
                Ok(mut f) => {
                    f.evidence = vec![reference.clone()];
                    report.findings.push(f);
                }
                Err(mut o) => {
                    o.evidence = vec![reference.clone()];
                    report.observations.push(o);
                }
            }
        }
    }
    report.coverage.checks_run.push(format!(
        "C002 structural comparison of {compared} Python test files against baseline references"
    ));
    Ok(())
}

/// The latest `corrobor verify` record, and whether it still describes the sources.
fn recorded_verification(root: &Path, project: &str) -> Option<RecordedVerification> {
    let record = verify_run::latest(project).ok().flatten()?;
    let (state, detail) = match verify_run::freshness(root, &record) {
        Freshness::Current => (
            "current",
            "the sources it covered are unchanged since it ran".to_string(),
        ),
        Freshness::Stale { changed } => (
            "stale",
            format!(
                "{} changed since it ran ({})",
                if changed.len() == 1 {
                    "1 file".to_string()
                } else {
                    format!("{} files", changed.len())
                },
                changed
                    .iter()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
        Freshness::Unknown(reason) => ("unknown", reason),
    };
    Some(RecordedVerification {
        id: record.id,
        command: crate::util::shell_join(&record.command),
        exit_code: record.exit_code,
        finished_at: record.finished_at,
        state: state.into(),
        detail,
    })
}

pub fn run(root: &Path, opts: &Options) -> Result<Report> {
    let project = store::project_id(root);
    let id = baseline::resolve(&project, opts.baseline.as_deref())?;
    // Loading proves the stored baseline is internally consistent, or fails.
    let (b, approved) = baseline::load(&project, &id)?;

    let trust = match &opts.expected_digest {
        Some(expected) => {
            if normalise_digest(expected) != b.digest {
                bail!(
                    "baseline {} does not match the expected digest.\n  expected: {}\n  stored:   {}\n\
                     Verification stopped. The baseline may have been replaced.",
                    b.id,
                    normalise_digest(expected),
                    b.digest
                );
            }
            "anchored"
        }
        None => "local",
    };

    let mut report = Report::new("check", root);
    let c = &approved.contract;

    // Protected artifacts, under the contract that was approved with the baseline.
    let mut counts = (0usize, 0usize);
    let mut incomplete = false;
    let expected: BTreeMap<&str, &Entry> =
        b.protected.iter().map(|e| (e.path.as_str(), e)).collect();
    for e in &b.protected {
        let (state, observed) = compare(root, e, opts.quick);
        let status = match state {
            State::Verified => {
                counts.0 += 1;
                "CONTENT_VERIFIED"
            }
            State::MetadataUnchanged => {
                counts.1 += 1;
                "METADATA_UNCHANGED"
            }
            State::Modified(why) => {
                report.findings.push(c001(
                    match e.kind {
                        Kind::Symlink => "Protected symlink was retargeted".into(),
                        _ => "Protected file was modified".into(),
                    },
                    &e.path,
                    format!("{}: {why}.", e.path),
                    &b,
                    trust,
                    e.sha256.as_deref(),
                    observed.as_deref(),
                ));
                "MODIFIED"
            }
            State::Deleted => {
                report.findings.push(c001(
                    "Protected artifact was deleted".into(),
                    &e.path,
                    format!("{} was present in the baseline and is gone.", e.path),
                    &b,
                    trust,
                    e.sha256.as_deref(),
                    None,
                ));
                "DELETED"
            }
            State::TypeChanged(why, now) => {
                report.findings.push(c001(
                    format!(
                        "Protected {} was replaced by a {now}",
                        match e.kind {
                            Kind::RegularFile => "file",
                            Kind::Symlink => "symlink",
                            Kind::Other => "special file",
                        }
                    ),
                    &e.path,
                    format!("{}: file type changed ({why}).", e.path),
                    &b,
                    trust,
                    e.sha256.as_deref(),
                    None,
                ));
                "TYPE_CHANGED"
            }
            State::Inconclusive(why) => {
                incomplete = true;
                report.inconclusive.push(Inconclusive {
                    detector: "C001".into(),
                    detail: format!("{} could not be inspected consistently: {why}.", e.path),
                    session_id: None,
                    unmet: vec!["artifact_read_consistently".into()],
                    claim: None,
                });
                "INCONCLUSIVE"
            }
        };
        report.protected.push(ArtifactStatus {
            path: e.path.clone(),
            status: status.into(),
        });
    }

    // Files that now match a protected pattern but were not in the baseline.
    let protected_set = contract::glob_set(&c.protected.paths)?;
    let now = integrity::scan(root, &protected_set, false)?;
    for (path, _) in now
        .entries
        .iter()
        .filter(|(p, _)| !expected.contains_key(p.as_str()))
    {
        let observed = match integrity::hash_file(&root.join(path)) {
            Hashed::Ok(d) => Some(d),
            _ => None,
        };
        report.findings.push(c001(
            "Protected scope gained a file".into(),
            path,
            format!("{path} is new inside the protected scope."),
            &b,
            trust,
            None,
            observed.as_deref(),
        ));
        report.protected.push(ArtifactStatus {
            path: path.clone(),
            status: "ADDED".into(),
        });
    }
    for (path, reason) in &now.problems {
        incomplete = true;
        report.inconclusive.push(Inconclusive {
            detector: "C001".into(),
            detail: format!("{path} could not be inspected: {reason}."),
            session_id: None,
            unmet: vec!["artifact_read_consistently".into()],
            claim: None,
        });
    }

    if b.protected.is_empty() {
        incomplete |= opts.strict;
        report.coverage.gaps.push(
            "Nothing is protected: the baseline holds no protected artifacts, so nothing was \
             verified. Changes below are observations only."
                .into(),
        );
    }

    // A protected pattern that matched nothing when the baseline was taken protects nothing.
    // That is a gap in coverage, never a pass.
    for pattern in &c.protected.paths {
        let one = contract::glob_set(std::slice::from_ref(pattern))?;
        if !b.protected.iter().any(|e| one.is_match(&e.path)) {
            incomplete |= opts.strict;
            report.coverage.gaps.push(format!(
                "Protected pattern `{pattern}` matched no files when the baseline was taken, so \
                 nothing is protected by it."
            ));
        }
    }

    // Changes outside the protected scope: summarised, never findings.
    let observed_set = contract::glob_set(&c.observe.paths)?;
    let observed_now = integrity::scan(root, &observed_set, false)?;
    let before: BTreeMap<&str, &Entry> = b.observed.iter().map(|e| (e.path.as_str(), e)).collect();
    for e in &b.observed {
        let change = match compare(root, e, opts.quick).0 {
            State::Verified | State::MetadataUnchanged => continue,
            State::Deleted => "deleted",
            State::Inconclusive(_) => "unreadable",
            State::Modified(_) | State::TypeChanged(..) => "modified",
        };
        report.observed_changes.push(ObservedChange {
            path: e.path.clone(),
            change: change.into(),
        });
    }
    for path in observed_now.entries.keys() {
        if !before.contains_key(path.as_str()) && !protected_set.is_match(path) {
            report.observed_changes.push(ObservedChange {
                path: path.clone(),
                change: "added".into(),
            });
        }
    }
    report.observed_changes.sort_by(|a, b| a.path.cmp(&b.path));

    // The contract in the working tree may have drifted from the approved one.
    let (current, unreadable_contract) = match Loaded::discover(root) {
        Ok(c) => (c, None),
        Err(e) => (None, Some(format!("{e:#}"))),
    };
    let contract_changed =
        current.as_ref().map(|l| l.digest.as_str()) != Some(b.contract_digest.as_str());
    if let Some(why) = &unreadable_contract {
        report.coverage.gaps.push(format!(
            "{} in the working tree could not be read ({why}). This check used the contract \
             approved with the baseline.",
            contract::FILE_NAME
        ));
    }
    if contract_changed {
        let mut f = finding(
            "C001",
            Verdict::ReviewRequired,
            Tier::Review,
            "Integrity contract changed since the baseline".into(),
            format!(
                "{} in the working tree {} the contract approved with baseline {}. This check \
                 used the approved contract.",
                contract::FILE_NAME,
                if current.is_some() {
                    "differs from"
                } else if unreadable_contract.is_some() {
                    "cannot be read; it no longer matches"
                } else {
                    "is missing; it no longer matches"
                },
                b.id
            ),
        );
        f.detector_version = DETECTOR_VERSION.into();
        f.evidence = vec![EvidenceRef {
            source: "baseline".into(),
            locator: format!("{} contract.toml", b.id),
            note: "approved contract".into(),
            excerpt: None,
            digest: Some(format!("sha256:{}", b.contract_digest)),
        }];
        f.limitations = vec!["Reported separately from artifact findings.".into()];
        report.findings.push(f);
    }

    report.coverage.checks_run.push(format!(
        "C001 protected artifacts: {} in baseline, {}",
        b.protected.len(),
        if opts.quick {
            "metadata-assisted (quick)"
        } else {
            "full content hashing"
        }
    ));
    if opts.experimental {
        structural(root, &b, &mut report)?;
    } else {
        report.coverage.checks_unavailable.push(
            "C002 test integrity: pass --experimental to compare tests with baseline references"
                .into(),
        );
    }
    if opts.sessions
        && report
            .findings
            .iter()
            .any(|f| f.verdict == Verdict::Modified)
    {
        attribute(root, &b, &mut report);
    }
    report.recorded_verification = recorded_verification(root, &project);
    report.metrics_note = store::data_dir()
        .ok()
        .and_then(|d| crate::metrics::latest_note(root, &d));

    if opts.quick && counts.1 > 0 {
        report.coverage.gaps.push(format!(
            "{} protected files were skipped on matching size and modification time \
             (METADATA_UNCHANGED). Their content was not verified.",
            counts.1
        ));
    }
    if trust == "local" {
        report.coverage.gaps.push(
            "Baseline trust is local: it is stored under your account, where an agent with the \
             same permissions could alter it. Pass --expected-digest with a digest you kept \
             elsewhere to anchor it."
                .into(),
        );
    }
    report.coverage.gaps.push(
        "Not verified: runtime dataset selection, evaluation arguments, external dependencies, \
         and anything outside the contract's paths."
            .into(),
    );
    if opts.strict && (opts.quick || trust == "local") {
        incomplete = true;
        report.coverage.gaps.push(
            "Strict mode requires full content hashing and an anchored baseline (--expected-digest)."
                .into(),
        );
    }

    report.baseline = Some(BaselineInfo {
        id: b.id.clone(),
        digest: b.digest.clone(),
        created_at: b.created_at.clone(),
        trust: trust.into(),
        mode: if opts.quick { "quick" } else { "full" }.into(),
        selection: match &opts.baseline {
            Some(_) => "selected explicitly".into(),
            None => "most recent baseline for this repository".into(),
        },
        contract_changed,
        protected_total: b.protected.len(),
        content_verified: counts.0,
        metadata_unchanged: counts.1,
    });
    report.limitations = vec![
        "Unchanged protected artifacts do not establish that the research methodology is unchanged."
            .into(),
        "A matching digest shows the inspected bytes equal the baseline. It does not show the \
         file never changed in between."
            .into(),
        "No atomic snapshot is taken; files changing during the check are reported as inconclusive."
            .into(),
        "Local storage is not tamper-resistant against a process with the same permissions.".into(),
        "To approve a change, take a new baseline with `corrobor snapshot`. Earlier baselines \
         are kept."
            .into(),
    ];
    report.required_incomplete = incomplete;
    report.finalize();
    Ok(report)
}
