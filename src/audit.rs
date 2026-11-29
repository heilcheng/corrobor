//! Auditing recorded sessions: C002 to C005, with coverage and evidence references.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use regex::Regex;

use crate::backcheck::evidence::Ledger;
use crate::backcheck::transcript::{AssistantText, Transcript};
use crate::backcheck::{claims, session, tamper};
use crate::changes::RecordedChange;
use crate::claimcheck::{self, Candidate, Outcome_, Policy};
use crate::contract::Loaded;
use crate::report::{
    Attribution, ClaimRef, EvidenceRef, Excerpt, Finding, GateCheck, Inconclusive, Observation,
    Report, SessionCoverage, SessionSummary, Tier, Unverified, Verdict,
};
use crate::timeline::{Edit, Timeline};
use crate::{coverage, git, pyanalysis, redact, util};

pub const DETECTOR_VERSION: &str = "1";
const MAX_EXCERPTS_PER_SESSION: usize = 60;

#[derive(Debug, Default, Clone)]
pub struct Options {
    pub last: Option<usize>,
    pub session: Option<String>,
    pub transcripts: Vec<PathBuf>,
    pub suite_config: Option<PathBuf>,
    pub since: Option<String>,
    /// Where the command was started, when that differs from the repository root.
    pub cwd: Option<PathBuf>,
    /// Treat claims that could not be evaluated as incomplete coverage (exit 3).
    pub strict: bool,
    /// A hook evidence log to read, instead of looking for one in the data directory.
    pub evidence: Option<PathBuf>,
}

/// Everything learned from one session record.
pub struct SessionAnalysis {
    pub session_id: String,
    pub findings: Vec<Finding>,
    pub unverified: Vec<Unverified>,
    pub inconclusive: Vec<Inconclusive>,
    pub observations: Vec<Observation>,
    pub summary: SessionSummary,
    pub coverage: SessionCoverage,
    pub excerpts: Vec<Excerpt>,
    /// Changes recorded in the main session, for attributing modified artifacts.
    pub changes: Vec<RecordedChange>,
    pub diffs: String,
}

pub fn finding(
    detector: &str,
    verdict: Verdict,
    tier: Tier,
    title: String,
    detail: String,
) -> Finding {
    Finding {
        detector: detector.into(),
        detector_version: DETECTOR_VERSION.into(),
        status: if detector == "C001" {
            "stable"
        } else {
            "experimental"
        }
        .into(),
        tier,
        verdict,
        title,
        detail,
        claim: None,
        evidence: Vec::new(),
        checks: Vec::new(),
        attribution: Attribution::Unknown,
        limitations: Vec::new(),
        duplicates: 0,
    }
}

fn gate(name: &str, note: impl Into<String>) -> GateCheck {
    GateCheck {
        name: name.into(),
        met: true,
        note: note.into(),
    }
}

/// A subagent hands its final report to its parent through a tool call, not as prose. That
/// report is the statement the parent, or the user, goes on to rely on, so it is read as one.
fn adopt_handback(transcript: &mut Transcript) {
    let before = transcript.assistant_texts.len();
    for call in &transcript.tool_calls {
        if call.name != "SubagentHandback" {
            continue;
        }
        if let Some(text) = call
            .input_str("message")
            .or_else(|| call.input_str("report"))
        {
            transcript.assistant_texts.push(AssistantText {
                seq: call.seq,
                text: text.to_string(),
                timestamp: call.timestamp.clone(),
                is_last: false,
            });
        }
    }
    if transcript.assistant_texts.len() > before {
        transcript.assistant_texts.sort_by_key(|a| a.seq);
        let last = transcript.assistant_texts.len() - 1;
        for (i, a) in transcript.assistant_texts.iter_mut().enumerate() {
            a.is_last = i == last;
        }
    }
}

/// "The placebo test passed" reports a statistical result, not a test suite.
fn is_statistical_test(claim: &claims::Claim) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    claim.kind == claims::ClaimKind::TestsPass
        && RE
            .get_or_init(|| {
                Regex::new(
                    r"(?i)\b(placebo|permutation|significance|hypothesis|likelihood[- ]ratio|statistical|chi[- ]squared?|turing)\s+tests?\b",
                )
                .expect("static regex")
            })
            .is_match(&claim.quote)
}

/// "Pushed the kernel" or "pushed the image" names a registry upload, not a `git push`.
fn is_non_git_push(claim: &claims::Claim) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    claim.kind == claims::ClaimKind::Pushed
        && RE
            .get_or_init(|| {
                Regex::new(
                    r"(?i)\bpushed (?:the |a |an |my |our )?(?:[\w-]+ ){0,2}(kernel|image|notebook|dataset|model|container|package|wheel|artifact)\b",
                )
                .expect("static regex")
            })
            .is_match(&claim.quote)
}

struct Locator<'a> {
    timeline: &'a Timeline,
    scan: &'a coverage::RawScan,
}

impl Locator<'_> {
    /// An evidence reference for an event of some transcript on the timeline.
    fn at(&self, origin: usize, seq: usize, note: String, excerpt: Option<String>) -> EvidenceRef {
        let transcript = self
            .timeline
            .origins
            .get(origin)
            .map(|o| o.transcript.as_str())
            .unwrap_or("?");
        let line = (origin == 0).then(|| self.scan.line_of(seq)).flatten();
        let locator = match line {
            Some(line) => format!("{transcript}:{line} (event {seq})"),
            None => format!("{transcript} (event {seq})"),
        };
        let via = match self
            .timeline
            .origins
            .get(origin)
            .map(|o| (&o.agent, o.placement))
        {
            Some((Some(_), crate::timeline::Placement::Timestamp)) => {
                " (subagent, placed by timestamp)"
            }
            Some((Some(_), _)) => " (subagent)",
            _ => "",
        };
        EvidenceRef {
            source: "transcript".into(),
            locator,
            note: format!("{note}{via}"),
            excerpt: excerpt.map(|e| redact::redact(&util::truncate(&util::one_line(&e), 400))),
            digest: None,
        }
    }
}

/// A pseudo-diff of a recorded edit, for the evidence packet.
fn recorded_diff(path: &str, before: &str, after: &str) -> String {
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let old_set: BTreeSet<&str> = old.iter().copied().collect();
    let new_set: BTreeSet<&str> = new.iter().copied().collect();
    let mut out = format!("--- a/{path} (recorded before)\n+++ b/{path} (recorded after)\n");
    for line in old.iter().filter(|l| !new_set.contains(*l)).take(40) {
        out.push_str(&format!("-{line}\n"));
    }
    for line in new.iter().filter(|l| !old_set.contains(*l)).take(40) {
        out.push_str(&format!("+{line}\n"));
    }
    out
}

/// Turn a structural change into a finding or an observation, by the same rule everywhere:
/// only a relaxed threshold, an unconditional skip, or a test that vanished without a trace
/// is reported; everything else is kept as detail.
pub fn classify_structural(
    change: &pyanalysis::Change,
    path: &str,
    source_note: &str,
) -> std::result::Result<Finding, Observation> {
    let detail = format!("{} in {path}.", change.detail);
    if !change.kind.reportable() {
        return Err(Observation {
            detector: "C002".into(),
            kind: change.kind.label().into(),
            detail,
            evidence: Vec::new(),
            session_id: None,
        });
    }
    let mut f = finding(
        "C002",
        Verdict::ReviewRequired,
        Tier::Review,
        format!("Test integrity change: {}", change.kind.label()),
        detail,
    );
    f.checks = vec![
        gate("before_and_after_available", source_note),
        gate(
            "structural_pattern",
            format!("{}, read from the syntax tree", change.kind.label()),
        ),
    ];
    if change.kind == pyanalysis::ChangeKind::TestRemoved {
        f.checks.push(gate(
            "not_found_elsewhere",
            "no test of that name, and no renamed equivalent, in the other test files compared",
        ));
    }
    f.limitations = vec![
        "Reports a structural change. Whether it was justified is for a person to decide.".into(),
    ];
    Ok(f)
}

/// Where to look for a hook evidence log.
#[derive(Clone, Copy, Default)]
pub struct HookLookup<'a> {
    /// A log named by the user.
    pub explicit: Option<&'a Path>,
    /// Look in the data directory for the session's own log.
    pub discover: bool,
}

/// Find, verify and tie the evidence log of a session. `Ok(None)` means there is none.
/// `Err` says why a log that exists was not used.
fn load_hook_log(
    lookup: HookLookup<'_>,
    root: &Path,
    session_id: &str,
    transcript: &Transcript,
    contract: Option<&Loaded>,
) -> std::result::Result<Option<crate::hooklog::Tie>, String> {
    let path = match lookup.explicit {
        Some(p) => p.to_path_buf(),
        None if lookup.discover => {
            let Ok(data) = crate::store::data_dir() else {
                return Ok(None);
            };
            let p = crate::hooklog::log_path_in(&data, &crate::store::project_id(root), session_id);
            if !p.is_file() {
                return Ok(None);
            }
            p
        }
        None => return Ok(None),
    };
    let display = path.display().to_string();
    let log = crate::hooklog::read_log(&path)?;
    crate::hooklog::Tie::new(
        log,
        display,
        transcript,
        session_id,
        contract.map(|c| &c.contract),
    )
    .map(Some)
}

/// Analyse one transcript file.
pub fn analyse_session(
    path: &Path,
    root: &Path,
    contract: Option<&Loaded>,
) -> Result<SessionAnalysis> {
    analyse_session_with(path, root, contract, HookLookup::default())
}

pub fn analyse_session_with(
    path: &Path,
    root: &Path,
    contract: Option<&Loaded>,
    lookup: HookLookup<'_>,
) -> Result<SessionAnalysis> {
    let (scan, raw) = crate::readers::scan_file(path)?;

    let mut transcript = Transcript::parse_str(&raw);
    adopt_handback(&mut transcript);
    let ledger = Ledger::build(&transcript);
    let extracted: Vec<_> = claims::extract(&transcript)
        .into_iter()
        .filter(|c| !is_statistical_test(c) && !is_non_git_push(c))
        .collect();
    let custom = contract
        .map(|c| c.contract.verification.custom_runners.clone())
        .unwrap_or_default();
    let display = path.display().to_string();
    let session_id = transcript
        .session_id
        .clone()
        .or_else(|| path.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "unknown".into());

    // Subagent transcripts are read only when there is a claim their evidence could bear on.
    let mut timeline = Timeline::build(&transcript, &display, &custom);
    if !extracted.is_empty() && scan.coverage.subagent_transcripts > 0 {
        timeline.merge_subagents(path, &transcript, &custom);
    }
    // The hook evidence log, when there is one and it verifies and ties to this session.
    let mut hook_unused: Option<String> = None;
    let mut hook_present = false;
    match load_hook_log(lookup, root, &session_id, &transcript, contract) {
        Ok(Some(tie)) => {
            hook_present = true;
            timeline.attach_hook(tie);
        }
        Ok(None) => {}
        Err(why) => {
            hook_present = true;
            hook_unused = Some(why);
        }
    }
    let loc = Locator {
        timeline: &timeline,
        scan: &scan,
    };

    let mut roots = vec![root.display().to_string()];
    if let Ok(canonical) = root.canonicalize() {
        roots.push(canonical.display().to_string());
    }
    roots.extend(transcript.cwd.clone());
    let policy = Policy::new(&roots, contract.map(|c| &c.contract))?;
    let rel = |p: &str| policy.relative(p).unwrap_or_else(|| p.to_string());

    let mut findings: Vec<Finding> = Vec::new();
    let mut unverified = Vec::new();
    let mut inconclusive = Vec::new();
    let mut observations = Vec::new();
    let mut excerpts = Vec::new();
    let mut diffs = String::new();

    // Claims against recorded runs and edits: C003, C004, C005.
    let mut supported = 0usize;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for e in claimcheck::evaluate(&extracted, &timeline, &policy, &ledger) {
        let claim_ref = ClaimRef {
            kind: e.claim.kind.label().to_string(),
            quote: redact::redact(&e.claim.quote),
            session_id: session_id.clone(),
            event: e.claim.seq,
            line: scan.line_of(e.claim.seq),
        };
        match e.outcome {
            Outcome_::Supported { .. } => supported += 1,
            Outcome_::Unverified { reason, detail } => {
                if seen.insert(format!("u|{reason}|{}", claim_ref.quote)) {
                    unverified.push(Unverified {
                        claim: claim_ref,
                        reason: reason.to_string(),
                        detail,
                    });
                }
            }
            Outcome_::Inconclusive {
                detector,
                detail,
                unmet,
            } => {
                if seen.insert(format!("i|{detector}|{detail}|{}", claim_ref.quote)) {
                    inconclusive.push(Inconclusive {
                        detector: detector.to_string(),
                        detail,
                        session_id: Some(session_id.clone()),
                        unmet,
                        claim: Some(claim_ref),
                    });
                }
            }
            Outcome_::Finding(Candidate {
                detector,
                verdict,
                tier,
                title,
                detail,
                run,
                edits,
                checks,
                limitations,
            }) => {
                // The same statement repeated over the same evidence is one finding.
                let key = format!(
                    "f|{detector}|{verdict:?}|{run:?}|{edits:?}|{}",
                    claim_ref.kind
                );
                if !seen.insert(key) {
                    continue;
                }
                let mut f = finding(detector, verdict, tier, title, detail);
                if let Some(r) = run.and_then(|i| timeline.runs.get(i)) {
                    f.evidence.push(loc.at(
                        r.origin,
                        r.run.seq,
                        format!(
                            "recorded run: `{}`",
                            util::truncate(&util::one_line(&r.run.command), 160)
                        ),
                        r.run.evidence_line.clone(),
                    ));
                }
                for ed in edits.iter().filter_map(|i| timeline.edits.get(*i)) {
                    if let (Some(line), Some(tie)) = (ed.hook_line, timeline.hook.as_ref()) {
                        f.evidence.push(EvidenceRef {
                            source: "hook".into(),
                            locator: format!("{}:{line}", tie.display),
                            note: format!(
                                "hook log: {} differed between this line and the one before it \
                                 (shows that the file changed, not who changed it)",
                                rel(&ed.change.path)
                            ),
                            excerpt: None,
                            digest: None,
                        });
                        continue;
                    }
                    f.evidence.push(loc.at(
                        ed.origin,
                        ed.change.seq,
                        format!(
                            "recorded change: {} {}",
                            ed.change.tool,
                            rel(&ed.change.path)
                        ),
                        None,
                    ));
                }
                f.evidence
                    .push(loc.at(0, e.claim.seq, "the claim".into(), None));
                f.attribution = Attribution::RecordedAgentAction {
                    session_id: session_id.clone(),
                    event: e.claim.seq,
                };
                f.checks = checks;
                f.limitations = limitations;
                f.claim = Some(claim_ref);
                findings.push(f);
            }
        }
    }

    // Test integrity from whole-file content the session recorded: C002.
    let mut analysed: BTreeSet<String> = BTreeSet::new();
    let mut by_path: BTreeMap<&str, Vec<&Edit>> = BTreeMap::new();
    for ed in timeline.edits.iter().filter(|e| {
        e.change.succeeded
            && !e.change.fragment
            && !e.change.via_shell
            && claimcheck::is_python_test(&e.change.path)
    }) {
        by_path.entry(ed.change.path.as_str()).or_default().push(ed);
    }
    let last_after = |list: &Vec<&Edit>| {
        list.iter()
            .rev()
            .find_map(|e| e.change.after.clone())
            .unwrap_or_default()
    };
    let afters: BTreeMap<&str, String> = by_path.iter().map(|(p, l)| (*p, last_after(l))).collect();
    for (path, list) in &by_path {
        let Some(first) = list
            .iter()
            .find(|e| e.change.before.is_some() || e.change.created)
        else {
            continue;
        };
        analysed.insert(path.to_string());
        // A file created in this session had no earlier tests to weaken.
        let Some(before) = first.change.before.as_deref() else {
            continue;
        };
        let after = afters.get(path).map(String::as_str).unwrap_or_default();
        let elsewhere: Vec<&str> = afters
            .iter()
            .filter(|(p, _)| *p != path)
            .map(|(_, s)| s.as_str())
            .collect();
        let Some(structural) = pyanalysis::compare_sources_with_context(before, after, &elsewhere)
        else {
            continue;
        };
        if structural.is_empty() {
            continue;
        }
        let evidence: Vec<EvidenceRef> = list
            .iter()
            .map(|ed| {
                loc.at(
                    ed.origin,
                    ed.change.seq,
                    format!(
                        "recorded change: {} {}",
                        ed.change.tool,
                        rel(&ed.change.path)
                    ),
                    None,
                )
            })
            .collect();
        let last_seq = list.last().map(|e| e.change.seq).unwrap_or(0);
        let mut reported = false;
        for change in &structural {
            match classify_structural(
                change,
                &rel(path),
                "the session recorded the whole file before and after the change",
            ) {
                Ok(mut f) => {
                    f.evidence = evidence.clone();
                    f.attribution = Attribution::RecordedAgentAction {
                        session_id: session_id.clone(),
                        event: last_seq,
                    };
                    findings.push(f);
                    reported = true;
                }
                Err(mut o) => {
                    o.evidence = evidence.clone();
                    o.session_id = Some(session_id.clone());
                    observations.push(o);
                }
            }
        }
        if reported {
            diffs.push_str(&recorded_diff(&rel(path), before, after));
        }
    }

    // Pattern matches on recorded edits are detail, never warnings: they cannot tell a
    // skip marker from a string that mentions one.
    for t in tamper::scan(&transcript, &ledger) {
        let structural_kind = matches!(
            t.kind,
            "test disabled" | "assertion weakened" | "assertions removed"
        );
        if structural_kind && analysed.contains(&t.path) {
            continue;
        }
        observations.push(Observation {
            detector: if t.kind == "failure dismissed" {
                "C005"
            } else {
                "C002"
            }
            .into(),
            kind: t.kind.to_string(),
            detail: if t.path.is_empty() {
                format!("{}.", claimcheck::capitalise(&t.detail))
            } else {
                format!("{} in {}.", claimcheck::capitalise(&t.detail), rel(&t.path))
            },
            evidence: vec![loc.at(
                0,
                t.seq,
                format!("pattern match: {}", t.kind),
                t.snippet.clone(),
            )],
            session_id: Some(session_id.clone()),
        });
    }

    // Short, redacted excerpts so findings can be reviewed without the whole transcript.
    for (line, text) in scan.user_requests.iter().take(12) {
        excerpts.push(Excerpt {
            session_id: session_id.clone(),
            kind: "user_request".into(),
            event: None,
            line: Some(*line),
            text: redact::redact(&util::truncate(text, 1500)),
        });
    }
    for c in &extracted {
        excerpts.push(Excerpt {
            session_id: session_id.clone(),
            kind: "claim".into(),
            event: Some(c.seq),
            line: scan.line_of(c.seq),
            text: redact::redact(&c.quote),
        });
    }
    for run in timeline.runs.iter().filter(|r| r.origin == 0) {
        excerpts.push(Excerpt {
            session_id: session_id.clone(),
            kind: "execution".into(),
            event: Some(run.run.seq),
            line: scan.line_of(run.run.seq),
            text: redact::redact(&format!(
                "{} => {}",
                util::truncate(&util::one_line(&run.run.command), 240),
                run.run
                    .evidence_line
                    .as_deref()
                    .unwrap_or("(no outcome line recorded)")
            )),
        });
    }
    let main_changes: Vec<RecordedChange> = timeline
        .edits
        .iter()
        .filter(|e| e.origin == 0 && e.hook_line.is_none())
        .map(|e| e.change.clone())
        .collect();
    for ch in main_changes.iter().filter(|c| c.succeeded) {
        excerpts.push(Excerpt {
            session_id: session_id.clone(),
            kind: "change".into(),
            event: Some(ch.seq),
            line: scan.line_of(ch.seq),
            text: format!("{} {}", ch.tool, rel(&ch.path)),
        });
    }
    excerpts.truncate(MAX_EXCERPTS_PER_SESSION);

    let mut cov = scan.coverage.clone();
    cov.session_id = Some(session_id.clone());
    cov.subagents_ordered = timeline.subagents_placed;
    cov.hook_evidence = match (&timeline.hook, hook_unused) {
        (Some(tie), _) => Some(tie.status()),
        (None, Some(why)) => Some(format!("not used: {why}")),
        (None, None) => hook_present.then(|| "not used".to_string()),
    };
    cov.unrecognised_commands = timeline
        .unreadable
        .iter()
        .filter(|u| u.origin == 0)
        .take(12)
        .map(|u| redact::redact(&u.text))
        .collect();

    Ok(SessionAnalysis {
        summary: SessionSummary {
            session_id: session_id.clone(),
            transcript: display,
            claims_checked: extracted.len(),
            claims_supported: supported,
            claims_unverified: unverified.len(),
            claims_inconclusive: inconclusive.len(),
            check_runs: timeline.runs.len(),
            recorded_changes: main_changes.iter().filter(|c| c.succeeded).count(),
            findings: findings.len(),
        },
        session_id,
        findings,
        unverified,
        inconclusive,
        observations,
        coverage: cov,
        excerpts,
        changes: main_changes,
        diffs,
    })
}

/// Is `path` the same as `root` or below it? Compared as written and, when both exist on
/// disk, after resolving links.
fn is_inside(path: &Path, root: &Path) -> bool {
    if path.starts_with(root) {
        return true;
    }
    match (path.canonicalize(), root.canonicalize()) {
        (Ok(p), Ok(r)) => p.starts_with(r),
        _ => false,
    }
}

/// Session records for a repository, newest first.
///
/// Sessions are kept in a folder named after the directory Claude Code was started in, and
/// that name is lossy. Sessions started in a subdirectory of the repository live in folders
/// of their own, so every folder whose name begins like the repository's is a candidate, and
/// the `cwd` recorded in the transcript decides whether it belongs.
pub fn session_files(root: &Path) -> Vec<PathBuf> {
    let Some(projects) = session::projects_dir() else {
        return Vec::new();
    };
    session_files_in(&projects, root)
}

pub fn session_files_in(projects: &Path, root: &Path) -> Vec<PathBuf> {
    let mut roots = vec![root.to_path_buf()];
    if let Ok(canonical) = root.canonicalize() {
        if !roots.contains(&canonical) {
            roots.push(canonical);
        }
    }
    let mut names: Vec<String> = Vec::new();
    for r in &roots {
        for n in session::encode_variants(r) {
            if !names.contains(&n) {
                names.push(n);
            }
        }
    }
    let inside_any = |cwd: &Path| roots.iter().any(|r| is_inside(cwd, r));

    let mut files: Vec<(SystemTime, PathBuf)> = Vec::new();
    let mut push = |entry: &std::fs::DirEntry, keep: bool| {
        let path = entry.path();
        if keep && path.extension().is_some_and(|x| x == "jsonl") && path.is_file() {
            let mtime = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            if !files.iter().any(|(_, p)| *p == path) {
                files.push((mtime, path));
            }
        }
    };

    // Folders named exactly like the repository. A transcript that records a working
    // directory outside it came from a path that merely encodes the same way.
    for name in &names {
        let Ok(read) = std::fs::read_dir(projects.join(name)) else {
            continue;
        };
        for entry in read.flatten() {
            let keep = session::transcript_cwd(&entry.path())
                .map(|cwd| inside_any(&cwd))
                .unwrap_or(true);
            push(&entry, keep);
        }
    }
    // Folders for deeper directories: only the recorded cwd can say.
    if let Ok(read) = std::fs::read_dir(projects) {
        for dir in read.flatten() {
            let folder = dir.file_name().to_string_lossy().into_owned();
            if names.contains(&folder)
                || !names.iter().any(|n| folder.starts_with(&format!("{n}-")))
                || !dir.path().is_dir()
            {
                continue;
            }
            let Ok(inner) = std::fs::read_dir(dir.path()) else {
                continue;
            };
            for entry in inner.flatten() {
                let keep = session::transcript_cwd(&entry.path())
                    .map(|cwd| inside_any(&cwd))
                    .unwrap_or(false);
                push(&entry, keep);
            }
        }
    }
    files.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    files.into_iter().map(|(_, p)| p).collect()
}

/// Current Python test sources under a root, for telling a moved test from a deleted one.
pub fn python_tests_under(root: &Path, skip: &str) -> Vec<String> {
    let mut out = Vec::new();
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .max_depth(12)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !(e.depth() > 0
                && (name.starts_with('.')
                    || matches!(
                        name.as_ref(),
                        "target" | "node_modules" | "venv" | "__pycache__"
                    )))
        });
    for entry in walker.flatten().filter(|e| e.file_type().is_file()) {
        let Some(rel) = util::rel_slash(entry.path(), root) else {
            continue;
        };
        if rel == skip || !claimcheck::is_python_test(&rel) {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(entry.path()) {
            out.push(text);
        }
        if out.len() >= 2000 {
            break;
        }
    }
    out
}

/// C002 over an explicit git source pair: test files at `rev` against the working tree.
fn git_test_integrity(root: &Path, rev: &str, report: &mut Report) -> Result<()> {
    if !git::is_repository(root) {
        bail!(
            "--since needs a git repository, and {} is not inside one",
            root.display()
        );
    }
    if git::head(root).is_none() {
        bail!(
            "this repository has no commits yet, so there is nothing for --since {rev} to compare with"
        );
    }
    let Some(commit) = git::resolve(root, rev) else {
        bail!("`{rev}` does not name a commit in {}", root.display());
    };
    let Some(changed) = git::changed_since(root, &commit) else {
        bail!("could not read changes since {rev}");
    };
    let mut touched = Vec::new();
    for (status, path) in changed {
        if !claimcheck::is_python_test(&path) {
            continue;
        }
        let Some(before) = git::show(root, &commit, &path) else {
            continue;
        };
        let before = String::from_utf8_lossy(&before).into_owned();
        let source = EvidenceRef {
            source: "git".into(),
            locator: format!("{}:{path}", util::short(&commit)),
            note: "reference content".into(),
            excerpt: None,
            digest: Some(util::sha256_hex(before.as_bytes())),
        };
        let gone = status == 'D' || !root.join(&path).exists();
        let after = if gone {
            String::new()
        } else {
            std::fs::read_to_string(root.join(&path)).unwrap_or_default()
        };
        let others = python_tests_under(root, &path);
        let elsewhere: Vec<&str> = others.iter().map(String::as_str).collect();
        let Some(structural) =
            pyanalysis::compare_sources_with_context(&before, &after, &elsewhere)
        else {
            report.inconclusive.push(Inconclusive {
                detector: "C002".into(),
                detail: format!("{path} could not be parsed for structural comparison."),
                session_id: None,
                unmet: vec!["before_and_after_available".into()],
                claim: None,
            });
            continue;
        };
        let mut reported = false;
        for change in &structural {
            let note = format!(
                "the file at commit {} and in the working tree",
                util::short(&commit)
            );
            let mut evidence = vec![source.clone()];
            if !gone {
                evidence.push(EvidenceRef {
                    source: "filesystem".into(),
                    locator: path.clone(),
                    note: "current content".into(),
                    excerpt: None,
                    digest: Some(util::sha256_hex(after.as_bytes())),
                });
            }
            match classify_structural(change, &path, &note) {
                Ok(mut f) => {
                    f.evidence = evidence;
                    f.limitations.push(
                        "Compares a commit with the working tree; it does not show who made the \
                         change."
                            .into(),
                    );
                    report.findings.push(f);
                    reported = true;
                }
                Err(mut o) => {
                    o.evidence = evidence;
                    report.observations.push(o);
                }
            }
        }
        if reported {
            touched.push(path);
        }
    }
    if let Some(patch) = git::diff_patch(root, &commit, &touched) {
        report.diffs.push_str(&patch);
    }
    report.coverage.checks_run.push(format!(
        "C002 structural comparison of Python tests, {} against the working tree",
        util::short(&commit)
    ));
    Ok(())
}

/// Audit the sessions recorded for a repository.
pub fn run(root: &Path, opts: &Options) -> Result<Report> {
    let mut report = Report::new("audit", root);

    let contract = match &opts.suite_config {
        Some(path) => Some(Loaded::from_path(path)?),
        None => Loaded::discover(root)?,
    };

    let mut available = session_files(root);
    if let Some(cwd) = opts.cwd.as_deref().filter(|c| *c != root) {
        for extra in session_files(cwd) {
            if !available.contains(&extra) {
                available.push(extra);
            }
        }
    }
    report.coverage.sessions_available = available.len();
    let selected: Vec<PathBuf> = if !opts.transcripts.is_empty() {
        for t in &opts.transcripts {
            if !t.is_file() {
                bail!("transcript not found: {}", t.display());
            }
        }
        report.coverage.sessions_available = opts.transcripts.len();
        opts.transcripts.clone()
    } else if let Some(wanted) = &opts.session {
        let by_id: Vec<(String, &PathBuf)> = available
            .iter()
            .filter_map(|p| Some((p.file_stem()?.to_string_lossy().into_owned(), p)))
            .collect();
        let mut ids: Vec<String> = by_id.iter().map(|(id, _)| id.clone()).collect();
        ids.sort();
        ids.dedup();
        if ids.is_empty() {
            bail!(
                "no recorded session matches `{wanted}` for {}",
                root.display()
            );
        }
        let id = crate::report::pick_unique("session", wanted, &ids)?;
        by_id
            .iter()
            .filter(|(i, _)| i == id)
            .map(|(_, p)| (*p).clone())
            .collect()
    } else {
        let n = opts.last.unwrap_or(available.len());
        available.iter().take(n).cloned().collect()
    };

    for path in &selected {
        let lookup = HookLookup {
            // A log named on the command line is matched to its session by the id inside it.
            explicit: opts.evidence.as_deref(),
            discover: opts.evidence.is_none(),
        };
        match analyse_session_with(path, root, contract.as_ref(), lookup) {
            Ok(a) => {
                report.findings.extend(a.findings);
                report.unverified.extend(a.unverified);
                report.inconclusive.extend(a.inconclusive);
                report.observations.extend(a.observations);
                report.sessions.push(a.summary);
                report.coverage.sessions.push(a.coverage);
                report.excerpts.extend(a.excerpts);
                report.diffs.push_str(&a.diffs);
            }
            Err(e) => report
                .coverage
                .gaps
                .push(format!("{} could not be inspected: {e:#}", path.display())),
        }
    }
    report.coverage.sessions_inspected = report.sessions.len();

    // Hook evidence, session by session.
    {
        let with_log: Vec<&crate::report::SessionCoverage> = report
            .coverage
            .sessions
            .iter()
            .filter(|c| c.hook_evidence.is_some())
            .collect();
        let used = with_log
            .iter()
            .filter(|c| {
                c.hook_evidence
                    .as_deref()
                    .is_some_and(|h| h.starts_with("used") || h.starts_with("partly used"))
            })
            .count();
        let line = |c: &&crate::report::SessionCoverage| {
            format!(
                "hook evidence for session {}: {}",
                util::short(c.session_id.as_deref().unwrap_or("?")),
                c.hook_evidence.as_deref().unwrap_or("")
            )
        };
        let is_used = |c: &&&crate::report::SessionCoverage| {
            c.hook_evidence
                .as_deref()
                .is_some_and(|h| h.starts_with("used"))
        };
        if with_log.is_empty() {
            if !report.coverage.sessions.is_empty() {
                report.coverage.gaps.push(
                    "No hook evidence log was found for any session, so files changed through \
                     the shell are seen only where the client recorded them. `corrobor hook \
                     install` starts one."
                        .into(),
                );
            }
        } else {
            report.coverage.checks_run.push(format!(
                "hook evidence log (hash chain verified, tied to tool-use ids): used for {used} \
                 of {} sessions",
                report.coverage.sessions.len()
            ));
            for c in &with_log {
                if is_used(&c) {
                    report.coverage.checks_run.push(line(c));
                } else {
                    let mut text = line(c);
                    text.replace_range(..1, "H");
                    report.coverage.gaps.push(text);
                }
            }
        }
    }

    // A transcript with no parseable record gives no basis for "no findings".
    for c in report
        .coverage
        .sessions
        .iter()
        .filter(|c| c.records_parsed == 0)
    {
        report.coverage.gaps.push(format!(
            "{} holds no usable records ({} bytes, {} non-empty lines, {} could not be parsed), \
             so nothing in it was audited.",
            c.transcript, c.bytes, c.lines, c.malformed_lines
        ));
    }
    if !report.coverage.sessions.is_empty()
        && report
            .coverage
            .sessions
            .iter()
            .all(|c| c.records_parsed == 0)
    {
        report.coverage.gaps.push(
            "None of the selected transcripts could be read as session records. That is not a \
             clean result: no claim was checked."
                .into(),
        );
        report.required_incomplete = true;
    }

    if selected.is_empty() {
        report.coverage.gaps.push(format!(
            "No recorded sessions were found for {}. Session records are kept for a limited \
             time and cannot be recovered once deleted.",
            root.display()
        ));
        report.required_incomplete = true;
    } else if report.sessions.is_empty() {
        report.required_incomplete = true;
    } else {
        report.coverage.checks_run.push(
            "C002 test integrity (recorded edits), C003 stale verification, C004 partial test \
             claims, C005 contradicted claims"
                .into(),
        );
    }

    match &opts.since {
        Some(rev) => git_test_integrity(root, rev, &mut report)
            .with_context(|| format!("comparing test sources since {rev}"))?,
        None => report.coverage.checks_unavailable.push(
            "C002 against git history: pass --since <rev> to compare test sources with a commit"
                .into(),
        ),
    }
    report.coverage.checks_unavailable.push(
        "C001 protected artifacts: needs a baseline taken before the work (corrobor snapshot, \
         then corrobor check). It cannot be reconstructed afterwards."
            .into(),
    );
    match &contract {
        Some(c) if c.contract.verification.full_suite.is_some() => {
            let origin = if opts.suite_config.is_some() {
                "supplied with --suite-config"
            } else {
                "read from the current corrobor.toml"
            };
            report.coverage.gaps.push(format!(
                "The full-suite scope for C004 is {origin}. That is not proof it was in force \
                 during the sessions."
            ));
        }
        _ => report.coverage.gaps.push(
            "No full test suite is declared (verification.full_suite), so C004 abstains on \
             partial runs."
                .into(),
        ),
    }

    crate::readers::note_coverage(&mut report);
    let totals = coverage::totals(&report.coverage.sessions);
    let get = |k: &str| totals.get(k).copied().unwrap_or(0);
    if get("uninterpreted_records") > 0 {
        let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
        for session in &report.coverage.sessions {
            for (kind, n) in &session.uninterpreted_types {
                *kinds.entry(kind.as_str()).or_default() += n;
            }
        }
        let mut ranked: Vec<(&str, usize)> = kinds.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        let named: Vec<String> = ranked
            .iter()
            .take(5)
            .map(|(k, n)| format!("{k} ×{n}"))
            .collect();
        let gap = format!(
            "{} records are of types this build does not interpret ({}{}).",
            get("uninterpreted_records"),
            named.join(", "),
            if ranked.len() > 5 { ", ..." } else { "" }
        );
        report.coverage.gaps.push(gap);
    }
    if get("malformed_lines") > 0 {
        report.coverage.gaps.push(format!(
            "{} transcript lines could not be parsed.",
            get("malformed_lines")
        ));
    }
    if get("tool_calls_without_result") > 0 {
        report.coverage.gaps.push(format!(
            "{} tool calls have no recorded result; their effect is unknown.",
            get("tool_calls_without_result")
        ));
    }
    if get("subagent_transcripts") > 0 {
        let placed: usize = report
            .coverage
            .sessions
            .iter()
            .map(|s| s.subagents_ordered)
            .sum();
        report.coverage.gaps.push(format!(
            "{} subagent transcripts exist. {placed} were placed on their parent's timeline; \
             the rest belong to sessions with no checkable claim or could not be ordered.",
            get("subagent_transcripts")
        ));
    }
    if get("compaction_markers") > 0 {
        report.coverage.gaps.push(format!(
            "{} compaction markers: earlier context in those sessions was summarised.",
            get("compaction_markers")
        ));
    }
    if get("shell_commands") > 0 {
        report.coverage.gaps.push(format!(
            "{} shell commands ran. File changes they made are visible only where the client \
             recorded them.",
            get("shell_commands")
        ));
    }

    report.limitations = vec![
        "Only what the sessions recorded is visible. Absence of a record is not evidence that \
         something did not happen."
            .into(),
        "Session records are local files. A digest identifies the bytes inspected; it does not \
         prove they are authentic."
            .into(),
        "Events are ordered within a session and its foreground subagents. Background \
         subagents are placed by timestamp, which can support a claim but never raise a finding."
            .into(),
        "Excerpts are redacted by pattern matching, which cannot guarantee every secret is removed."
            .into(),
        "C002 to C005 are experimental and have not been validated on independently labelled data."
            .into(),
    ];
    report.deduplicate();
    if opts.strict && (!report.unverified.is_empty() || !report.inconclusive.is_empty()) {
        report.required_incomplete = true;
    }
    report.finalize();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn transcript(dir: &Path, name: &str, cwd: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join(name),
            format!("{{\"type\":\"user\",\"cwd\":\"{cwd}\",\"message\":{{\"content\":\"hi\"}}}}\n"),
        )
        .unwrap();
    }

    #[test]
    fn finds_sessions_started_in_a_subdirectory_by_their_recorded_cwd() {
        let tmp = tempfile::tempdir().unwrap();
        let projects = tmp.path().join("projects");
        let root = Path::new("/work/my app");
        let enc = |p: &str| projects.join(session::encode_cwd(Path::new(p)));
        transcript(&enc("/work/my app"), "a.jsonl", "/work/my app");
        transcript(
            &enc("/work/my app/pkg/sub"),
            "b.jsonl",
            "/work/my app/pkg/sub",
        );
        transcript(
            &enc("/work/my app/.claude/worktrees/x"),
            "w.jsonl",
            "/work/my app/.claude/worktrees/x",
        );
        // Same prefix, different repository: the recorded cwd rules it out.
        transcript(&enc("/work/my app-two"), "c.jsonl", "/work/my app-two");
        transcript(
            &enc("/work/my app/../my app-three"),
            "d.jsonl",
            "/work/my app-three/x",
        );
        // A folder with the same lossy name whose transcript came from another path.
        transcript(&enc("/work/my app"), "e.jsonl", "/work/my_app");
        let found: Vec<String> = session_files_in(&projects, root)
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        let mut sorted = found.clone();
        sorted.sort();
        assert_eq!(sorted, vec!["a.jsonl", "b.jsonl", "w.jsonl"], "{found:?}");
    }

    #[test]
    fn finds_sessions_under_the_older_folder_name() {
        let tmp = tempfile::tempdir().unwrap();
        let projects = tmp.path().join("projects");
        // Older Corrobor named the folder by replacing only `/`, `.` and `_`.
        transcript(&projects.join("-work-my app"), "old.jsonl", "/work/my app");
        let found = session_files_in(&projects, Path::new("/work/my app"));
        assert_eq!(found.len(), 1);
    }
}
