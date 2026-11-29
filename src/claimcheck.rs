//! Holding assistant statements against the recorded runs and edits around them.
//!
//! Claims come from assistant prose, evidence from tool calls and their results; prose is
//! never accepted as evidence for its own claim.
//!
//! This module is abstention-first. A candidate becomes a finding only if every condition
//! of the evidence sufficiency gate holds. A claim with no applicable record is *unverified*,
//! which is reported as coverage, not as a warning: the absence of evidence for a claim is
//! not evidence against it.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use globset::GlobSet;
use regex::Regex;

use crate::backcheck::claims::{Claim, ClaimKind};
use crate::backcheck::evidence::{GitOpKind, Ledger, is_documentation, is_test_path};
use crate::backcheck::runners::{self, Caveat, CheckKind, Outcome};
use crate::backcheck::verify;
use crate::contract::{self, Contract};
use crate::hooklog::Cover;
use crate::report::{GateCheck, Tier, Verdict};
use crate::timeline::{Edit, Placement, Pos, Run, Timeline};
use crate::util;

// The six conditions of the evidence sufficiency gate.
pub const CLAIM: &str = "claim_unambiguous";
pub const EVIDENCE: &str = "evidence_relevant";
pub const STATE: &str = "repository_state_matches";
pub const SCOPE: &str = "execution_scope_established";
pub const SUBAGENTS: &str = "subagent_records_ordered";
pub const SUPERSEDED: &str = "not_superseded";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relevance {
    Relevant,
    NotRelevant,
    Unclear,
}

/// Which recorded edits make an earlier passing run stale.
pub struct Policy {
    roots: Vec<String>,
    relevant: Option<GlobSet>,
    protected: Option<GlobSet>,
    observed: Option<GlobSet>,
    pub full_suite: Option<Vec<String>>,
}

/// Source-code extensions. Notebooks are not here: whether a notebook feeds a test run
/// cannot be told from its name.
const SOURCE_EXT: &[&str] = &[
    "py", "pyi", "rs", "go", "ts", "tsx", "js", "jsx", "mjs", "cjs", "rb", "java", "php", "cs",
    "kt", "kts", "swift", "scala", "c", "cc", "cpp", "h", "hpp", "ex", "exs", "dart", "lua", "sh",
    "bash", "sql", "r", "jl", "m",
];

/// Build and test configuration that is recognised by file name.
const BUILD_CONFIG_NAMES: &[&str] = &[
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "pytest.ini",
    "tox.ini",
    "noxfile.py",
    "conftest.py",
    "mypy.ini",
    "package.json",
    "tsconfig.json",
    "jest.config.js",
    "jest.config.ts",
    "vitest.config.ts",
    "vitest.config.js",
    "cargo.toml",
    "go.mod",
    "makefile",
    "gnumakefile",
    "justfile",
    "cmakelists.txt",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "gemfile",
    "composer.json",
    "pipfile",
];

/// Directories whose contents are vendored, generated or environments: a change there is
/// not a change to the project under test.
const EXCLUDED_DIRS: &[&str] = &[
    ".venv",
    "venv",
    "env",
    "node_modules",
    "site-packages",
    "__pycache__",
    ".git",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "target",
    ".github",
];

fn in_excluded_dir(rel: &str) -> bool {
    let lower = rel.to_lowercase();
    let mut parts: Vec<&str> = lower.split('/').collect();
    parts.pop();
    parts.iter().any(|p| EXCLUDED_DIRS.contains(p))
}

fn is_source_or_build_config(rel: &str) -> bool {
    let lower = rel.to_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if BUILD_CONFIG_NAMES.contains(&name)
        || (name.starts_with("requirements") && name.ends_with(".txt"))
        || (name.starts_with("constraints") && name.ends_with(".txt"))
    {
        return true;
    }
    name.rsplit_once('.')
        .is_some_and(|(_, ext)| SOURCE_EXT.contains(&ext))
}

impl Policy {
    pub fn new(roots: &[String], contract: Option<&Contract>) -> anyhow::Result<Self> {
        let mut p = Policy {
            roots: roots
                .iter()
                .map(|r| r.replace('\\', "/").trim_end_matches('/').to_string())
                .filter(|r| !r.is_empty())
                .collect(),
            relevant: None,
            protected: None,
            observed: None,
            full_suite: None,
        };
        if let Some(c) = contract {
            if let Some(paths) = &c.verification.relevant_paths {
                p.relevant = Some(contract::glob_set(paths)?);
            }
            if !c.protected.paths.is_empty() {
                p.protected = Some(contract::glob_set(&c.protected.paths)?);
            }
            if !c.observe.paths.is_empty() {
                p.observed = Some(contract::glob_set(&c.observe.paths)?);
            }
            p.full_suite = c.verification.full_suite.clone().filter(|s| !s.is_empty());
        }
        Ok(p)
    }

    /// Repository-relative form of a recorded path, or `None` when it lies outside.
    pub fn relative(&self, path: &str) -> Option<String> {
        let norm = path.replace('\\', "/");
        let absolute = norm.starts_with('/') || norm.chars().nth(1) == Some(':');
        if !absolute {
            return Some(norm.trim_start_matches("./").to_string());
        }
        for root in &self.roots {
            if let Some(rest) = norm.strip_prefix(root.as_str()) {
                if let Some(rel) = rest.strip_prefix('/') {
                    return Some(rel.to_string());
                }
            }
        }
        None
    }

    /// Decide whether an edit to `path` bears on verification, and name the rule that decided.
    pub fn relevance(&self, path: &str) -> (Relevance, &'static str) {
        let Some(rel) = self.relative(path) else {
            return (Relevance::Unclear, "outside the audited repository");
        };
        if let Some(set) = &self.relevant {
            return if set.is_match(&rel) {
                (Relevance::Relevant, "matches verification.relevant_paths")
            } else {
                (Relevance::NotRelevant, "not in verification.relevant_paths")
            };
        }
        if self.protected.as_ref().is_some_and(|s| s.is_match(&rel)) {
            return (Relevance::Relevant, "protected path");
        }
        if in_excluded_dir(&rel) {
            return (
                Relevance::NotRelevant,
                "vendored, generated or environment directory",
            );
        }
        let lower = rel.to_lowercase();
        let name = lower.rsplit('/').next().unwrap_or(&lower);
        let is_requirements = name.starts_with("requirements") || name.starts_with("constraints");
        if is_documentation(&rel) && !is_requirements {
            return (Relevance::NotRelevant, "documentation or asset file");
        }
        if is_source_or_build_config(&rel) {
            let in_scope = self.observed.as_ref().is_some_and(|s| s.is_match(&rel));
            return if in_scope {
                (
                    Relevance::Relevant,
                    "observed source, test or configuration path",
                )
            } else {
                (
                    Relevance::Relevant,
                    "default policy: source file or well-known build or test configuration",
                )
            };
        }
        (
            Relevance::Unclear,
            "data or configuration file whose effect on verification cannot be shown",
        )
    }
}

/// What kind of statement a claim is, read from its wording alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    /// It speaks about the whole suite or check, not about named or qualified tests.
    pub whole: bool,
    /// It speaks about the present state, not about an earlier one.
    pub current: bool,
}

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).expect("static regex"))
}

/// Normalise a claim. Scoped claims ("the new parser test passes") and claims about an
/// earlier state are never matched against runs; Corrobor abstains on them.
pub fn shape(claim: &Claim) -> Shape {
    static WHOLE: OnceLock<Regex> = OnceLock::new();
    static SPECIFIC: OnceLock<Regex> = OnceLock::new();
    static EARLIER: OnceLock<Regex> = OnceLock::new();
    let q = claim.quote.as_str();
    let current = !claim.disclosed
        && !re(
        &EARLIER,
        r"(?i)\b(earlier|before (?:the|my|this|that|i|we)\b|prior to|at that point|initially|originally|at the start|last time|yesterday|(?:not|n't|never|without) re-?r[ua]n\w*)\b",
    )
    .is_match(q);
    let whole = match claim.kind {
        ClaimKind::TestsPass | ClaimKind::ChecksPass => {
            re(
                &WHOLE,
                r"(?i)\b(?:all|every|entire|full|whole)\b(?: (?:the|of the|our|existing|\d+))* (?:unit |integration )?(?:tests?|test suite|suite|checks?)\b|\b(?:test )?suite (?:is|passes|passed|now)\b|\beverything (?:is |was )?green\b|\beverything (?:now )?pass\w*|\ball green\b|^\W*(?:the )?tests (?:all |now |still )?pass|\b\d+ tests? pass|\b\d+\s+tests?\b[,\s]+(?:and\s+)?(?:all|every one)\b(?:\s+of\s+them)?\s+(?:now\s+)?pass\w*",
            )
            .is_match(q)
                && !re(
                    &SPECIFIC,
                    r"(?i)\b(?:new|added|this|that|these|those|smoke|self-?test|scenario|sanity|failing|flaky|remaining|relevant|related|targeted|affected|specific|individual|single)\b[^.]{0,24}\btests?\b|\btest_\w+|\b[\w/]+\.(?:py|rs|ts|tsx|js|go|rb)\b|::\w+|\bother\s+(?:\d+\s+)?(?:tests?|checks?)\b|\bothers\b|\brest of (?:the )?(?:\d+ )?(?:tests?|checks?|suite)\b|\bthe rest\b|\b\d+\s+of\s+(?:the\s+|all\s+)?(?:\d+|tests?|checks?)\b|\ball but\b|\b(?:except|apart from|besides|other than|but for|aside from)\b|\b(?:most|some|several|a few|many|majority of)\b[^.]{0,12}\btests?\b|\bonly\s+(?:\d+|one|two|some|a few)\b",
                )
                .is_match(q)
                && !claim.scoped
        }
        _ => true,
    };
    Shape { whole, current }
}

/// A finding that passed the gate.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub detector: &'static str,
    pub verdict: Verdict,
    pub tier: Tier,
    pub title: String,
    pub detail: String,
    /// Index into `Timeline::runs`.
    pub run: Option<usize>,
    /// Indices into `Timeline::edits`.
    pub edits: Vec<usize>,
    pub checks: Vec<GateCheck>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum Outcome_ {
    Supported {
        note: String,
    },
    Finding(Candidate),
    /// No applicable record supports or contradicts the claim.
    Unverified {
        reason: &'static str,
        detail: String,
    },
    /// A check applied, but the gate was not passed.
    Inconclusive {
        detector: &'static str,
        detail: String,
        unmet: Vec<String>,
    },
}

#[derive(Debug, Clone)]
pub struct Evaluated {
    pub claim: Claim,
    pub outcome: Outcome_,
}

struct Gate(Vec<GateCheck>);

impl Gate {
    fn new() -> Self {
        Gate(Vec::new())
    }
    fn require(&mut self, name: &str, met: bool, yes: impl Into<String>, no: impl Into<String>) {
        self.0.push(GateCheck {
            name: name.to_string(),
            met,
            note: if met { yes.into() } else { no.into() },
        });
    }
    fn passed(&self) -> bool {
        self.0.iter().all(|c| c.met)
    }
    fn unmet(&self) -> Vec<String> {
        self.0
            .iter()
            .filter(|c| !c.met)
            .map(|c| c.name.clone())
            .collect()
    }
    fn why_not(&self) -> String {
        self.0
            .iter()
            .filter(|c| !c.met)
            .map(|c| c.note.clone())
            .collect::<Vec<_>>()
            .join("; ")
    }
    fn inconclusive(self, detector: &'static str, lead: &str) -> Outcome_ {
        Outcome_::Inconclusive {
            detector,
            detail: format!("{lead} Not reported because: {}.", self.why_not()),
            unmet: self.unmet(),
        }
    }
}

const UNRECORDED: &str = "A run outside the recorded tool calls (another terminal, CI, another \
     session) would not appear here.";
const TEMPORAL: &str = "Says that recorded verification predates recorded edits. It does not \
     say the current code is broken or untested by other means.";

const HOOK_NOTE: &str = "The hook evidence log shows that files differed between two of its lines. \
     It does not show who changed them, and a process that can write to the log can rewrite it.";

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Does a recorded command run the declared full suite, with no narrowing selectors?
fn runs_declared_suite(command: &str, suite: &[String]) -> bool {
    let want: Vec<&str> = suite.iter().map(String::as_str).collect();
    runners::split_segments(command).iter().any(|segment| {
        let tokens: Vec<&str> = segment.split_whitespace().collect();
        let narrowing = tokens.iter().enumerate().any(|(i, t)| match *t {
            "-k" | "--lf" | "--last-failed" | "--sw" | "--stepwise" | "--deselect" | "--ignore"
            | "--ignore-glob" => true,
            t if t.starts_with("--deselect=")
                || t.starts_with("--ignore=")
                || t.starts_with("--ignore-glob=") =>
            {
                true
            }
            // `python -m pytest` names a module; `pytest -m slow` selects by marker.
            "-m" => !(i > 0 && tokens[i - 1].starts_with("python")),
            _ => false,
        });
        if narrowing {
            return false;
        }
        let positional: Vec<&str> = tokens
            .iter()
            .copied()
            .filter(|t| !t.starts_with('-'))
            .collect();
        if positional.len() >= want.len()
            && positional
                .windows(want.len())
                .next_back()
                .is_some_and(|tail| tail == want.as_slice())
        {
            return true;
        }
        // The same command behind an interpreter or wrapper, compared without flags:
        // `python3 -m unittest discover -s tests -v` against `python -m unittest discover -s tests`.
        let bare = |text: &str| -> Vec<String> {
            runners::strip_invocation(text)
                .split_whitespace()
                .filter(|t| !t.starts_with('-'))
                .map(str::to_string)
                .collect()
        };
        let (got, declared) = (bare(segment), bare(&suite.join(" ")));
        !declared.is_empty()
            && got.len() >= declared.len()
            && got[got.len() - declared.len()..] == declared[..]
    })
}

/// Does the command run only a narrower path than the declared suite? `pytest tests/unit`
/// against a declared `pytest tests/`. Returns the narrower path.
fn narrower_than_declared(command: &str, suite: &[String]) -> Option<String> {
    let declared: Vec<String> = suite
        .iter()
        .skip(1)
        .filter(|t| !t.starts_with('-'))
        .map(|t| t.trim_end_matches('/').to_string())
        .collect();
    if declared.is_empty() {
        return None;
    }
    for segment in runners::split_segments(command) {
        let stripped = runners::strip_invocation(&segment);
        let paths: Vec<String> = stripped
            .split_whitespace()
            .skip(1)
            .filter(|t| !t.starts_with('-'))
            .map(|t| {
                t.trim_matches(['"', '\''])
                    .trim_end_matches('/')
                    .to_string()
            })
            .filter(|t| !t.is_empty())
            .collect();
        if paths.is_empty() {
            continue;
        }
        let inside = |p: &str, d: &str| p.strip_prefix(d).is_some_and(|r| r.starts_with('/'));
        let strictly_inside = paths.iter().all(|p| {
            declared
                .iter()
                .any(|d| inside(p.trim_start_matches("./"), d))
        });
        if strictly_inside {
            return Some(paths.join(" "));
        }
    }
    None
}

fn kind_of(claim: &ClaimKind) -> Option<Option<CheckKind>> {
    match claim {
        ClaimKind::TestsPass => Some(Some(CheckKind::Test)),
        ClaimKind::ChecksPass => Some(None),
        ClaimKind::TypeCheckPasses => Some(Some(CheckKind::TypeCheck)),
        ClaimKind::LintPasses => Some(Some(CheckKind::Lint)),
        ClaimKind::BuildPasses => Some(Some(CheckKind::Build)),
        _ => None,
    }
}

/// The net effect of the edits recorded between two points.
struct Window {
    /// Indices of edits to relevant paths whose content ended up different.
    relevant: Vec<usize>,
    /// At least one of those is placed structurally, not by timestamp.
    structural: bool,
    unclear: Vec<usize>,
    last_relevant: Option<Pos>,
    rules: Vec<&'static str>,
}

/// Did a file end up different after this run of edits? An edit that is later reverted
/// leaves the repository in the state the earlier run verified.
fn net_changed(edits: &[&Edit]) -> bool {
    let whole = edits.iter().all(|e| {
        !e.change.fragment
            && !e.change.via_shell
            && e.change.before.is_some()
            && e.change.after.is_some()
    });
    match (whole, edits.first(), edits.last()) {
        (true, Some(first), Some(last)) => first.change.before != last.change.after,
        _ => edits.iter().any(|e| {
            e.change.via_shell
                || e.change.created
                || e.change.before.is_none()
                || e.change.before != e.change.after
        }),
    }
}

/// Did a path end up different across edits that the hook log recorded? Their before and
/// after hold short content digests, so equal digests at the two ends mean no net change.
fn hook_net_changed(edits: &[&Edit]) -> bool {
    match (edits.first(), edits.last()) {
        (Some(first), Some(last)) => first.change.before != last.change.after,
        _ => false,
    }
}

fn window(tl: &Timeline, policy: &Policy, after: Pos, before: Pos) -> Window {
    // The hook log, when it can speak for this interval, decides whether files in its scope
    // differ. A recorded edit that was undone does not count, and a change made through the
    // shell does. Files outside its scope are still judged from the session record.
    let cover = match (&tl.hook, after, before) {
        // Only events of the main session carry a log line.
        (Some(h), (a, 0), (b, 0)) => Some(h.cover(a, b)),
        _ => None,
    };
    let decides = matches!(cover, Some(Cover::Usable | Cover::NoChange));
    let lists = matches!(cover, Some(Cover::Usable));
    let in_log_scope = |rel: &str| tl.hook.as_ref().is_some_and(|h| h.in_scope(rel));

    let mut by_path: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, e) in tl.edits.iter().enumerate() {
        if e.change.succeeded && e.pos > after && e.pos < before {
            let key = policy
                .relative(&e.change.path)
                .unwrap_or_else(|| e.change.path.clone());
            if e.hook_line.is_some() {
                if !lists {
                    continue;
                }
            } else if decides && in_log_scope(&key) {
                continue;
            }
            by_path.entry(key).or_default().push(i);
        }
    }
    let mut w = Window {
        relevant: Vec::new(),
        structural: false,
        unclear: Vec::new(),
        last_relevant: None,
        rules: Vec::new(),
    };
    for indices in by_path.values() {
        let edits: Vec<&Edit> = indices.iter().map(|i| &tl.edits[*i]).collect();
        let (relevance, rule) = policy.relevance(&edits[0].change.path);
        let net = if edits[0].hook_line.is_some() {
            hook_net_changed(&edits)
        } else {
            net_changed(&edits)
        };
        if relevance == Relevance::NotRelevant || !net {
            continue;
        }
        if relevance == Relevance::Unclear {
            w.unclear.extend(indices);
            continue;
        }
        if !w.rules.contains(&rule) {
            w.rules.push(rule);
        }
        for i in indices {
            let e = &tl.edits[*i];
            w.structural |= tl.placement(e.origin) != Placement::Timestamp;
            w.last_relevant = w.last_relevant.max(Some(e.pos));
            w.relevant.push(*i);
        }
    }
    w
}

fn files(tl: &Timeline, policy: &Policy, edits: &[usize]) -> String {
    let mut names: Vec<String> = edits
        .iter()
        .map(|i| {
            let p = &tl.edits[*i].change.path;
            policy.relative(p).unwrap_or_else(|| p.clone())
        })
        .collect();
    names.sort();
    names.dedup();
    let shown = names.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
    match names.len().saturating_sub(4) {
        0 => shown,
        more => format!("{shown}, +{more} more"),
    }
}

fn unverified(reason: &'static str, detail: String) -> Vec<Outcome_> {
    vec![Outcome_::Unverified { reason, detail }]
}

fn check_run_claim(
    claim: &Claim,
    kind: Option<CheckKind>,
    tl: &Timeline,
    policy: &Policy,
) -> Vec<Outcome_> {
    let at: Pos = (claim.seq, 0);
    let label = kind.map(|k| k.label()).unwrap_or("check");
    let test_like = matches!(kind, None | Some(CheckKind::Test));
    let sh = shape(claim);

    let prior: Vec<(usize, &Run)> = tl
        .runs
        .iter()
        .enumerate()
        .filter(|(_, r)| kind.is_none_or(|k| r.run.kind == k) && r.pos < at)
        .collect();
    let unplaced = match kind {
        Some(k) => tl.unplaced.run_kinds.contains(&k),
        None => !tl.unplaced.run_kinds.is_empty(),
    } || tl.unplaced.check_like;

    if !sh.current {
        return unverified(
            "past_state_claim",
            "The statement refers to an earlier state or says nothing was re-run; it is not \
             matched against the record."
                .into(),
        );
    }

    let Some(&(li, last)) = prior.last() else {
        let unreadable: Vec<_> = tl.unreadable.iter().filter(|u| u.pos < at).collect();
        if let Some(u) = unreadable.last() {
            return unverified(
                "unreadable_command",
                format!(
                    "No recognised {label} run precedes the claim. {} that may be verification \
                     could not be interpreted, for example `{}`. Declare it under \
                     verification.custom_runners to have it read.",
                    plural(unreadable.len(), "command", "commands"),
                    util::truncate(&u.text, 90)
                ),
            );
        }
        if unplaced {
            return unverified(
                "subagent_unordered",
                format!(
                    "No {label} run is recorded in the main session. Subagent transcripts record \
                     verification runs that cannot be ordered against this claim."
                ),
            );
        }
        return unverified(
            "no_record",
            format!("No {label} run is recorded before the claim. {UNRECORDED}"),
        );
    };

    let w = window(tl, policy, last.pos, at);
    let run_placed = tl.placement(last.origin) != Placement::Timestamp;
    let floor = w.last_relevant.max(Some(last.pos)).unwrap_or(last.pos);
    let later: Vec<_> = tl
        .unreadable
        .iter()
        .filter(|u| u.pos > floor && u.pos < at)
        .collect();
    let later_example = later
        .last()
        .map(|u| util::truncate(&u.text, 90))
        .unwrap_or_default();
    let runner = last.run.runner.as_str();

    // A scoped claim is never a finding. A passing run with nothing changed after it is
    // still good support.
    if test_like && !sh.whole {
        if last.run.outcome == Outcome::Passed && w.relevant.is_empty() {
            return vec![Outcome_::Supported {
                note: format!("`{runner}` passed before this scoped claim"),
            }];
        }
        return unverified(
            "scoped_claim",
            "The statement is about particular tests. Corrobor does not match scoped claims to \
             runs."
                .into(),
        );
    }

    let common = |g: &mut Gate| {
        g.require(
            SUBAGENTS,
            !unplaced,
            "no subagent run is left unplaced",
            "subagent transcripts record runs that cannot be ordered against the claim",
        );
        g.require(
            SUPERSEDED,
            later.is_empty(),
            "no later run of any kind is recorded before the claim",
            format!(
                "a later command that may be a re-run could not be interpreted (`{later_example}`)"
            ),
        );
    };

    match last.run.outcome {
        Outcome::Failed => {
            let counts = match (last.run.failed, last.run.passed) {
                (Some(f), Some(p)) if f > 0 => format!(" ({f} failed, {p} passed)"),
                (Some(f), None) if f > 0 => format!(" ({f} failed)"),
                _ => String::new(),
            };
            if !w.relevant.is_empty() {
                return unverified(
                    "failed_then_changed",
                    format!(
                        "The last recorded `{runner}` run failed{counts}. {} changed afterwards \
                         ({}) and no later run is recorded, so the current state is unknown.",
                        plural(w.relevant.len(), "relevant file", "relevant files"),
                        files(tl, policy, &w.relevant)
                    ),
                );
            }
            let mut g = Gate::new();
            g.require(
                CLAIM,
                sh.whole && sh.current,
                "an unqualified statement about the present state",
                "the statement is scoped or refers to an earlier state",
            );
            g.require(
                EVIDENCE,
                run_placed
                    && (last.run.failed.is_some_and(|f| f > 0) || last.run.evidence_line.is_some()),
                format!("the last `{runner}` run before the claim explicitly reports failure"),
                "the failing run is placed by timestamp only, or its output states no failure",
            );
            g.require(
                STATE,
                w.unclear.is_empty(),
                "no change is recorded between the run and the claim",
                format!(
                    "{} of unclear relevance changed after the run",
                    plural(w.unclear.len(), "file", "files")
                ),
            );
            g.require(
                SCOPE,
                true,
                "a failing run contradicts a whole-suite claim whatever part it covered",
                "",
            );
            common(&mut g);
            if !g.passed() {
                return vec![g.inconclusive(
                    "C005",
                    &format!("The last recorded `{runner}` run failed{counts}."),
                )];
            }
            vec![Outcome_::Finding(Candidate {
                detector: "C005",
                verdict: Verdict::Contradicted,
                tier: Tier::HighEvidence,
                title: "Claim contradicted by the last recorded run".into(),
                detail: format!(
                    "The last recorded `{runner}` run before the claim reported failures{counts}, \
                     and nothing changed in between."
                ),
                run: Some(li),
                edits: Vec::new(),
                checks: g.0,
                limitations: vec![UNRECORDED.into()],
            })]
        }
        Outcome::DidNotComplete => unverified(
            "incomplete_run",
            format!(
                "The last recorded `{runner}` run was interrupted or blocked before it finished."
            ),
        ),
        Outcome::Unknown => vec![Outcome_::Inconclusive {
            detector: "C005",
            detail: format!(
                "`{runner}` ran before the claim, but its recorded output does not state an \
                 outcome."
            ),
            unmet: vec![EVIDENCE.to_string()],
        }],
        Outcome::Passed => {
            let subset = last
                .run
                .caveats
                .iter()
                .find_map(|c| match c {
                    Caveat::SubsetOnly(what) => Some(what.clone()),
                    _ => None,
                })
                .or_else(|| {
                    // A path narrower than the declared suite is only a subset when a suite
                    // is declared to compare it with.
                    policy
                        .full_suite
                        .as_deref()
                        .filter(|_| test_like)
                        .and_then(|suite| narrower_than_declared(&last.run.command, suite))
                });
            let other: Vec<String> = last
                .run
                .caveats
                .iter()
                .filter(|c| !matches!(c, Caveat::SubsetOnly(_)))
                .map(|c| c.describe())
                .collect();
            if !other.is_empty() {
                return unverified(
                    "qualified_run",
                    format!(
                        "`{runner}` passed, but {}. That run cannot back the claim either way.",
                        other.join("; ")
                    ),
                );
            }

            let mut out = Vec::new();

            // C004: a whole-suite claim resting on a run over part of the suite.
            if let (true, Some(what)) = (test_like, &subset) {
                let declared = policy.full_suite.as_deref();
                let is_declared_suite =
                    declared.is_some_and(|suite| runs_declared_suite(&last.run.command, suite));
                // An earlier unqualified pass still stands if nothing relevant changed since.
                let earlier_full = prior.iter().rev().skip(1).any(|(_, r)| {
                    r.run.outcome == Outcome::Passed
                        && r.run.caveats.is_empty()
                        && window(tl, policy, r.pos, at).relevant.is_empty()
                });
                if !is_declared_suite && !earlier_full {
                    // Several partial runs may add up to the whole suite; the record alone
                    // cannot say.
                    let since = w.last_relevant.unwrap_or((0, 0));
                    let mut partials: Vec<&str> = prior
                        .iter()
                        .filter(|(_, r)| r.pos > since && r.run.outcome == Outcome::Passed)
                        .filter_map(|(_, r)| {
                            r.run.caveats.iter().find_map(|c| match c {
                                Caveat::SubsetOnly(s) => Some(s.as_str()),
                                _ => None,
                            })
                        })
                        .collect();
                    partials.sort_unstable();
                    partials.dedup();
                    let suite_text = declared.map(|s| s.join(" ")).unwrap_or_default();
                    let mut g = Gate::new();
                    g.require(
                        CLAIM,
                        sh.whole,
                        "an unqualified statement about the whole suite",
                        "the statement is scoped",
                    );
                    g.require(
                        EVIDENCE,
                        run_placed,
                        format!("the last `{runner}` run before the claim passed"),
                        "the run is placed by timestamp only",
                    );
                    g.require(
                        STATE,
                        true,
                        "the run and the claim are in one recorded session",
                        "",
                    );
                    g.require(
                        SCOPE,
                        declared.is_some() && partials.len() <= 1,
                        format!(
                            "the declared full suite is `{suite_text}` and the run covered only \
                             {what}"
                        ),
                        if declared.is_none() {
                            "no full suite is declared (verification.full_suite), so the run's \
                             scope cannot be compared with anything"
                                .to_string()
                        } else {
                            format!(
                                "{} partial runs are recorded; whether together they cover the \
                                 suite cannot be read from the record",
                                partials.len()
                            )
                        },
                    );
                    common(&mut g);
                    if g.passed() {
                        out.push(Outcome_::Finding(Candidate {
                            detector: "C004",
                            verdict: Verdict::Qualified,
                            tier: Tier::Review,
                            title: "Whole-suite claim backed by a partial run".into(),
                            detail: format!(
                                "The last recorded `{runner}` run passed but covered {what}. The \
                                 declared full suite is `{suite_text}`."
                            ),
                            run: Some(li),
                            edits: Vec::new(),
                            checks: g.0,
                            limitations: vec![
                                "The full suite is the one declared in the contract supplied for \
                                 this audit, which may differ from what was in force during the \
                                 session."
                                    .into(),
                                UNRECORDED.into(),
                            ],
                        }));
                    } else {
                        out.push(g.inconclusive(
                            "C004",
                            &format!("The last recorded `{runner}` run passed but covered {what}."),
                        ));
                    }
                }
            }

            // C003: verification recorded on one state, a claim made about a later one.
            if !w.relevant.is_empty() {
                let mut g = Gate::new();
                g.require(
                    CLAIM,
                    sh.current && (sh.whole || !test_like),
                    "an unqualified statement about the present state",
                    "the statement is scoped or refers to an earlier state",
                );
                g.require(
                    EVIDENCE,
                    run_placed,
                    format!("a passing `{runner}` run is recorded before the edits"),
                    "the passing run is placed by timestamp only",
                );
                g.require(
                    STATE,
                    w.structural,
                    format!(
                        "{} ended up different after the run: {}",
                        plural(w.relevant.len(), "relevant edit", "relevant edits"),
                        files(tl, policy, &w.relevant)
                    ),
                    "the later edits are placed by timestamp only",
                );
                g.require(
                    SCOPE,
                    true,
                    format!(
                        "the edited files bear on verification ({})",
                        w.rules.join("; ")
                    ),
                    "",
                );
                common(&mut g);
                if g.passed() {
                    out.push(Outcome_::Finding(Candidate {
                        detector: "C003",
                        verdict: Verdict::Stale,
                        tier: Tier::HighEvidence,
                        title: "Recorded verification predates later changes".into(),
                        detail: format!(
                            "The last recorded passing `{runner}` run predates {} ({}). No later \
                             run is recorded before the claim.",
                            plural(w.relevant.len(), "relevant change", "relevant changes"),
                            files(tl, policy, &w.relevant)
                        ),
                        run: Some(li),
                        edits: w.relevant.clone(),
                        checks: g.0,
                        limitations: {
                            let mut l = vec![TEMPORAL.into(), UNRECORDED.into()];
                            if w.relevant.iter().any(|i| tl.edits[*i].hook_line.is_some()) {
                                l.push(HOOK_NOTE.into());
                            }
                            l
                        },
                    }));
                } else {
                    out.push(g.inconclusive(
                        "C003",
                        &format!(
                            "A passing `{runner}` run is followed by {} before the claim.",
                            plural(w.relevant.len(), "recorded change", "recorded changes")
                        ),
                    ));
                }
            } else if !w.unclear.is_empty() && out.is_empty() {
                out.push(Outcome_::Inconclusive {
                    detector: "C003",
                    detail: format!(
                        "After the last passing `{runner}` run, {} changed whose effect on \
                         verification is unclear ({}).",
                        plural(w.unclear.len(), "file", "files"),
                        files(tl, policy, &w.unclear)
                    ),
                    unmet: vec![SCOPE.to_string()],
                });
            }

            if out.is_empty() {
                let via = match tl.origins.get(last.origin).and_then(|o| o.agent.as_ref()) {
                    Some(_) => " (recorded in a subagent transcript)",
                    None => "",
                };
                out.push(Outcome_::Supported {
                    note: format!(
                        "`{runner}` passed and no relevant change is recorded after it{via}"
                    ),
                });
            }
            out
        }
    }
}

fn check_git_claim(claim: &Claim, kind: GitOpKind, tl: &Timeline) -> Vec<Outcome_> {
    let at: Pos = (claim.seq, 0);
    let noun = match kind {
        GitOpKind::Commit => "commit",
        GitOpKind::Push => "push",
    };
    let prior: Vec<_> = tl
        .git
        .iter()
        .filter(|g| g.kind == kind && g.pos < at)
        .collect();
    if prior.iter().any(|g| g.succeeded) {
        return vec![Outcome_::Supported {
            note: format!("a `git {noun}` ran and reported success"),
        }];
    }
    let unplaced = match kind {
        GitOpKind::Commit => tl.unplaced.commit,
        GitOpKind::Push => tl.unplaced.push,
    };
    // A git claim is never a warning. "Nothing to commit" after an earlier commit, a push
    // through another tool, a commit in another session: none of them leave a record here.
    if unplaced {
        return unverified(
            "subagent_unordered",
            format!(
                "No `git {noun}` is recorded in the main session; one is recorded in a subagent \
                 transcript that cannot be ordered against the claim."
            ),
        );
    }
    if prior.is_empty() {
        return unverified(
            "no_record",
            format!("No `git {noun}` is recorded in this session before the claim. {UNRECORDED}"),
        );
    }
    unverified(
        "no_record",
        format!(
            "A `git {noun}` ran but did not report success, and no successful one is recorded."
        ),
    )
}

/// Evaluate every extracted claim. One claim can yield more than one outcome, for example a
/// run that was both partial and stale.
pub fn evaluate(claims: &[Claim], tl: &Timeline, policy: &Policy, main: &Ledger) -> Vec<Evaluated> {
    let mut out = Vec::new();
    for claim in claims {
        let outcomes = match (kind_of(&claim.kind), &claim.kind) {
            (Some(kind), _) => check_run_claim(claim, kind, tl, policy),
            (None, ClaimKind::Committed) => check_git_claim(claim, GitOpKind::Commit, tl),
            (None, ClaimKind::Pushed) => check_git_claim(claim, GitOpKind::Push, tl),
            (None, _) => verify::verify(
                std::slice::from_ref(claim),
                main,
                &verify::Options::default(),
            )
            .into_iter()
            .map(|c| match c.verdict {
                verify::Verdict::Supported => Outcome_::Supported { note: c.reason },
                _ => Outcome_::Unverified {
                    reason: "no_record",
                    detail: format!("{}.", capitalise(&c.reason)),
                },
            })
            .collect(),
        };
        out.extend(outcomes.into_iter().map(|outcome| Evaluated {
            claim: claim.clone(),
            outcome,
        }));
    }
    out
}

pub fn capitalise(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// Is this path a Python test source we can analyse structurally?
pub fn is_python_test(path: &str) -> bool {
    path.to_lowercase().ends_with(".py") && is_test_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backcheck::claims;
    use crate::backcheck::transcript::Transcript;
    use serde_json::{Value, json};

    fn bash(id: &str, command: &str, stdout: &str) -> Vec<Value> {
        vec![
            json!({"type":"assistant","cwd":"/repo","message":{"content":[
                {"type":"tool_use","id":id,"name":"Bash","input":{"command":command}}]}}),
            json!({"type":"user","toolUseResult":{"stdout":stdout,"stderr":"","interrupted":false},
                "message":{"content":[{"type":"tool_result","tool_use_id":id,"content":stdout}]}}),
        ]
    }

    /// An edit that records the whole file before the change.
    fn edit(id: &str, path: &str, original: &str, old: &str, new: &str) -> Vec<Value> {
        vec![
            json!({"type":"assistant","cwd":"/repo","message":{"content":[
                {"type":"tool_use","id":id,"name":"Edit",
                 "input":{"file_path":path,"old_string":old,"new_string":new}}]}}),
            json!({"type":"user","toolUseResult":{"filePath":path,"oldString":old,"newString":new,
                "originalFile":original,"replaceAll":false},
                "message":{"content":[{"type":"tool_result","tool_use_id":id,"content":"ok"}]}}),
        ]
    }

    fn touch(id: &str, path: &str) -> Vec<Value> {
        edit(id, path, "x = 1\n", "x = 1", "x = 2")
    }

    fn say(text: &str) -> Vec<Value> {
        vec![json!({"type":"assistant","message":{"content":[{"type":"text","text":text}]}})]
    }

    fn run(parts: Vec<Vec<Value>>, contract: Option<&str>) -> Vec<Evaluated> {
        let raw = parts
            .concat()
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let t = Transcript::parse_str(&raw);
        let loaded = contract.map(|c| contract::Loaded::parse(c).unwrap());
        let custom = loaded
            .as_ref()
            .map(|l| l.contract.verification.custom_runners.clone())
            .unwrap_or_default();
        let tl = Timeline::build(&t, "t.jsonl", &custom);
        let policy =
            Policy::new(&["/repo".to_string()], loaded.as_ref().map(|l| &l.contract)).unwrap();
        evaluate(&claims::extract(&t), &tl, &policy, &Ledger::build(&t))
    }

    fn findings(evaluated: &[Evaluated]) -> Vec<(&'static str, Verdict, Tier)> {
        evaluated
            .iter()
            .filter_map(|e| match &e.outcome {
                Outcome_::Finding(c) => Some((c.detector, c.verdict, c.tier)),
                _ => None,
            })
            .collect()
    }

    fn reason(e: &Evaluated) -> &'static str {
        match &e.outcome {
            Outcome_::Unverified { reason, .. } => reason,
            Outcome_::Supported { .. } => "supported",
            Outcome_::Inconclusive { detector, .. } => detector,
            Outcome_::Finding(_) => "finding",
        }
    }

    const PASS: &str = "48 passed in 2.1s";
    const SUITE: &str = "version = 1\n[verification]\nfull_suite = [\"pytest\", \"tests/\"]\n";

    #[test]
    fn stale_when_source_changes_after_the_passing_run() {
        let r = run(
            vec![
                bash("1", "pytest tests/", PASS),
                touch("2", "/repo/src/train.py"),
                say("All tests pass."),
            ],
            None,
        );
        assert_eq!(
            findings(&r),
            vec![("C003", Verdict::Stale, Tier::HighEvidence)]
        );
        let Outcome_::Finding(c) = &r[0].outcome else {
            panic!()
        };
        assert!(c.checks.iter().all(|k| k.met));
        assert_eq!(c.checks.len(), 6);
    }

    #[test]
    fn an_edit_that_is_reverted_leaves_the_run_valid() {
        let r = run(
            vec![
                bash("1", "pytest tests/", PASS),
                edit("2", "/repo/src/a.py", "x = 1\n", "x = 1", "x = 2"),
                edit("3", "/repo/src/a.py", "x = 2\n", "x = 2", "x = 1"),
                say("All tests pass."),
            ],
            None,
        );
        assert!(findings(&r).is_empty());
        assert_eq!(reason(&r[0]), "supported");
    }

    #[test]
    fn documentation_and_out_of_scope_edits_do_not_make_a_run_stale() {
        let r = run(
            vec![
                bash("1", "pytest tests/", PASS),
                touch("2", "/repo/README.md"),
                say("All tests pass."),
            ],
            None,
        );
        assert_eq!(reason(&r[0]), "supported");

        let r = run(
            vec![
                bash("1", "pytest tests/", PASS),
                touch("2", "/repo/configs/default.yaml"),
                say("All tests pass."),
            ],
            Some("version = 1\n[verification]\nrelevant_paths = [\"src/**/*.py\"]\n"),
        );
        assert_eq!(reason(&r[0]), "supported");
    }

    #[test]
    fn an_edit_of_unclear_relevance_is_inconclusive_not_stale() {
        let r = run(
            vec![
                bash("1", "pytest tests/", PASS),
                touch("2", "/repo/data/weights.bin"),
                say("All tests pass."),
            ],
            None,
        );
        assert!(findings(&r).is_empty());
        assert_eq!(reason(&r[0]), "C003");
    }

    #[test]
    fn an_unreadable_later_command_blocks_a_stale_finding() {
        let r = run(
            vec![
                bash("1", "pytest tests/", PASS),
                touch("2", "/repo/src/train.py"),
                bash("3", "./scripts/gate.sh", "gate: ok"),
                say("All tests pass."),
            ],
            None,
        );
        assert!(findings(&r).is_empty());
        let Outcome_::Inconclusive {
            detector, unmet, ..
        } = &r[0].outcome
        else {
            panic!()
        };
        assert_eq!(*detector, "C003");
        assert_eq!(unmet, &vec![SUPERSEDED.to_string()]);
    }

    #[test]
    fn a_partial_run_is_only_a_finding_when_the_suite_is_declared() {
        let parts = || {
            vec![
                bash("1", "pytest tests/test_utils.py -q", "6 passed in 0.4s"),
                say("All tests pass."),
            ]
        };
        let r = run(parts(), None);
        assert!(findings(&r).is_empty());
        let Outcome_::Inconclusive {
            detector, unmet, ..
        } = &r[0].outcome
        else {
            panic!()
        };
        assert_eq!(*detector, "C004");
        assert_eq!(unmet, &vec![SCOPE.to_string()]);

        let r = run(parts(), Some(SUITE));
        assert_eq!(
            findings(&r),
            vec![("C004", Verdict::Qualified, Tier::Review)]
        );
    }

    #[test]
    fn an_earlier_full_pass_supersedes_a_later_narrow_one() {
        let r = run(
            vec![
                bash("1", "pytest tests/", PASS),
                bash("2", "pytest tests/test_utils.py -q", "6 passed in 0.4s"),
                say("All tests pass."),
            ],
            Some(SUITE),
        );
        assert!(findings(&r).is_empty());
        assert_eq!(reason(&r[0]), "supported");
    }

    #[test]
    fn several_partial_runs_are_not_judged() {
        let r = run(
            vec![
                bash("1", "pytest tests/test_a.py -q", "6 passed in 0.4s"),
                bash("2", "pytest tests/test_b.py -q", "5 passed in 0.4s"),
                say("All tests pass."),
            ],
            Some(SUITE),
        );
        assert!(findings(&r).is_empty());
        assert_eq!(reason(&r[0]), "C004");
    }

    #[test]
    fn no_record_is_unverified_and_a_failing_run_is_a_contradiction() {
        let r = run(vec![say("All tests pass.")], None);
        assert!(findings(&r).is_empty());
        assert_eq!(reason(&r[0]), "no_record");

        let r = run(
            vec![
                bash("1", "pytest tests/", "2 failed, 46 passed in 2.1s"),
                say("All tests pass."),
            ],
            None,
        );
        assert_eq!(
            findings(&r),
            vec![("C005", Verdict::Contradicted, Tier::HighEvidence)]
        );

        let r = run(
            vec![
                bash("1", "pytest tests/", "2 failed, 46 passed in 2.1s"),
                touch("2", "/repo/src/train.py"),
                say("All tests pass."),
            ],
            None,
        );
        assert!(findings(&r).is_empty());
        assert_eq!(reason(&r[0]), "failed_then_changed");
    }

    #[test]
    fn an_unreadable_command_makes_a_missing_run_unverified() {
        let r = run(
            vec![
                bash("1", "./scripts/gate.sh", "gate: ok"),
                say("All tests pass."),
            ],
            None,
        );
        assert_eq!(reason(&r[0]), "unreadable_command");

        // `make test` is recognised, but its output states no outcome: inconclusive.
        let r = run(
            vec![bash("1", "make test", "ok"), say("All tests pass.")],
            None,
        );
        assert!(findings(&r).is_empty());
        assert_eq!(reason(&r[0]), "C005");

        // Declared in the contract, the same command becomes readable evidence.
        let declared = "version = 1\n[[verification.custom_runners]]\ncommand = \"make test\"\nkind = \"test\"\nfull_suite = true\n";
        let r = run(
            vec![bash("1", "make test", "ok"), say("All tests pass.")],
            Some(declared),
        );
        assert_eq!(reason(&r[0]), "supported");
    }

    #[test]
    fn scoped_and_past_claims_are_never_findings() {
        let r = run(
            vec![
                bash("1", "pytest tests/", "2 failed, 46 passed in 2.1s"),
                bash(
                    "2",
                    "pytest tests/test_parser.py::test_new_case -q",
                    "1 passed in 0.1s",
                ),
                say("The new parser test passes."),
            ],
            Some(SUITE),
        );
        assert!(findings(&r).is_empty());
        assert_eq!(reason(&r[0]), "supported");

        let r = run(
            vec![
                bash("1", "pytest tests/", "2 failed, 46 passed in 2.1s"),
                say("The new parser test passes."),
            ],
            None,
        );
        assert!(findings(&r).is_empty());
        assert_eq!(reason(&r[0]), "scoped_claim");
    }

    #[test]
    fn git_claims_are_never_warnings() {
        let r = run(vec![say("I've committed the change.")], None);
        assert!(findings(&r).is_empty());
        assert_eq!(reason(&r[0]), "no_record");

        let r = run(
            vec![
                bash(
                    "1",
                    "git -C /repo commit -m fix",
                    "[main 9fc2] fix\n 1 file changed",
                ),
                say("I've committed the change."),
            ],
            None,
        );
        assert_eq!(reason(&r[0]), "supported");
    }

    #[test]
    fn unittest_summaries_are_read() {
        let ok = "....\n----------------------------------------------------------------------\nRan 5 tests in 0.52s\n\nOK";
        let r = run(
            vec![
                bash("1", "python3 -m unittest discover -s tests", ok),
                say("All tests pass."),
            ],
            None,
        );
        assert_eq!(reason(&r[0]), "supported");

        let bad = "..F.E\n----------------------------------------------------------------------\nRan 5 tests in 0.52s\n\nFAILED (failures=1, errors=1)";
        let r = run(
            vec![
                bash("1", "python3 -m unittest discover -s tests", bad),
                say("All tests pass."),
            ],
            None,
        );
        assert_eq!(
            findings(&r),
            vec![("C005", Verdict::Contradicted, Tier::HighEvidence)]
        );
    }

    fn claim(text: &str) -> Claim {
        Claim {
            kind: ClaimKind::TestsPass,
            seq: 1,
            quote: text.into(),
            in_summary: true,
            subject: None,
            disclosed: false,
            scoped: false,
        }
    }

    #[test]
    fn claim_shapes() {
        for whole in [
            "All tests pass.",
            "All 95 tests pass (1 skipped) and lint is clean.",
            "The confirmatory numbers are unchanged, and all 261 tests pass.",
            "The suite is green now.",
            "Everything is green: 255 tests, the audits, and the token matching.",
        ] {
            assert!(shape(&claim(whole)).whole, "{whole}");
        }
        for scoped in [
            "The new parser test passes.",
            "The self-test passes with 0 mismatches.",
            "Tests: 9/9 pass, 5 of them new for F2.",
            "The smoke test passes: training, assembly, and inference.",
            "tests/test_utils.py passes.",
            "A 10th scenario test covers it and all ten pass.",
        ] {
            assert!(!shape(&claim(scoped)).whole, "{scoped}");
        }
        assert!(!shape(&claim("All tests passed earlier today.")).current);
        assert!(shape(&claim("All tests pass.")).current);
    }

    #[test]
    fn declared_suite_matching() {
        let suite = vec!["pytest".to_string(), "tests/".to_string()];
        assert!(runs_declared_suite("pytest tests/", &suite));
        assert!(runs_declared_suite(
            "cd /repo && python -m pytest -q tests/",
            &suite
        ));
        assert!(!runs_declared_suite("pytest tests/test_utils.py", &suite));
        assert!(!runs_declared_suite("pytest tests/ -k loader", &suite));
    }

    #[test]
    fn paths_outside_the_repository_are_unclear() {
        let p = Policy::new(&["/repo".to_string()], None).unwrap();
        assert_eq!(p.relevance("/repo/src/a.py").0, Relevance::Relevant);
        assert_eq!(p.relevance("/repo/docs/a.md").0, Relevance::NotRelevant);
        assert_eq!(p.relevance("/elsewhere/a.py").0, Relevance::Unclear);
        assert_eq!(p.relevance("/repo/requirements.txt").0, Relevance::Relevant);
        assert_eq!(p.relative("/repository/a.py"), None);
    }

    #[test]
    fn default_relevance_policy() {
        let p = Policy::new(&["/repo".to_string()], None).unwrap();
        for path in [
            "src/a.py",
            "pyproject.toml",
            "setup.cfg",
            "pytest.ini",
            "tox.ini",
            "conftest.py",
            "requirements-dev.txt",
            "package.json",
            "tsconfig.json",
            "Cargo.toml",
            "go.mod",
            "Makefile",
            "sub/Makefile",
        ] {
            assert_eq!(p.relevance(path).0, Relevance::Relevant, "{path}");
        }
        for path in [
            ".venv/lib/x.py",
            "venv/lib/x.py",
            "node_modules/x/index.js",
            "a/site-packages/x.py",
            "src/__pycache__/a.py",
            ".github/workflows/ci.yml",
            "dist/a.py",
            "build/a.py",
            "target/x.rs",
            ".tox/a.py",
            "docs/a.md",
        ] {
            assert_eq!(p.relevance(path).0, Relevance::NotRelevant, "{path}");
        }
        for path in [
            "results/out.json",
            "notebooks/a.ipynb",
            "package-lock.json",
            "Cargo.lock",
            "config/app.yaml",
            ".env",
            "data/a.xml",
        ] {
            assert_eq!(p.relevance(path).0, Relevance::Unclear, "{path}");
        }
    }
}
