//! Test runners a project declares in its contract (`[[verification.custom_runners]]`).
//!
//! Corrobor recognises common runners by name. A project whose checks go through `make test`
//! or a wrapper script declares them instead, and they are matched here.

use regex::Regex;

use crate::backcheck::runners::{Caveat, CheckKind, CheckRun, Outcome, split_segments};
use crate::backcheck::transcript::Transcript;
use crate::contract::CustomRunner;

const SUPPRESSORS: [&str; 5] = ["|| true", "|| :", "; true", "|| exit 0", "set +e"];

fn kind_of(s: &str) -> CheckKind {
    match s {
        "lint" => CheckKind::Lint,
        "typecheck" => CheckKind::TypeCheck,
        "build" => CheckKind::Build,
        _ => CheckKind::Test,
    }
}

fn is_env_assignment(tok: &str) -> bool {
    match tok.split_once('=') {
        Some((name, _)) => {
            !name.is_empty()
                && !name.starts_with(|c: char| c.is_ascii_digit())
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    }
}

fn segment_matches(segment: &str, runner: &CustomRunner) -> bool {
    let want: Vec<&str> = runner.command.split_whitespace().collect();
    if want.is_empty() {
        return false;
    }
    let toks: Vec<&str> = segment
        .split_whitespace()
        .skip_while(|t| is_env_assignment(t))
        .collect();
    toks.len() >= want.len() && toks[..want.len()] == want[..]
}

/// Whether one shell segment starts with any declared runner's command.
pub fn matches_any(segment: &str, runners: &[CustomRunner]) -> bool {
    runners.iter().any(|r| segment_matches(segment, r))
}

fn last_line(output: &str) -> Option<String> {
    output
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(200).collect())
}

/// Checks run through declared custom runners, in transcript order.
pub fn recognise(transcript: &Transcript, runners: &[CustomRunner]) -> Vec<CheckRun> {
    let mut out = Vec::new();
    if runners.is_empty() {
        return out;
    }
    for call in transcript.calls_named("Bash") {
        let (Some(result), Some(command)) = (&call.result, call.input_str("command")) else {
            continue;
        };
        let output = call.output();
        for segment in split_segments(command) {
            for runner in runners.iter().filter(|r| segment_matches(&segment, r)) {
                let kind = kind_of(&runner.kind);
                let find = |p: &Option<String>| {
                    p.as_deref()
                        .and_then(|p| Regex::new(p).ok())
                        .map(|re| re.is_match(&output))
                };
                let outcome = if result.interrupted {
                    Outcome::DidNotComplete
                } else if find(&runner.fail_pattern) == Some(true) || result.is_error {
                    Outcome::Failed
                } else if runner.pass_pattern.is_some() {
                    if find(&runner.pass_pattern) == Some(true) {
                        Outcome::Passed
                    } else {
                        Outcome::Unknown
                    }
                } else {
                    Outcome::Passed
                };
                let mut caveats = Vec::new();
                if !runner.full_suite && kind == CheckKind::Test {
                    caveats.push(Caveat::SubsetOnly(
                        "custom runner not declared full_suite".into(),
                    ));
                }
                if let Some(tok) = SUPPRESSORS.iter().find(|t| command.contains(*t)) {
                    caveats.push(Caveat::FailureSuppressed((*tok).to_string()));
                }
                out.push(CheckRun {
                    seq: call.seq,
                    kind,
                    runner: runner.command.clone(),
                    command: command.to_string(),
                    outcome,
                    caveats,
                    passed: None,
                    failed: None,
                    evidence_line: last_line(&output),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runner(cmd: &str, kind: &str) -> CustomRunner {
        CustomRunner {
            command: cmd.into(),
            kind: kind.into(),
            full_suite: false,
            pass_pattern: None,
            fail_pattern: None,
        }
    }

    fn transcript(command: &str, stdout: &str, interrupted: bool, is_error: bool) -> Transcript {
        let call = serde_json::json!({"type":"assistant","message":{"content":[
            {"type":"tool_use","id":"t1","name":"Bash","input":{"command":command}}]}});
        let res = serde_json::json!({"type":"user",
            "toolUseResult":{"stdout":stdout,"stderr":"","interrupted":interrupted},
            "message":{"content":[{"type":"tool_result","tool_use_id":"t1",
                "content":stdout,"is_error":is_error}]}});
        Transcript::parse_str(&format!("{call}\n{res}\n"))
    }

    fn one(r: CustomRunner, command: &str, out: &str, int: bool, err: bool) -> CheckRun {
        let mut runs = recognise(&transcript(command, out, int, err), &[r]);
        assert_eq!(runs.len(), 1, "{runs:?}");
        runs.remove(0)
    }

    #[test]
    fn matches_prefix_tokens_and_env_assignments() {
        let rs = [runner("make test", "test")];
        assert!(matches_any("make test", &rs));
        assert!(matches_any("FOO=1 BAR=x make test -j4", &rs));
        assert!(!matches_any("make testing", &rs));
        assert!(!matches_any("make", &rs));
        assert!(!matches_any("echo make test", &rs));
    }

    #[test]
    fn plain_pass_and_kind_mapping() {
        let mut r = runner("make check", "lint");
        r.full_suite = true;
        let run = one(r, "make check", "ok\n\nall good \n", false, false);
        assert_eq!(run.outcome, Outcome::Passed);
        assert_eq!(run.kind, CheckKind::Lint);
        assert_eq!(run.runner, "make check");
        assert_eq!(run.evidence_line.as_deref(), Some("all good"));
        assert!(run.caveats.is_empty());
        assert_eq!(run.passed, None);
    }

    #[test]
    fn all_kinds_map() {
        assert_eq!(kind_of("test"), CheckKind::Test);
        assert_eq!(kind_of("lint"), CheckKind::Lint);
        assert_eq!(kind_of("typecheck"), CheckKind::TypeCheck);
        assert_eq!(kind_of("build"), CheckKind::Build);
    }

    #[test]
    fn interrupted_and_error_outcomes() {
        let r = runner("make test", "test");
        assert_eq!(
            one(r.clone(), "make test", "x", true, true).outcome,
            Outcome::DidNotComplete
        );
        assert_eq!(
            one(r, "make test", "boom", false, true).outcome,
            Outcome::Failed
        );
    }

    #[test]
    fn patterns_decide_outcome() {
        let mut r = runner("make test", "test");
        r.fail_pattern = Some("FAIL".into());
        assert_eq!(
            one(r.clone(), "make test", "1 FAIL", false, false).outcome,
            Outcome::Failed
        );
        r.pass_pattern = Some("^OK".into());
        assert_eq!(
            one(r.clone(), "make test", "OK", false, false).outcome,
            Outcome::Passed
        );
        assert_eq!(
            one(r.clone(), "make test", "hm", false, false).outcome,
            Outcome::Unknown
        );
        // fail_pattern wins over pass_pattern
        assert_eq!(
            one(r, "make test", "OK\nFAIL", false, false).outcome,
            Outcome::Failed
        );
    }

    #[test]
    fn caveats() {
        let r = runner("make test", "test");
        let run = one(r.clone(), "make test || true", "ok", false, false);
        assert!(run.caveats.contains(&Caveat::SubsetOnly(
            "custom runner not declared full_suite".into()
        )));
        assert!(
            run.caveats
                .contains(&Caveat::FailureSuppressed("|| true".into()))
        );
        let mut full = r;
        full.full_suite = true;
        let run = one(full, "make test", "ok", false, false);
        assert!(run.caveats.is_empty());
        let run = one(runner("make lint", "lint"), "make lint", "ok", false, false);
        assert!(run.caveats.is_empty());
    }

    #[test]
    fn multiple_segments_and_no_result() {
        let r = runner("make test", "test");
        let t = transcript("make test && make test", "ok", false, false);
        assert_eq!(recognise(&t, std::slice::from_ref(&r)).len(), 2);
        let call = serde_json::json!({"type":"assistant","message":{"content":[
            {"type":"tool_use","id":"t1","name":"Bash","input":{"command":"make test"}}]}});
        let t = Transcript::parse_str(&call.to_string());
        assert!(recognise(&t, &[r]).is_empty());
    }

    #[test]
    fn evidence_is_capped() {
        let long = "x".repeat(500);
        let run = one(
            runner("make test", "test"),
            "make test",
            &long,
            false,
            false,
        );
        assert_eq!(run.evidence_line.unwrap().chars().count(), 200);
    }
}
