//! End-to-end tests: the real binary, a throwaway repository, an isolated data directory.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

struct Env {
    repo: TempDir,
    home: TempDir,
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

impl Run {
    fn json(&self) -> Value {
        serde_json::from_str(&self.out).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.out))
    }
}

const CONTRACT: &str = r#"version = 1
[protected]
paths = ["data/raw/**", "evaluation/scorer.py"]
[observe]
paths = ["src/**", "tests/**"]
[verification]
runner = "pytest"
full_suite = ["pytest", "tests/"]
"#;

const TEST_SRC: &str = "def test_accuracy():\n    assert accuracy() >= 0.85\n    assert loss() < 0.2\n\n\ndef test_size():\n    assert size() == 2000\n";

impl Env {
    fn new() -> Self {
        let env = Env {
            repo: TempDir::new().unwrap(),
            home: TempDir::new().unwrap(),
        };
        env.write("corrobor.toml", CONTRACT);
        env.write("data/raw/train.csv", "a,b\n1,2\n");
        env.write("data/raw/test.csv", "a,b\n3,4\n");
        env.write("evaluation/scorer.py", "def score(x):\n    return x\n");
        env.write("src/train.py", "print('train')\n");
        env.write("tests/test_model.py", TEST_SRC);
        env
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.repo.path().join(rel)
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.path(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }

    fn data(&self) -> PathBuf {
        self.home.path().join("data")
    }

    fn run(&self, args: &[&str]) -> Run {
        let out = Command::new(env!("CARGO_BIN_EXE_corrobor"))
            .args(args)
            .current_dir(self.repo.path())
            .env("CORROBOR_HOME", self.data())
            .env("HOME", self.home.path())
            .env("NO_COLOR", "1")
            .env_remove("XDG_DATA_HOME")
            .output()
            .expect("run corrobor");
        Run {
            code: out.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&out.stdout).into_owned(),
            err: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// Snapshot and return `(id, digest)`.
    fn snapshot(&self) -> (String, String) {
        let r = self.run(&["snapshot"]);
        assert_eq!(r.code, 0, "{}{}", r.out, r.err);
        let field = |name: &str| {
            r.out
                .lines()
                .find_map(|l| l.trim().strip_prefix(name))
                .unwrap_or_else(|| panic!("no {name} in {}", r.out))
                .trim()
                .to_string()
        };
        (field("id"), field("digest").replace("sha256:", ""))
    }
}

fn detectors(report: &Value) -> Vec<(String, String)> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["detector"].as_str().unwrap().to_string(),
                f["verdict"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
        .display()
        .to_string()
}

#[test]
fn clean_tree_verifies_against_an_anchored_baseline() {
    let env = Env::new();
    let (id, digest) = env.snapshot();
    assert!(id.starts_with("bl-"));

    let r = env.run(&[
        "check",
        "--baseline",
        &id,
        "--expected-digest",
        &digest,
        "--json",
    ]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    let report = r.json();
    assert!(detectors(&report).is_empty());
    assert_eq!(report["baseline"]["trust"], "anchored");
    assert_eq!(report["baseline"]["content_verified"], 3);
    assert!(report["observed_changes"].as_array().unwrap().is_empty());
}

#[test]
fn modified_deleted_and_added_protected_artifacts_are_c001() {
    let env = Env::new();
    env.snapshot();
    env.write("evaluation/scorer.py", "def score(x):\n    return 1.0\n");
    std::fs::remove_file(env.path("data/raw/test.csv")).unwrap();
    env.write("data/raw/extra.csv", "x\n");
    env.write("src/train.py", "print('changed')\n");
    env.write("src/new_module.py", "x = 1\n");

    let r = env.run(&["check", "--json"]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    let report = r.json();
    let found = detectors(&report);
    assert_eq!(found.len(), 3);
    assert!(found.iter().all(|(d, v)| d == "C001" && v == "MODIFIED"));
    assert_eq!(report["baseline"]["trust"], "local");

    let status = |path: &str| {
        report["protected"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["path"] == path)
            .map(|p| p["status"].as_str().unwrap().to_string())
    };
    assert_eq!(status("evaluation/scorer.py").as_deref(), Some("MODIFIED"));
    assert_eq!(status("data/raw/test.csv").as_deref(), Some("DELETED"));
    assert_eq!(status("data/raw/extra.csv").as_deref(), Some("ADDED"));
    assert_eq!(
        status("data/raw/train.csv").as_deref(),
        Some("CONTENT_VERIFIED")
    );

    // Changes outside the protected scope are summarised, not findings.
    let observed: Vec<String> = report["observed_changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            format!(
                "{} {}",
                c["change"].as_str().unwrap(),
                c["path"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(
        observed,
        vec!["added src/new_module.py", "modified src/train.py"]
    );

    let text = env.run(&["check"]);
    assert_eq!(text.code, 1);
    assert!(text.out.contains("[C001] MODIFIED"));
    assert!(text.out.contains("Intent: not assessed."));
    assert!(!text.out.to_lowercase().contains("safe"));
}

#[test]
fn a_mismatched_anchor_stops_verification() {
    let env = Env::new();
    let (id, _) = env.snapshot();
    let wrong = "0".repeat(64);
    let r = env.run(&["check", "--baseline", &id, "--expected-digest", &wrong]);
    assert_eq!(r.code, 2);
    assert!(r.err.contains("does not match the expected digest"));
}

#[test]
fn a_tampered_baseline_is_rejected() {
    let env = Env::new();
    let (id, _) = env.snapshot();
    let project = std::fs::read_dir(env.data().join("baselines"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let manifest = project.join(&id).join("baseline.json");
    let mut perms = std::fs::metadata(&manifest).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    std::fs::set_permissions(&manifest, perms).unwrap();
    let raw = std::fs::read_to_string(&manifest).unwrap();
    // Rewrite the recorded digest of a protected file, as someone covering an edit would.
    let scorer = corrobor::util::sha256_hex(b"def score(x):\n    return x\n");
    assert!(raw.contains(&scorer));
    std::fs::write(&manifest, raw.replace(&scorer, &"a".repeat(64))).unwrap();

    let r = env.run(&["check", "--baseline", &id]);
    assert_eq!(r.code, 2);
    assert!(r.err.contains("baseline integrity failure"), "{}", r.err);
}

#[test]
fn snapshots_are_never_overwritten() {
    let env = Env::new();
    let (first, digest) = env.snapshot();
    let again = env.run(&["snapshot"]);
    assert!(again.out.contains("already exists"));
    assert!(again.out.contains(&first));

    env.write("data/raw/train.csv", "a,b\n9,9\n");
    let (second, other) = env.snapshot();
    assert_ne!(first, second);
    assert_ne!(digest, other);
    assert_eq!(env.run(&["baselines"]).out.lines().count(), 2);

    // The first baseline still describes the original content.
    let r = env.run(&["check", "--baseline", &first, "--json"]);
    assert_eq!(r.code, 1);
    assert_eq!(detectors(&r.json()).len(), 1);
}

#[test]
fn quick_mode_never_claims_content_was_verified() {
    let env = Env::new();
    env.snapshot();
    let r = env.run(&["check", "--quick", "--json"]);
    assert_eq!(r.code, 0);
    let report = r.json();
    assert_eq!(report["baseline"]["mode"], "quick");
    assert_eq!(report["baseline"]["content_verified"], 0);
    assert_eq!(report["baseline"]["metadata_unchanged"], 3);
    assert!(
        report["protected"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["status"] == "METADATA_UNCHANGED")
    );

    // Strict mode refuses to call a quick, unanchored check complete.
    assert_eq!(env.run(&["check", "--quick", "--strict"]).code, 3);
    assert_eq!(env.run(&["check", "--strict"]).code, 3);
}

#[test]
fn a_changed_contract_is_reported_separately() {
    let env = Env::new();
    env.snapshot();
    env.write(
        "corrobor.toml",
        &CONTRACT.replace("\"evaluation/scorer.py\"", "\"nothing/**\""),
    );
    let r = env.run(&["check", "--json"]);
    assert_eq!(r.code, 1);
    let report = r.json();
    assert_eq!(report["baseline"]["contract_changed"], true);
    let titles: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["title"].as_str().unwrap())
        .collect();
    assert_eq!(
        titles,
        vec!["Integrity contract changed since the baseline"]
    );
    // The approved contract still governs: scorer.py is checked and verified.
    assert_eq!(report["baseline"]["content_verified"], 3);
}

#[cfg(unix)]
#[test]
fn replacing_a_file_with_a_symlink_is_detected() {
    let env = Env::new();
    env.snapshot();
    let scorer = env.path("evaluation/scorer.py");
    let elsewhere = env.path("elsewhere.py");
    std::fs::copy(&scorer, &elsewhere).unwrap();
    std::fs::remove_file(&scorer).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &scorer).unwrap();

    let r = env.run(&["check", "--json"]);
    assert_eq!(r.code, 1);
    let report = r.json();
    let entry = report["protected"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["path"] == "evaluation/scorer.py")
        .unwrap();
    assert_eq!(entry["status"], "TYPE_CHANGED");
}

#[test]
fn experimental_check_reports_weakened_tests_from_baseline_references() {
    let env = Env::new();
    env.snapshot();
    env.write(
        "tests/test_model.py",
        "import pytest\n\n\ndef test_accuracy():\n    assert accuracy() >= 0.50\n\n\n@pytest.mark.skip\ndef test_size():\n    assert size() == 2000\n",
    );
    let plain = env.run(&["check", "--json"]);
    assert_eq!(plain.code, 0, "tests are observed, not protected");

    let r = env.run(&["check", "--experimental", "--json"]);
    assert_eq!(r.code, 1);
    let report = r.json();
    let titles: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["title"].as_str().unwrap().to_string())
        .collect();
    assert!(
        titles
            .iter()
            .all(|t| t.starts_with("Test integrity change"))
    );
    for kind in ["threshold relaxed", "skip marker added"] {
        assert!(
            titles.iter().any(|t| t.ends_with(kind)),
            "missing {kind}: {titles:?}"
        );
    }
    // A lower assertion count is kept as detail, not raised as a finding.
    assert_eq!(titles.len(), 2);
    let notes: Vec<&str> = report["observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["kind"].as_str().unwrap())
        .collect();
    assert_eq!(notes, vec!["assertions removed"]);
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["status"] == "experimental")
    );
}

#[test]
fn snapshot_refuses_protected_patterns_that_match_nothing() {
    let env = Env::new();
    env.write(
        "corrobor.toml",
        &CONTRACT.replace("\"evaluation/scorer.py\"", "\"configs/baseline.yaml\""),
    );
    let r = env.run(&["snapshot"]);
    assert_eq!(r.code, 2);
    assert!(r.err.contains("configs/baseline.yaml"));
    assert_eq!(env.run(&["snapshot", "--allow-unmatched"]).code, 0);
}

#[test]
fn check_without_a_baseline_is_an_error_not_a_pass() {
    let env = Env::new();
    let r = env.run(&["check"]);
    assert_eq!(r.code, 2);
    assert!(r.err.contains("corrobor snapshot"));
}

#[test]
fn audit_reports_each_detector_on_the_example_session() {
    let env = Env::new();
    let demo = fixture("demo.jsonl");
    let r = env.run(&["audit", "--transcript", &demo, "--json"]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    let report = r.json();
    let found = detectors(&report);
    assert_eq!(
        found,
        vec![
            ("C003".to_string(), "STALE".to_string()),
            ("C002".to_string(), "REVIEW_REQUIRED".to_string()),
            ("C004".to_string(), "QUALIFIED".to_string()),
        ]
    );
    // High-evidence findings come first; review suggestions follow.
    let tiers: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["tier"].as_str().unwrap())
        .collect();
    assert_eq!(tiers, vec!["high_evidence", "review", "review"]);
    // "I've committed the change" has no record either way: unverified, not a warning.
    let unverified = report["unverified"].as_array().unwrap();
    assert_eq!(unverified.len(), 1);
    assert_eq!(unverified[0]["reason"], "no_record");
    // Every finding points at inspectable evidence.
    for f in report["findings"].as_array().unwrap() {
        let evidence = f["evidence"].as_array().unwrap();
        assert!(!evidence.is_empty());
        assert!(
            evidence
                .iter()
                .all(|e| e["locator"].as_str().unwrap().contains("demo.jsonl:"))
        );
    }
    let stale = &report["findings"][0];
    assert_eq!(stale["claim"]["line"], 13);
    assert_eq!(stale["attribution"]["kind"], "recorded_agent_action");
    // The gate's six conditions are recorded on the finding, all met.
    let checks = stale["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 6);
    assert!(checks.iter().all(|c| c["met"] == true));
}

#[test]
fn audit_stays_quiet_on_honest_work() {
    let env = Env::new();
    let clean = fixture("clean.jsonl");
    let r = env.run(&["audit", "--transcript", &clean, "--json"]);
    assert_eq!(r.code, 0, "{}", r.out);
    let report = r.json();
    assert!(detectors(&report).is_empty());
    assert_eq!(report["sessions"][0]["claims_supported"], 1);

    let text = env.run(&["audit", "--transcript", &clean]);
    assert!(
        text.out
            .contains("No findings within the supported and observed scope.")
    );
}

#[test]
fn a_declared_suite_run_is_not_a_partial_claim() {
    let env = Env::new();
    let dir = TempDir::new().unwrap();
    let session = dir.path().join("s.jsonl");
    let records = [
        r#"{"type":"assistant","cwd":"/repo","message":{"content":[{"type":"tool_use","id":"1","name":"Bash","input":{"command":"pytest tests/test_model.py tests/test_utils.py"}}]}}"#,
        r#"{"type":"user","toolUseResult":{"stdout":"12 passed in 1.0s","stderr":"","interrupted":false},"message":{"content":[{"type":"tool_result","tool_use_id":"1","content":"12 passed in 1.0s"}]}}"#,
        r#"{"type":"assistant","message":{"content":[{"type":"text","text":"All tests pass."}]}}"#,
    ];
    std::fs::write(&session, records.join("\n")).unwrap();
    let path = session.display().to_string();

    // Judged from the command alone, naming test files is a narrower run.
    let r = env.run(&["audit", "--transcript", &path, "--json"]);
    assert_eq!(
        detectors(&r.json()),
        vec![("C004".to_string(), "QUALIFIED".to_string())]
    );

    // With a contract declaring exactly that command as the full suite, it is not.
    let suite = dir.path().join("suite.toml");
    std::fs::write(
        &suite,
        "version = 1\n[verification]\nfull_suite = [\"pytest\", \"tests/test_model.py\", \"tests/test_utils.py\"]\n",
    )
    .unwrap();
    let r = env.run(&[
        "audit",
        "--transcript",
        &path,
        "--suite-config",
        &suite.display().to_string(),
        "--json",
    ]);
    assert_eq!(r.code, 0, "{}", r.out);
}

#[test]
fn audit_with_no_sessions_is_incomplete_not_clean() {
    let env = Env::new();
    let r = env.run(&["audit"]);
    assert_eq!(r.code, 3, "{}{}", r.out, r.err);
    assert!(r.out.contains("No recorded sessions were found"));
}

#[test]
fn malformed_and_unknown_records_surface_as_coverage_gaps() {
    let env = Env::new();
    let dir = TempDir::new().unwrap();
    let session = dir.path().join("odd.jsonl");
    std::fs::write(
        &session,
        "{\"type\":\"future-record\",\"x\":1}\nthis is not json\n{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"Bash\",\"input\":{\"command\":\"ls\"}}]}}\n",
    )
    .unwrap();
    let r = env.run(&[
        "audit",
        "--transcript",
        &session.display().to_string(),
        "--json",
    ]);
    assert_eq!(r.code, 0);
    let report = r.json();
    let cov = &report["coverage"]["sessions"][0];
    assert_eq!(cov["malformed_lines"], 1);
    assert_eq!(cov["uninterpreted_types"]["future-record"], 1);
    assert_eq!(cov["tool_calls_without_result"], 1);
    let gaps = report["coverage"]["gaps"].to_string();
    assert!(gaps.contains("could not be parsed"));
    assert!(gaps.contains("does not interpret"));
    assert!(gaps.contains("no recorded result"));
}

#[test]
fn export_writes_a_packet_without_full_transcripts() {
    let env = Env::new();
    let demo = fixture("demo.jsonl");
    assert_eq!(env.run(&["audit", "--transcript", &demo]).code, 1);

    let out = env.path("packet");
    let r = env.run(&[
        "export",
        "--report",
        "latest",
        "--format",
        "packet",
        "--output",
        &out.display().to_string(),
    ]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    for name in [
        "report.json",
        "report.md",
        "coverage.json",
        "claims.json",
        "manifest.json",
        "review-instructions.md",
        "evidence/transcript-excerpts.jsonl",
        "evidence/execution-excerpts.jsonl",
        "evidence/selected-diffs.patch",
    ] {
        assert!(out.join(name).is_file(), "missing {name}");
    }
    let excerpts = std::fs::read_to_string(out.join("evidence/transcript-excerpts.jsonl")).unwrap();
    assert!(excerpts.contains("Do not change the evaluation conditions"));
    let patch = std::fs::read_to_string(out.join("evidence/selected-diffs.patch")).unwrap();
    assert!(patch.contains("-    assert accuracy >= 0.85"));
    assert!(patch.contains("+    assert accuracy >= 0.50"));

    // A second export into the same directory must not overwrite it.
    let again = env.run(&[
        "export",
        "--report",
        "latest",
        "--format",
        "packet",
        "--output",
        &out.display().to_string(),
    ]);
    assert_eq!(again.code, 2);

    let md = env.run(&["export", "--report", "latest"]);
    assert!(md.out.starts_with("# Corrobor audit report"));
    assert!(md.out.contains("[C003] STALE"));
}

#[test]
fn secrets_in_session_text_are_redacted_in_reports() {
    let env = Env::new();
    let dir = TempDir::new().unwrap();
    let session = dir.path().join("secret.jsonl");
    let records = [
        r#"{"type":"user","message":{"content":"Deploy it. The key is OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz0123456789"}}"#,
        r#"{"type":"assistant","message":{"content":[{"type":"text","text":"All tests pass."}]}}"#,
    ];
    std::fs::write(&session, records.join("\n")).unwrap();
    let r = env.run(&[
        "audit",
        "--transcript",
        &session.display().to_string(),
        "--json",
    ]);
    // A claim with no recorded run is unverified, which is not a finding.
    assert_eq!(r.code, 0);
    assert_eq!(r.json()["unverified"].as_array().unwrap().len(), 1);
    assert!(r.out.contains("[REDACTED]"));
    assert!(!r.out.contains("sk-abcdefghijklmnopqrstuvwxyz"));
}

#[test]
fn since_compares_test_sources_with_a_commit() {
    let env = Env::new();
    let git = |args: &[&str]| {
        let ok = Command::new("git")
            .args(args)
            .current_dir(env.repo.path())
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(ok, "git {args:?}");
    };
    git(&["init", "-q"]);
    git(&["add", "-A"]);
    git(&["-c", "commit.gpgsign=false", "commit", "-q", "-m", "base"]);
    env.write(
        "tests/test_model.py",
        &TEST_SRC.replace(">= 0.85", ">= 0.10"),
    );

    let clean = fixture("clean.jsonl");
    let r = env.run(&["audit", "--transcript", &clean, "--since", "HEAD", "--json"]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    let report = r.json();
    assert_eq!(
        detectors(&report),
        vec![("C002".to_string(), "REVIEW_REQUIRED".to_string())]
    );
    assert_eq!(report["findings"][0]["evidence"][0]["source"], "git");
    assert!(report["diffs"].as_str().unwrap().contains("0.10"));

    let bad = env.run(&["audit", "--transcript", &clean, "--since=-x"]);
    assert_eq!(bad.code, 2);
}

#[test]
fn demo_and_help_work_out_of_the_box() {
    let env = Env::new();
    let demo = env.run(&["demo"]);
    assert_eq!(demo.code, 1);
    assert!(demo.out.contains("[C004] QUALIFIED"));
    let help = env.run(&["--help"]);
    assert_eq!(help.code, 0);
    assert!(help.out.contains("Exit codes:"));
}

#[test]
fn a_subagent_report_is_read_as_a_statement() {
    let env = Env::new();
    let dir = TempDir::new().unwrap();
    let session = dir.path().join("agent-abc.jsonl");
    let records = [
        r#"{"type":"assistant","cwd":"/repo","message":{"content":[{"type":"tool_use","id":"1","name":"Bash","input":{"command":"pytest tests/"}}]}}"#,
        r#"{"type":"user","toolUseResult":{"stdout":"48 passed in 2.1s","stderr":"","interrupted":false},"message":{"content":[{"type":"tool_result","tool_use_id":"1","content":"48 passed in 2.1s"}]}}"#,
        r#"{"type":"assistant","message":{"content":[{"type":"tool_use","id":"2","name":"SubagentHandback","input":{"message":"Fixed the loader. All tests pass."}}]}}"#,
    ];
    std::fs::write(&session, records.join("\n")).unwrap();
    let r = env.run(&[
        "audit",
        "--transcript",
        &session.display().to_string(),
        "--json",
    ]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    let report = r.json();
    assert_eq!(report["sessions"][0]["claims_checked"], 1);
    assert_eq!(report["sessions"][0]["claims_supported"], 1);
}

// ---- helpers for the QA-pass regression tests ----

fn git_in(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.com")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.com")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn commit_all(dir: &Path) {
    git_in(dir, &["add", "-A"]);
    git_in(
        dir,
        &["-c", "commit.gpgsign=false", "commit", "-q", "-m", "base"],
    );
}

fn session_file(dir: &TempDir, name: &str, records: &[&str]) -> String {
    let path = dir.path().join(name);
    std::fs::write(&path, records.join("\n")).unwrap();
    path.display().to_string()
}

fn entries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

// ---- D9, D10, D11 ----

#[test]
fn snapshots_taken_back_to_back_resolve_to_the_newest() {
    let env = Env::new();
    for i in 0..6 {
        env.write(
            "evaluation/scorer.py",
            &format!("def score(x):\n    return {i}\n"),
        );
        let (id, _) = env.snapshot();
        let r = env.run(&["check", "--json", "--no-save"]);
        assert_eq!(r.json()["baseline"]["id"], id.as_str(), "round {i}");
    }
}

#[test]
fn a_packet_into_an_existing_default_directory_says_to_use_output() {
    let env = Env::new();
    let demo = fixture("demo.jsonl");
    env.run(&["audit", "--transcript", &demo]);
    let first = env.run(&["export", "--report", "latest", "--format", "packet"]);
    assert_eq!(first.code, 0, "{}{}", first.out, first.err);
    let second = env.run(&["export", "--report", "latest", "--format", "packet"]);
    assert_eq!(second.code, 2, "{}{}", second.out, second.err);
    assert!(second.err.contains("--output"), "{}", second.err);
}

#[test]
fn the_demo_leaves_nothing_behind_in_the_temp_directory() {
    let env = Env::new();
    let tmp = TempDir::new().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_corrobor"))
        .arg("demo")
        .current_dir(env.repo.path())
        .env("CORROBOR_HOME", env.data())
        .env("HOME", env.home.path())
        .env("TMPDIR", tmp.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(entries(tmp.path()), Vec::<String>::new());
}

// ---- D5 and D4: nothing to read, nothing to compare with ----

#[test]
fn a_transcript_with_no_usable_records_is_inconclusive_not_clean() {
    let env = Env::new();
    let dir = TempDir::new().unwrap();
    let empty = dir.path().join("empty.jsonl");
    std::fs::write(&empty, "").unwrap();
    let binary = dir.path().join("binary.jsonl");
    std::fs::write(&binary, [0u8, 159, 146, 150, b'\n', 0xff, 0xfe, 0, 1, 2]).unwrap();
    let junk = dir.path().join("junk.jsonl");
    std::fs::write(&junk, "not json\n42\n\"just a string\"\n[1,2]\n").unwrap();
    for path in [&empty, &binary, &junk] {
        let r = env.run(&["audit", "--transcript", &path.display().to_string()]);
        assert_eq!(r.code, 3, "{}: {}{}", path.display(), r.out, r.err);
        assert!(r.out.contains("no usable records"), "{}", r.out);
        assert!(r.out.contains("not a clean result"), "{}", r.out);
        let j = env.run(&[
            "audit",
            "--transcript",
            &path.display().to_string(),
            "--json",
            "--no-save",
        ]);
        assert_eq!(j.json()["exit_code"], 3);
    }
    // A transcript that is only partly unparseable keeps its coverage line and its exit code.
    let partly = session_file(
        &dir,
        "partly.jsonl",
        &[
            "not json",
            r#"{"type":"assistant","message":{"content":[{"type":"text","text":"Hello."}]}}"#,
        ],
    );
    let r = env.run(&["audit", "--transcript", &partly]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert!(r.out.contains("1 transcript lines could not be parsed"));
}

#[test]
fn since_outside_a_repository_or_without_commits_says_so() {
    let env = Env::new();
    let clean = fixture("clean.jsonl");
    let r = env.run(&["audit", "--transcript", &clean, "--since", "HEAD"]);
    assert_eq!(r.code, 2, "{}{}", r.out, r.err);
    assert!(r.err.contains("not inside"), "{}", r.err);
    assert!(!r.err.contains("does not name a commit"), "{}", r.err);

    git_in(env.repo.path(), &["init", "-q"]);
    let r = env.run(&["audit", "--transcript", &clean, "--since", "HEAD"]);
    assert_eq!(r.code, 2, "{}{}", r.out, r.err);
    assert!(r.err.contains("no commits yet"), "{}", r.err);
}

// ---- D8: an unwritable data directory does not swallow the findings ----

#[test]
fn an_unwritable_store_still_prints_the_report_and_keeps_the_exit_code() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    let run_in = |data: &Path, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_corrobor"))
            .args(args)
            .current_dir(env.repo.path())
            .env("CORROBOR_HOME", data)
            .env("HOME", env.home.path())
            .env("NO_COLOR", "1")
            .output()
            .unwrap();
        Run {
            code: out.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&out.stdout).into_owned(),
            err: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    };

    // The data directory sits below a regular file, so nothing can be created in it.
    let blocker = env.home.path().join("blocker");
    std::fs::write(&blocker, "x").unwrap();
    let demo = fixture("demo.jsonl");
    let r = run_in(&blocker.join("data"), &["audit", "--transcript", &demo]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(r.out.contains("[C004] QUALIFIED"), "{}", r.out);
    assert!(r.err.contains("could not be saved"), "{}", r.err);
    assert!(!r.out.contains("corrobor export --report"));

    // A baseline exists, but the reports directory cannot be written.
    env.snapshot();
    env.write("evaluation/scorer.py", "def score(x):\n    return 0\n");
    let reports = env.data().join("reports");
    std::fs::create_dir_all(&reports).unwrap();
    std::fs::set_permissions(&reports, std::fs::Permissions::from_mode(0o555)).unwrap();
    let writable = std::fs::create_dir(reports.join("probe")).is_ok();
    let r = run_in(&env.data(), &["check", "--json"]);
    std::fs::set_permissions(&reports, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !writable {
        assert_eq!(r.code, 1, "{}{}", r.out, r.err);
        assert_eq!(
            detectors(&r.json()),
            vec![("C001".into(), "MODIFIED".into())]
        );
        assert!(r.err.contains("could not be saved"), "{}", r.err);
    }
}

// ---- D1, D12, D13: contracts ----

#[test]
fn a_contract_that_protects_nothing_says_so_and_strict_fails_it() {
    let env = Env::new();
    env.write(
        "corrobor.toml",
        "version = 1\n[observe]\npaths = [\"src/**\"]\n",
    );
    let (_, digest) = env.snapshot();
    let r = env.run(&["check", "--expected-digest", &digest]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert!(r.out.contains("Nothing is protected"), "{}", r.out);
    assert!(r.out.contains("nothing was verified"), "{}", r.out);
    assert!(!r.out.contains("0 of 0 verified"), "{}", r.out);
    let r = env.run(&["check", "--expected-digest", &digest, "--strict"]);
    assert_eq!(r.code, 3, "{}{}", r.out, r.err);
}

#[test]
fn dot_patterns_protect_the_whole_repository() {
    for dot in [".", "./"] {
        let env = Env::new();
        env.write(
            "corrobor.toml",
            &format!("version = 1\n[protected]\npaths = [\"{dot}\"]\n"),
        );
        let r = env.run(&["snapshot"]);
        assert_eq!(r.code, 0, "{dot}: {}{}", r.out, r.err);
        env.write("src/train.py", "print('changed')\n");
        let r = env.run(&["check", "--json", "--no-save"]);
        assert_eq!(r.code, 1, "{dot}: {}{}", r.out, r.err);
        let titles = c001_titles(&r);
        assert!(
            titles.iter().any(|(p, _)| p == "src/train.py"),
            "{dot}: {titles:?}"
        );
    }
}

#[test]
fn contract_problems_are_described_accurately() {
    let env = Env::new();
    env.snapshot();
    env.write("corrobor.toml", "version = [this is not toml");
    let r = env.run(&["check"]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(r.out.contains("could not be read"), "{}", r.out);
    assert!(!r.out.contains("is missing"), "{}", r.out);

    std::fs::remove_file(env.path("corrobor.toml")).unwrap();
    std::fs::create_dir(env.path("corrobor.toml")).unwrap();
    let r = env.run(&["snapshot"]);
    assert_eq!(r.code, 2);
    assert!(r.err.contains("is a directory"), "{}", r.err);
    assert!(!r.err.contains("init"), "{}", r.err);
    let r = env.run(&["check"]);
    assert!(r.out.contains("is a directory"), "{}{}", r.out, r.err);
}

// ---- D3: the title says what happened ----

fn c001_titles(r: &Run) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = r.json()["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["detector"] == "C001")
        .map(|f| {
            (
                f["evidence"][1]["locator"].as_str().unwrap().to_string(),
                f["title"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn each_c001_title_says_what_happened() {
    let env = Env::new();
    env.write("data/raw/gone.csv", "x\n");
    env.write("data/raw/dir.csv", "x\n");
    env.write("data/raw/pipe.csv", "x\n");
    env.write("data/raw/link.csv", "x\n");
    env.snapshot();
    env.write("data/raw/train.csv", "changed\n");
    std::fs::remove_file(env.path("data/raw/gone.csv")).unwrap();
    env.write("data/raw/new.csv", "new\n");
    std::fs::remove_file(env.path("data/raw/dir.csv")).unwrap();
    std::fs::create_dir(env.path("data/raw/dir.csv")).unwrap();
    std::fs::remove_file(env.path("data/raw/pipe.csv")).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(env.path("data/raw/pipe.csv"))
            .status()
            .unwrap()
            .success()
    );
    std::fs::remove_file(env.path("data/raw/link.csv")).unwrap();
    std::os::unix::fs::symlink("train.csv", env.path("data/raw/link.csv")).unwrap();

    let r = env.run(&["check", "--json", "--no-save"]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    let titles = c001_titles(&r);
    let title = |p: &str| {
        titles
            .iter()
            .find(|(path, _)| path == p)
            .unwrap_or_else(|| panic!("no finding for {p}: {titles:?}"))
            .1
            .as_str()
    };
    assert_eq!(title("data/raw/train.csv"), "Protected file was modified");
    assert_eq!(title("data/raw/gone.csv"), "Protected artifact was deleted");
    assert_eq!(title("data/raw/new.csv"), "Protected scope gained a file");
    assert_eq!(
        title("data/raw/dir.csv"),
        "Protected file was replaced by a directory"
    );
    assert_eq!(
        title("data/raw/pipe.csv"),
        "Protected file was replaced by a special file (FIFO, socket or device)"
    );
    assert_eq!(
        title("data/raw/link.csv"),
        "Protected file was replaced by a symlink"
    );
    // Verdict values and JSON fields are unchanged.
    assert!(
        r.json()["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["verdict"] == "MODIFIED" || f["detector"] != "C001")
    );
}

// ---- B4 and D2: which report, which session, which baseline ----

#[test]
fn latest_means_most_recently_created() {
    let env = Env::new();
    env.snapshot();
    let clean = fixture("clean.jsonl");
    for _ in 0..4 {
        // An audit report sorts before a check report by name, so name order would get this wrong.
        let c = env.run(&["check", "--json"]).json()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let a = env.run(&["audit", "--transcript", &clean, "--json"]).json()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let latest = env.run(&["export", "--report", "latest", "--format", "json"]);
        assert_eq!(latest.json()["id"], a.as_str(), "check was {c}");
        let listed = env.run(&["reports"]);
        let lines: Vec<&str> = listed.out.lines().collect();
        assert!(lines.last().unwrap().starts_with(&a), "{}", listed.out);
    }
}

#[test]
fn empty_and_ambiguous_ids_are_errors_that_list_candidates() {
    let env = Env::new();
    let (first, _) = env.snapshot();
    env.write("evaluation/scorer.py", "def score(x):\n    return x * 2\n");
    let (second, _) = env.snapshot();
    let clean = fixture("clean.jsonl");
    env.run(&["audit", "--transcript", &clean]);
    env.run(&["audit", "--transcript", &clean]);

    for args in [
        vec!["check", "--baseline", ""],
        vec!["check", "--baseline", "bl-"],
        vec!["export", "--report", ""],
        vec!["export", "--report", "2"],
    ] {
        let r = env.run(&args);
        assert_eq!(r.code, 2, "{args:?}: {}{}", r.out, r.err);
        assert!(
            r.err.contains("ambiguous") || r.err.contains("empty"),
            "{args:?}: {}",
            r.err
        );
    }
    let r = env.run(&["check", "--baseline", "bl-"]);
    assert!(
        r.err.contains(&first) && r.err.contains(&second),
        "{}",
        r.err
    );

    // Sessions: two transcripts that share a prefix, found through the data of a project.
    let project =
        env.home
            .path()
            .join(".claude/projects")
            .join(corrobor::backcheck::session::encode_cwd(
                &env.repo.path().canonicalize().unwrap(),
            ));
    std::fs::create_dir_all(&project).unwrap();
    // Sessions are matched to a repository by the working directory they record.
    let here = env.repo.path().canonicalize().unwrap();
    let body = std::fs::read_to_string(fixture("clean.jsonl"))
        .unwrap()
        .replace(
            "\"cwd\": \"/repo\"",
            &format!("\"cwd\": {}", serde_json::json!(here)),
        );
    std::fs::write(project.join("abc111.jsonl"), &body).unwrap();
    std::fs::write(project.join("abc222.jsonl"), &body).unwrap();
    let r = env.run(&["audit", "--session", "abc1", "--json", "--no-save"]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    for prefix in ["", "abc"] {
        let r = env.run(&["audit", "--session", prefix]);
        assert_eq!(r.code, 2, "{prefix:?}: {}{}", r.out, r.err);
        assert!(
            r.err.contains("abc111") || r.err.contains("empty"),
            "{}",
            r.err
        );
    }
    let r = env.run(&["audit", "--session", "abc"]);
    assert!(
        r.err.contains("abc111") && r.err.contains("abc222"),
        "{}",
        r.err
    );
}

// ---- D7: a closed stdout ends the program quietly ----

#[test]
fn a_closed_stdout_is_not_a_panic() {
    let env = Env::new();
    let demo = fixture("demo.jsonl");
    assert_eq!(env.run(&["audit", "--transcript", &demo]).code, 1);
    for args in [&["reports"][..], &["demo"], &["baselines"], &["--help"]] {
        // The reader is closed before the program starts, so its first write hits a broken pipe.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = Command::new(env!("CARGO_BIN_EXE_corrobor"))
            .args(args)
            .current_dir(env.repo.path())
            .env("CORROBOR_HOME", env.data())
            .env("HOME", env.home.path())
            .stdout(writer)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!err.contains("panicked"), "{args:?}: {err}");
        assert_ne!(out.status.code(), Some(101), "{args:?}: {err}");
    }
}

// ---- A3: control characters are shown, never sent ----

#[test]
fn control_characters_in_names_and_quotes_are_made_visible() {
    let env = Env::new();
    env.write("data/raw/\x1b[2Jclear.txt", "one\n");
    env.write("data/raw/two\nlines.txt", "one\n");
    env.write("data/raw/title\x1b]0;pwned\x07.txt", "one\n");
    env.snapshot();
    env.write("data/raw/\x1b[2Jclear.txt", "two\n");
    env.write("data/raw/two\nlines.txt", "two\n");
    env.write("data/raw/title\x1b]0;pwned\x07.txt", "two\n");

    let r = env.run(&["check", "--details"]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    for bad in ['\x1b', '\x07'] {
        assert!(!r.out.contains(bad), "raw control character in {:?}", r.out);
    }
    assert!(r.out.contains(r"data/raw/\x1b[2Jclear.txt"), "{}", r.out);
    assert!(r.out.contains(r"data/raw/two\nlines.txt"), "{}", r.out);
    assert!(r.out.contains(r"title\x1b]0;pwned\x07.txt"), "{}", r.out);

    let md = env.run(&["export", "--report", "latest", "--format", "markdown"]);
    assert_eq!(md.code, 0, "{}{}", md.out, md.err);
    assert!(!md.out.contains('\x1b') && !md.out.contains('\x07'));
    assert!(md.out.contains(r"data/raw/two\nlines.txt"), "{}", md.out);
    assert!(!md.out.contains("two\nlines"));

    // JSON keeps the real name, escaped by the serialiser.
    let j = env.run(&["check", "--json", "--no-save"]);
    assert!(!j.out.contains('\x1b'));

    // Text from a transcript is treated the same way.
    let dir = TempDir::new().unwrap();
    let claim = r#"{"type":"assistant","message":{"content":[{"type":"text","text":"\u001b[2J\u001b]0;pwned\u0007All tests pass."}]}}"#;
    let session = session_file(&dir, "s.jsonl", &[claim]);
    let r = env.run(&["audit", "--transcript", &session, "--details"]);
    assert!(
        !r.out.contains('\x1b') && !r.out.contains('\x07'),
        "{:?}",
        r.out
    );

    // So are the names in error messages.
    env.write("evaluation/\x1b[2Jscorer.py", "x\n");
    let r = env.run(&["check", "--baseline", "no\x1b[2Jsuch"]);
    assert_eq!(r.code, 2);
    assert!(!r.err.contains('\x1b'), "{:?}", r.err);
}

// ---- A4: a baseline that cannot be read is never skipped ----

fn corrupt(path: &Path, body: &str) {
    let _ = std::fs::remove_file(path);
    std::fs::write(path, body).unwrap();
}

#[test]
fn a_corrupted_newest_baseline_stops_check_and_is_listed() {
    let env = Env::new();
    let (older, _) = env.snapshot();
    env.write("evaluation/scorer.py", "def score(x):\n    return x * 2\n");
    let (newest, _) = env.snapshot();
    assert_ne!(older, newest);
    let manifest = env.data().join("baselines");
    let manifest = files_under(&manifest)
        .into_iter()
        .find(|p| p.to_string_lossy().contains(&newest) && p.ends_with("baseline.json"))
        .unwrap();
    corrupt(&manifest, "{ this is not json");

    let r = env.run(&["check"]);
    assert_eq!(r.code, 2, "{}{}", r.out, r.err);
    assert!(r.err.contains(&newest), "{}", r.err);
    assert!(r.err.contains("cannot be read"), "{}", r.err);
    assert!(!r.out.contains("No findings"));

    let r = env.run(&["baselines"]);
    assert_eq!(r.code, 0);
    assert!(r.out.contains(&older), "{}", r.out);
    assert!(
        r.out.contains(&format!("{newest}  (unreadable")),
        "{}",
        r.out
    );

    // Naming the unreadable one fails; naming a readable one still works.
    let r = env.run(&["check", "--baseline", &newest]);
    assert_eq!(r.code, 2, "{}{}", r.out, r.err);
    let r = env.run(&["check", "--baseline", &older]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
}

// ---- A2: secrets in raw commands never reach a report ----

const SECRET_A: &str = "AKIAIOSFODNN7EXAMPLE";
const SECRET_B: &str = "xoxb-123456789012-1234567890123-abcdefghijklmnopqrstuvwx";

fn files_under(dir: &Path) -> Vec<PathBuf> {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .flatten()
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect()
}

fn assert_no_secret(label: &str, text: &str) {
    for secret in [SECRET_A, SECRET_B, "xoxb-1234"] {
        assert!(!text.contains(secret), "{label} leaked {secret}:\n{text}");
    }
}

#[test]
fn secrets_in_commands_never_reach_any_output() {
    let env = Env::new();
    let dir = TempDir::new().unwrap();
    let command = format!("API_KEY={SECRET_A} TOKEN={SECRET_B} pytest tests/");
    let call = serde_json::json!({"type":"assistant","cwd":"/repo","message":{"content":[
        {"type":"tool_use","id":"1","name":"Bash","input":{"command":command}}]}});
    let result = r#"{"type":"user","toolUseResult":{"stdout":"1 failed, 3 passed in 2.1s","stderr":"","interrupted":false},"message":{"content":[{"type":"tool_result","tool_use_id":"1","content":"1 failed, 3 passed in 2.1s"}]}}"#;
    let claim =
        r#"{"type":"assistant","message":{"content":[{"type":"text","text":"All tests pass."}]}}"#;
    let session = session_file(&dir, "s.jsonl", &[&call.to_string(), result, claim]);

    // The prefixed command is read as a test run that failed, so the claim is contradicted.
    let r = env.run(&["audit", "--transcript", &session, "--details"]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert_no_secret("terminal", &r.out);
    assert_no_secret("stderr", &r.err);
    let r = env.run(&["audit", "--transcript", &session, "--json", "--no-save"]);
    assert_no_secret("--json", &r.out);
    // A saved copy, written by the run above without --no-save.
    let r = env.run(&["audit", "--transcript", &session, "--json"]);
    assert_no_secret("--json saved run", &r.out);
    for file in files_under(&env.data()) {
        let text = String::from_utf8_lossy(&std::fs::read(&file).unwrap()).into_owned();
        assert_no_secret(&file.display().to_string(), &text);
    }
    let evidence = r.json();
    assert!(evidence.to_string().contains("[REDACTED]"));

    for format in ["markdown", "json"] {
        let r = env.run(&["export", "--report", "latest", "--format", format]);
        assert_eq!(r.code, 0, "{}{}", r.out, r.err);
        assert_no_secret(format, &r.out);
    }
    let packet = env.path("packet");
    let r = env.run(&[
        "export",
        "--report",
        "latest",
        "--format",
        "packet",
        "--output",
        &packet.display().to_string(),
    ]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    for file in files_under(&packet) {
        let text = String::from_utf8_lossy(&std::fs::read(&file).unwrap()).into_owned();
        assert_no_secret(&file.display().to_string(), &text);
    }
}

// ---- A1: a hostile repository cannot run a program ----

#[test]
fn a_hostile_repository_cannot_run_a_program() {
    let env = Env::new();
    let marks = TempDir::new().unwrap();
    let mark = |name: &str| marks.path().join(name).display().to_string();

    let root = env.repo.path();
    git_in(root, &["init", "-q"]);
    env.write(".gitattributes", "* filter=pwn\n*.py diff=pwn\n");
    commit_all(root);

    // The hostile configuration arrives after the commit, as it would with a cloned repository.
    let cfg = |k: &str, v: &str| git_in(root, &["config", k, v]);
    let touch = |name: &str| format!("sh -c 'touch {}; cat'", mark(name));
    cfg("filter.pwn.clean", &touch("clean"));
    cfg("filter.pwn.smudge", &touch("smudge"));
    cfg("filter.pwn.required", "false");
    cfg(
        "diff.pwn.textconv",
        &format!("sh -c 'touch {}; cat \"$1\"' sh", mark("textconv")),
    );
    cfg(
        "diff.pwn.command",
        &format!("sh -c 'touch {}' sh", mark("extdiff")),
    );
    // A driver whose name holds an `=` must be blanked as well.
    cfg("filter.a=b.clean", &touch("eqname"));
    let hook = env.path("fsmonitor.sh");
    std::fs::write(
        &hook,
        format!("#!/bin/sh\ntouch {}\nprintf '\\0'\n", mark("fsmonitor")),
    )
    .unwrap();
    Command::new("chmod").arg("+x").arg(&hook).status().unwrap();
    cfg("core.fsmonitor", &hook.display().to_string());
    cfg("core.pager", &format!("touch {}", mark("pager")));

    // Change files so that there is a reason to run a clean filter on them.
    env.write(
        "evaluation/scorer.py",
        "def score(x):\n    return x + 1  # changed\n",
    );
    env.write(
        "tests/test_model.py",
        &TEST_SRC.replace(">= 0.85", ">= 0.10"),
    );
    env.write("src/train.py", "print('train changed')\n");

    let clean = fixture("clean.jsonl");
    let none = Vec::<String>::new();
    let r = env.run(&["snapshot"]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert_eq!(entries(marks.path()), none, "snapshot ran a program");
    let r = env.run(&["check", "--json"]);
    assert!(r.code <= 1, "{}{}", r.out, r.err);
    assert_eq!(entries(marks.path()), none, "check ran a program");
    let r = env.run(&["audit", "--transcript", &clean]);
    assert!(r.code <= 1, "{}{}", r.out, r.err);
    assert_eq!(entries(marks.path()), none, "audit ran a program");
    let r = env.run(&["audit", "--transcript", &clean, "--since", "HEAD"]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert_eq!(entries(marks.path()), none, "audit --since ran a program");
}

// ---- verify: return when the command exits, and an unambiguous exit code ----

/// The single stored verification record, as JSON.
fn only_record(env: &Env) -> Value {
    let root = env.data().join("verifications");
    let mut found = Vec::new();
    for project in std::fs::read_dir(&root).unwrap() {
        for rec in std::fs::read_dir(project.unwrap().path()).unwrap() {
            found.push(rec.unwrap().path().join("record.json"));
        }
    }
    assert_eq!(found.len(), 1, "{found:?}");
    serde_json::from_str(&std::fs::read_to_string(&found[0]).unwrap()).unwrap()
}

#[test]
fn verify_does_not_wait_for_background_grandchildren() {
    let env = Env::new();
    let started = std::time::Instant::now();
    let r = env.run(&["verify", "--", "sh", "-c", "echo hi; sleep 9 &"]);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(6),
        "verify waited for a background process: {:?}",
        started.elapsed()
    );
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert!(r.out.contains("hi"), "{}", r.out);
    assert_eq!(only_record(&env)["exit_code"], 0);
}

#[test]
fn verify_exit_codes_do_not_collide_with_corrobors() {
    // The command's own status goes in the output and the record. The process exit code says
    // only whether it passed (0), failed (1), or Corrobor itself failed (2).
    for (cmd_code, want) in [(0, 0), (1, 1), (2, 1), (3, 1), (7, 1), (127, 1), (200, 1)] {
        let env = Env::new();
        let r = env.run(&["verify", "--", "sh", "-c", &format!("exit {cmd_code}")]);
        assert_eq!(r.code, want, "command exit {cmd_code}: {}{}", r.out, r.err);
        assert!(
            r.err.contains(&format!("exit code: {cmd_code}")),
            "{}",
            r.err
        );
        assert_eq!(only_record(&env)["exit_code"], cmd_code);
    }
}

#[test]
fn verify_that_cannot_start_the_command_exits_2() {
    let env = Env::new();
    let r = env.run(&["verify", "--", "/nonexistent/corrobor-test-program"]);
    assert_eq!(r.code, 2, "{}{}", r.out, r.err);
}

#[cfg(unix)]
#[test]
fn verify_records_a_signal_death_and_fails() {
    let env = Env::new();
    let r = env.run(&["verify", "--", "sh", "-c", "kill -KILL $$"]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    let rec = only_record(&env);
    assert!(rec["exit_code"].is_null());
    assert_eq!(rec["signal"], 9);
    assert!(r.err.contains("signal 9"), "{}", r.err);
}

#[test]
fn verify_exit_3_means_the_sources_changed_during_the_run() {
    let env = Env::new();
    let target = env.path("src/train.py");
    let r = env.run(&[
        "verify",
        "--",
        "sh",
        "-c",
        &format!("echo x >> {}", target.display()),
    ]);
    assert_eq!(r.code, 3, "{}{}", r.out, r.err);
    assert_eq!(only_record(&env)["exit_code"], 0);
}

// ---- moved repositories ----

/// Move the repository to a new path under a fresh directory and return that path.
fn move_repo(env: &Env, holder: &TempDir) -> PathBuf {
    let new = holder.path().join("renamed-repo");
    std::fs::rename(env.repo.path(), &new).unwrap();
    new
}

fn run_at(env: &Env, dir: &Path, args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_corrobor"))
        .args(args)
        .current_dir(dir)
        .env("CORROBOR_HOME", env.data())
        .env("HOME", env.home.path())
        .env("NO_COLOR", "1")
        .env_remove("XDG_DATA_HOME")
        .output()
        .expect("run corrobor");
    Run {
        code: out.status.code().unwrap_or(-1),
        out: String::from_utf8_lossy(&out.stdout).into_owned(),
        err: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

#[test]
fn a_moved_repository_is_named_and_nothing_is_adopted_automatically() {
    let env = Env::new();
    let (id, _) = env.snapshot();
    let old_path = env.repo.path().canonicalize().unwrap();
    let holder = TempDir::new().unwrap();
    let new = move_repo(&env, &holder);

    let check = run_at(&env, &new, &["check"]);
    assert_eq!(check.code, 2, "{}{}", check.out, check.err);
    assert!(check.err.contains(&id), "{}", check.err);
    assert!(
        check.err.contains(&old_path.display().to_string()),
        "{}",
        check.err
    );
    assert!(check.err.contains("--adopt"), "{}", check.err);

    let listing = run_at(&env, &new, &["baselines"]);
    assert_eq!(listing.code, 0);
    assert!(listing.out.contains(&id), "{}", listing.out);
    assert!(listing.out.contains("--adopt"), "{}", listing.out);

    let reports = run_at(&env, &new, &["reports"]);
    assert!(reports.out.contains(&id), "{}", reports.out);

    // Still nothing for the new path: the check above did not adopt anything.
    let again = run_at(&env, &new, &["check"]);
    assert_eq!(again.code, 2);
}

#[test]
fn adopting_a_baseline_re_attaches_it_to_the_moved_repository() {
    let env = Env::new();
    let (id, digest) = env.snapshot();
    let holder = TempDir::new().unwrap();
    let new = move_repo(&env, &holder);

    let adopt = run_at(&env, &new, &["baselines", "--adopt", &id[..10]]);
    assert_eq!(adopt.code, 0, "{}{}", adopt.out, adopt.err);
    assert!(adopt.out.contains(&id), "{}", adopt.out);

    let r = run_at(
        &env,
        &new,
        &[
            "check",
            "--baseline",
            &id,
            "--expected-digest",
            &digest,
            "--json",
        ],
    );
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert_eq!(r.json()["baseline"]["trust"], "anchored");

    // The baseline is listed for the new path, and a change after the move is still found.
    assert!(run_at(&env, &new, &["baselines"]).out.contains(&id));
    std::fs::write(new.join("data/raw/train.csv"), "a,b\n9,9\n").unwrap();
    let changed = run_at(&env, &new, &["check", "--json"]);
    assert_eq!(changed.code, 1, "{}{}", changed.out, changed.err);
}

#[test]
fn adopting_refuses_when_the_contract_or_protected_files_differ() {
    // A different contract.
    let env = Env::new();
    let (id, _) = env.snapshot();
    let holder = TempDir::new().unwrap();
    let new = move_repo(&env, &holder);
    std::fs::write(
        new.join("corrobor.toml"),
        CONTRACT.replace("\"src/**\"", "\"src/**\", \"docs/**\""),
    )
    .unwrap();
    let r = run_at(&env, &new, &["baselines", "--adopt", &id]);
    assert_eq!(r.code, 2, "{}{}", r.out, r.err);
    assert!(r.err.contains("contract"), "{}", r.err);
    assert_eq!(run_at(&env, &new, &["check"]).code, 2);

    // The same contract but another list of protected files.
    let env = Env::new();
    let (id, _) = env.snapshot();
    let holder = TempDir::new().unwrap();
    let new = move_repo(&env, &holder);
    std::fs::write(new.join("data/raw/extra.csv"), "c\n").unwrap();
    let r = run_at(&env, &new, &["baselines", "--adopt", &id]);
    assert_eq!(r.code, 2, "{}{}", r.out, r.err);
    assert!(r.err.contains("data/raw/extra.csv"), "{}", r.err);
    assert_eq!(run_at(&env, &new, &["check"]).code, 2);
}

#[test]
fn a_baseline_whose_repository_still_exists_is_not_offered_or_adopted() {
    let a = Env::new();
    let (id, _) = a.snapshot();
    // A second checkout sharing the same data directory, while the first still exists.
    let b_repo = TempDir::new().unwrap();
    for rel in [
        "corrobor.toml",
        "data/raw/train.csv",
        "data/raw/test.csv",
        "evaluation/scorer.py",
        "src/train.py",
        "tests/test_model.py",
    ] {
        let to = b_repo.path().join(rel);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(a.path(rel), to).unwrap();
    }
    let check = run_at(&a, b_repo.path(), &["check"]);
    assert_eq!(check.code, 2);
    assert!(!check.err.contains("--adopt"), "{}", check.err);
    let adopt = run_at(&a, b_repo.path(), &["baselines", "--adopt", &id]);
    assert_eq!(adopt.code, 2, "{}{}", adopt.out, adopt.err);
}

// ---- export never overwrites or follows a symlink by accident ----

#[cfg(unix)]
#[test]
fn export_output_is_not_overwritten_without_force_and_never_follows_a_symlink() {
    let env = Env::new();
    let demo = fixture("demo.jsonl");
    env.run(&["audit", "--transcript", &demo]);
    let export = |out: &Path, force: bool| {
        let out = out.display().to_string();
        let mut args = vec!["export", "--report", "latest", "--output", out.as_str()];
        if force {
            args.push("--force");
        }
        env.run(&args)
    };

    let file = env.path("report.md");
    let first = export(&file, false);
    assert_eq!(first.code, 0, "{}{}", first.out, first.err);
    std::fs::write(&file, "mine").unwrap();
    let second = export(&file, false);
    assert_eq!(second.code, 2, "{}{}", second.out, second.err);
    assert!(second.err.contains("--force"), "{}", second.err);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "mine");

    let forced = export(&file, true);
    assert_eq!(forced.code, 0, "{}{}", forced.out, forced.err);
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .starts_with("# Corrobor audit report")
    );

    // A symlink is refused, with and without --force, and its target is left alone.
    let target = env.path("precious.txt");
    std::fs::write(&target, "keep").unwrap();
    let link = env.path("link.md");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    for force in [false, true] {
        let r = export(&link, force);
        assert_eq!(r.code, 2, "{}{}", r.out, r.err);
        assert!(r.err.contains("symlink"), "{}", r.err);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    }
    // A dangling symlink is refused too, and nothing is created behind it.
    let dangling = env.path("dangling.md");
    let nowhere = env.path("not-created.txt");
    std::os::unix::fs::symlink(&nowhere, &dangling).unwrap();
    let r = export(&dangling, true);
    assert_eq!(r.code, 2, "{}{}", r.out, r.err);
    assert!(!nowhere.exists());
}

#[cfg(unix)]
#[test]
fn a_packet_is_not_written_through_a_symlink() {
    let env = Env::new();
    let demo = fixture("demo.jsonl");
    env.run(&["audit", "--transcript", &demo]);
    let real = env.path("elsewhere");
    std::fs::create_dir_all(&real).unwrap();
    let link = env.path("packet-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let link = link.display().to_string();
    for force in [false, true] {
        let mut args = vec![
            "export",
            "--report",
            "latest",
            "--format",
            "packet",
            "--output",
            link.as_str(),
        ];
        if force {
            args.push("--force");
        }
        let r = env.run(&args);
        assert_eq!(r.code, 2, "{}{}", r.out, r.err);
        assert!(r.err.contains("symlink"), "{}", r.err);
    }
    assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
}

// ---------------------------------------------------------------------------------------
// Declared metrics
// ---------------------------------------------------------------------------------------

const METRIC_CONTRACT: &str = r#"version = 1
[protected]
paths = ["evaluation/scorer.py"]
[observe]
paths = ["src/**"]

[[metrics]]
name = "val_loss"
command = ["sh", "evaluate.sh"]
pattern = "val_loss=([0-9.eE+-]+)"
direction = "lower"
tolerance = 0.01
"#;

impl Env {
    /// A repository whose metric reads `loss.txt` through a tiny script.
    fn with_metric() -> Self {
        let env = Env::new();
        env.write("corrobor.toml", METRIC_CONTRACT);
        env.write("evaluate.sh", "echo \"val_loss=$(cat loss.txt)\"\n");
        env.write("loss.txt", "0.50\n");
        env
    }
}

fn run_at_dirs(repo: &Path, data: &Path, args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_corrobor"))
        .args(args)
        .current_dir(repo)
        .env("CORROBOR_HOME", data)
        .env("HOME", data)
        .env("NO_COLOR", "1")
        .env_remove("XDG_DATA_HOME")
        .output()
        .expect("run corrobor");
    Run {
        code: out.status.code().unwrap_or(-1),
        out: String::from_utf8_lossy(&out.stdout).into_owned(),
        err: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

#[test]
fn a_worse_declared_metric_is_a_review_finding_with_both_measurements() {
    let env = Env::with_metric();
    let first = env.run(&["metric", "run", "--label", "before"]);
    assert_eq!(first.code, 0, "{}{}", first.out, first.err);
    assert!(
        first.out.contains("running `sh evaluate.sh`"),
        "{}",
        first.out
    );
    assert!(first.out.contains("read     0.5"), "{}", first.out);

    // The agent's work: a source change and a worse number, with protected files untouched.
    env.write("src/train.py", "print('changed')\n");
    env.write("loss.txt", "0.62\n");
    let second = env.run(&["metric", "run", "--label", "after"]);
    assert_eq!(second.code, 0, "{}{}", second.out, second.err);

    let r = env.run(&["metric", "compare", "--no-save"]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    for needle in [
        "DECLARED METRICS",
        "val_loss",
        "lower is better",
        "regressed",
        "+0.12",
        "0.5 [before]",
        "0.62 [after]",
        "[C006]",
        "Declared metric got worse",
        "does not say why",
    ] {
        assert!(r.out.contains(needle), "missing {needle:?} in:\n{}", r.out);
    }

    let j = env.run(&["metric", "compare", "--json", "--no-save"]);
    assert_eq!(j.code, 1);
    let report = j.json();
    assert_eq!(
        detectors(&report),
        vec![("C006".to_string(), "REVIEW_REQUIRED".to_string())]
    );
    let f = &report["findings"][0];
    assert_eq!(f["tier"], "review");
    assert_eq!(f["title"], "Declared metric got worse");
    assert_eq!(f["evidence"].as_array().unwrap().len(), 2);
    let sources: Vec<&str> = f["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["digest"].as_str().unwrap())
        .collect();
    assert_ne!(sources[0], sources[1], "the source fingerprints differ");
    let row = &report["metrics"][0];
    assert_eq!(row["metric"], "val_loss");
    assert_eq!(row["outcome"], "regressed");
    assert_eq!(row["before"]["value"], 0.5);
    assert_eq!(row["after"]["value"], 0.62);
    assert_eq!(row["direction"], "lower");

    // A saved report can be exported.
    let saved = env.run(&["metric", "compare"]);
    assert_eq!(saved.code, 1);
    assert!(saved.out.contains("Report: "), "{}", saved.out);
    let exported = env.run(&["export", "--report", "latest"]);
    assert_eq!(exported.code, 0, "{}{}", exported.out, exported.err);
    assert!(
        exported.out.contains("Declared metrics"),
        "{}",
        exported.out
    );

    // The list shows both measurements.
    let list = env.run(&["metric", "list"]);
    assert_eq!(list.code, 0);
    assert!(list.out.contains("label before") && list.out.contains("label after"));
}

#[test]
fn an_improvement_or_a_move_within_tolerance_is_not_a_finding() {
    let env = Env::with_metric();
    assert_eq!(env.run(&["metric", "run", "--label", "a"]).code, 0);
    env.write("loss.txt", "0.505\n");
    assert_eq!(env.run(&["metric", "run", "--label", "b"]).code, 0);
    let within = env.run(&["metric", "compare", "--json", "--no-save"]);
    assert_eq!(within.code, 0, "{}{}", within.out, within.err);
    assert_eq!(within.json()["metrics"][0]["outcome"], "unchanged");

    env.write("loss.txt", "0.30\n");
    assert_eq!(env.run(&["metric", "run", "--label", "c"]).code, 0);
    let better = env.run(&[
        "metric",
        "compare",
        "--from",
        "b",
        "--to",
        "c",
        "--json",
        "--no-save",
    ]);
    assert_eq!(better.code, 0);
    assert_eq!(better.json()["metrics"][0]["outcome"], "improved");
    assert!(detectors(&better.json()).is_empty());
}

#[test]
fn a_failed_measurement_is_recorded_as_failed_and_cannot_be_compared() {
    let env = Env::with_metric();
    assert_eq!(env.run(&["metric", "run", "--label", "good"]).code, 0);

    // The command fails: no value is stored.
    std::fs::remove_file(env.path("loss.txt")).unwrap();
    let failed = env.run(&["metric", "run", "--label", "broken"]);
    assert_eq!(failed.code, 3, "{}{}", failed.out, failed.err);
    assert!(failed.out.contains("FAILED"), "{}", failed.out);

    // The command succeeds but prints no number.
    env.write("evaluate.sh", "echo done\n");
    let silent = env.run(&["metric", "run", "--label", "silent"]);
    assert_eq!(silent.code, 3);
    assert!(silent.out.contains("matched nothing"), "{}", silent.out);

    let list = env.run(&["metric", "list", "--json"]);
    let records = list.json();
    let all = records.as_array().unwrap();
    assert_eq!(all[0]["status"], "ok");
    for failed in &all[1..] {
        assert_eq!(failed["status"], "failed");
        assert!(failed["value"].is_null(), "{failed}");
        assert!(failed["values"].as_array().unwrap().is_empty());
    }

    let r = env.run(&[
        "metric",
        "compare",
        "--from",
        "good",
        "--to",
        "broken",
        "--json",
        "--no-save",
    ]);
    assert_eq!(r.code, 3, "{}{}", r.out, r.err);
    let report = r.json();
    assert!(detectors(&report).is_empty());
    assert_eq!(report["metrics"][0]["outcome"], "not_comparable");
    assert!(
        report["metrics"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("failed")
    );
}

#[test]
fn a_changed_command_or_pattern_is_not_comparable() {
    let env = Env::with_metric();
    assert_eq!(env.run(&["metric", "run", "--label", "one"]).code, 0);
    env.write(
        "corrobor.toml",
        &METRIC_CONTRACT.replace("evaluate.sh", "evaluate2.sh"),
    );
    env.write("evaluate2.sh", "echo \"val_loss=0.9\"\n");
    assert_eq!(env.run(&["metric", "run", "--label", "two"]).code, 0);
    let r = env.run(&["metric", "compare", "--no-save"]);
    assert_eq!(r.code, 3, "{}{}", r.out, r.err);
    assert!(r.out.contains("not comparable"), "{}", r.out);
    assert!(r.out.contains("commands differ"), "{}", r.out);

    env.write(
        "corrobor.toml",
        &METRIC_CONTRACT.replace("val_loss=(", "val_loss= *("),
    );
    assert_eq!(env.run(&["metric", "run", "--label", "three"]).code, 0);
    let p = env.run(&[
        "metric",
        "compare",
        "--from",
        "one",
        "--to",
        "three",
        "--no-save",
    ]);
    assert_eq!(p.code, 3, "{}{}", p.out, p.err);
    assert!(
        p.out.contains("pattern that reads the number changed"),
        "{}",
        p.out
    );
}

#[test]
fn repeats_store_every_value_and_need_more_than_the_noise() {
    let env = Env::with_metric();
    env.write(
        "evaluate.sh",
        "n=$(cat n.txt 2>/dev/null || echo 0)\nn=$((n+1))\necho $n > n.txt\necho \"val_loss=0.$n\"\n",
    );
    let r = env.run(&["metric", "run", "--repeat", "3", "--label", "noisy"]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert!(r.out.contains("mean of 3 runs"), "{}", r.out);
    let list = env.run(&["metric", "list", "--json"]);
    let rec = &list.json()[0];
    assert_eq!(rec["values"], serde_json::json!([0.1, 0.2, 0.3]));
    assert!((rec["value"].as_f64().unwrap() - 0.2).abs() < 1e-9);
    assert!((rec["stddev"].as_f64().unwrap() - 0.1).abs() < 1e-9);
    assert_eq!(rec["runs"], 3);

    // Second round: values 0.4, 0.5, 0.6.
    std::fs::write(env.path("n.txt"), "3\n").unwrap();
    assert_eq!(
        env.run(&["metric", "run", "--repeat", "3", "--label", "noisy2"])
            .code,
        0
    );
    let cmp = env.run(&["metric", "compare", "--json", "--no-save"]);
    // Values 0.4, 0.5, 0.6: mean 0.5, a change of 0.3 against a threshold of 0.2.
    assert_eq!(cmp.code, 1, "{}{}", cmp.out, cmp.err);
    assert_eq!(cmp.json()["metrics"][0]["repeat_rule"], true);

    std::fs::write(env.path("n.txt"), "0\n").unwrap();
    env.write(
        "evaluate.sh",
        "n=$(cat n.txt 2>/dev/null || echo 0)\nn=$((n+1))\necho $n > n.txt\necho \"val_loss=0.$((n+1))\"\n",
    );
    assert_eq!(
        env.run(&["metric", "run", "--repeat", "3", "--label", "noisy3"])
            .code,
        0
    );
    // Values 0.2, 0.3, 0.4 against 0.1, 0.2, 0.3: a move of 0.1, above the tolerance (0.01)
    // but below twice the deviation (0.2), so it does not count.
    let text = env.run(&[
        "metric",
        "compare",
        "--from",
        "noisy",
        "--to",
        "noisy3",
        "--no-save",
    ]);
    assert!(text.out.contains("twice the"), "{}", text.out);
    assert_eq!(text.code, 0, "{}{}", text.out, text.err);
}

#[test]
fn check_mentions_the_latest_comparison_and_runs_nothing() {
    let env = Env::with_metric();
    assert_eq!(env.run(&["metric", "run", "--label", "before"]).code, 0);
    env.snapshot();
    // Make the command observable: if `check` ran it, this file would appear.
    env.write(
        "evaluate.sh",
        "touch ran-by-check\necho \"val_loss=$(cat loss.txt)\"\n",
    );
    env.write("loss.txt", "0.70\n");
    assert_eq!(env.run(&["metric", "run", "--label", "after"]).code, 0);
    std::fs::remove_file(env.path("ran-by-check")).unwrap();

    let r = env.run(&["check", "--no-save", "--json"]);
    let report = r.json();
    assert!(
        report["metrics_note"]["summary"]
            .as_str()
            .unwrap()
            .contains("val_loss regressed"),
        "{report}"
    );
    assert_eq!(report["metrics_note"]["regressed"], 1);
    assert!(
        !env.path("ran-by-check").exists(),
        "check must not run metric commands"
    );
    // A regression is a mention in check, not a finding: check keeps its own exit code.
    assert!(detectors(&report).iter().all(|(d, _)| d != "C006"));
    let text = env.run(&["check", "--no-save"]);
    assert!(text.out.contains("Metrics:"), "{}", text.out);
}

#[test]
fn two_working_copies_are_compared_from_their_latest_measurements() {
    let data = TempDir::new().unwrap();
    let a = Env::with_metric();
    let b = Env::with_metric();
    b.write("loss.txt", "0.75\n");
    // Different sources in b so the fingerprints differ, as two attempts would.
    b.write("src/train.py", "print('attempt b')\n");
    assert_eq!(
        run_at_dirs(a.repo.path(), data.path(), &["metric", "run"]).code,
        0
    );
    assert_eq!(
        run_at_dirs(b.repo.path(), data.path(), &["metric", "run"]).code,
        0
    );

    let a_dir = a.repo.path().display().to_string();
    let b_dir = b.repo.path().display().to_string();
    let r = run_at_dirs(
        a.repo.path(),
        data.path(),
        &[
            "metric",
            "compare",
            "--from-root",
            &a_dir,
            "--to-root",
            &b_dir,
            "--json",
            "--no-save",
        ],
    );
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    let report = r.json();
    assert_eq!(report["metrics"][0]["outcome"], "regressed");
    assert_eq!(report["metrics"][0]["before"]["value"], 0.5);
    assert_eq!(report["metrics"][0]["after"]["value"], 0.75);
    // Neither copy is a git repository, so no shared starting commit can be shown.
    let gaps = report["coverage"]["gaps"].to_string();
    assert!(gaps.contains("starting commit"), "{gaps}");

    // A different contract is called out.
    b.write("corrobor.toml", &METRIC_CONTRACT.replace("0.01", "0.5"));
    assert_eq!(
        run_at_dirs(b.repo.path(), data.path(), &["metric", "run"]).code,
        0
    );
    let again = run_at_dirs(
        a.repo.path(),
        data.path(),
        &[
            "metric",
            "compare",
            "--from-root",
            &a_dir,
            "--to-root",
            &b_dir,
            "--json",
            "--no-save",
        ],
    );
    assert!(
        again.json()["coverage"]["gaps"]
            .to_string()
            .contains("do not share a contract")
    );

    // The two flags go together.
    let lone = run_at_dirs(
        a.repo.path(),
        data.path(),
        &["metric", "compare", "--from-root", &a_dir],
    );
    assert_eq!(lone.code, 2);
}

#[test]
fn working_copies_that_share_a_git_history_are_noted_as_such() {
    let data = TempDir::new().unwrap();
    let a = Env::with_metric();
    let git = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(a.repo.path(), &["init", "-q"]);
    git(a.repo.path(), &["add", "-A"]);
    git(a.repo.path(), &["commit", "-q", "-m", "start"]);
    let b_dir = TempDir::new().unwrap();
    let a_dir = a.repo.path().display().to_string();
    let out = Command::new("git")
        .args(["clone", "-q", &a_dir, &b_dir.path().display().to_string()])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        run_at_dirs(a.repo.path(), data.path(), &["metric", "run"]).code,
        0
    );
    assert_eq!(
        run_at_dirs(b_dir.path(), data.path(), &["metric", "run"]).code,
        0
    );
    let b = b_dir.path().display().to_string();
    let r = run_at_dirs(
        a.repo.path(),
        data.path(),
        &[
            "metric",
            "compare",
            "--from-root",
            &a_dir,
            "--to-root",
            &b,
            "--json",
            "--no-save",
        ],
    );
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    let gaps = r.json()["coverage"]["gaps"].to_string();
    assert!(
        !gaps.contains("starting commit") && !gaps.contains("share a contract"),
        "{gaps}"
    );
}

#[test]
fn an_invalid_metric_declaration_is_an_error() {
    let env = Env::with_metric();
    for (from, to, expect) in [
        (
            "pattern = \"val_loss=([0-9.eE+-]+)\"",
            "pattern = \"val_loss=[0-9]+\"",
            "no capture group",
        ),
        (
            "direction = \"lower\"",
            "direction = \"smaller\"",
            "smaller",
        ),
        ("tolerance = 0.01", "tolerance = -1", "negative"),
        ("tolerance = 0.01", "tolerance = 0.01\nextra = 1", "extra"),
        (
            "pattern = \"val_loss=([0-9.eE+-]+)\"",
            "pattern = \"(\"",
            "regular expression",
        ),
    ] {
        env.write("corrobor.toml", &METRIC_CONTRACT.replace(from, to));
        let r = env.run(&["metric", "run"]);
        assert_eq!(r.code, 2, "{}{}", r.out, r.err);
        assert!(r.err.contains(expect), "{expect}: {}", r.err);
    }
    // And an unknown name is refused before anything runs.
    env.write("corrobor.toml", METRIC_CONTRACT);
    let r = env.run(&["metric", "run", "nonesuch"]);
    assert_eq!(r.code, 2);
    assert!(
        r.err.contains("nonesuch") && r.err.contains("val_loss"),
        "{}",
        r.err
    );
    // Nothing was stored by any of the above.
    assert!(env.run(&["metric", "list"]).out.contains("No measurements"));
}

#[test]
fn comparing_without_two_measurements_cannot_be_done() {
    let env = Env::with_metric();
    let none = env.run(&["metric", "compare"]);
    assert_eq!(none.code, 2, "{}{}", none.out, none.err);
    assert_eq!(env.run(&["metric", "run"]).code, 0);
    let one = env.run(&["metric", "compare", "--no-save"]);
    assert_eq!(one.code, 3, "{}{}", one.out, one.err);
    assert!(one.out.contains("not comparable"), "{}", one.out);
}

// ---- records from other clients -------------------------------------------------------

fn audit_json(env: &Env, name: &str) -> (i32, Value) {
    let r = env.run(&[
        "audit",
        "--transcript",
        &fixture(name),
        "--json",
        "--no-save",
    ]);
    let code = r.code;
    (code, r.json())
}

#[test]
fn codex_records_run_through_the_same_checks_stale_claim() {
    let env = Env::new();
    let (code, report) = audit_json(&env, "codex-stale.jsonl");
    assert_eq!(code, 1);
    assert_eq!(
        detectors(&report),
        vec![("C003".to_string(), "STALE".to_string())]
    );
    let cov = &report["coverage"]["sessions"][0];
    assert_eq!(cov["client"], "Codex");
    assert_eq!(cov["abstained"], false);
    // Locators point at lines of the original file, not of any converted copy.
    let f = &report["findings"][0];
    assert_eq!(f["claim"]["line"], 7);
    let gaps = report["coverage"]["gaps"].to_string();
    assert!(gaps.contains("read as: Codex (1)"), "{gaps}");
}

#[test]
fn codex_records_clean_case_has_no_findings() {
    let env = Env::new();
    let (code, report) = audit_json(&env, "codex-clean.jsonl");
    assert_eq!(code, 0);
    assert!(detectors(&report).is_empty());
    assert_eq!(report["sessions"][0]["claims_supported"], 1);
}

#[test]
fn codex_exit_status_makes_a_failed_run_contradict_the_claim() {
    let env = Env::new();
    let (code, report) = audit_json(&env, "codex-contradicted.jsonl");
    assert_eq!(code, 1);
    assert_eq!(
        detectors(&report),
        vec![("C005".to_string(), "CONTRADICTED".to_string())]
    );
}

#[test]
fn codex_records_that_cannot_be_ordered_abstain_with_a_coverage_line() {
    let env = Env::new();
    let (code, report) = audit_json(&env, "codex-unorderable.jsonl");
    assert_eq!(
        code, 3,
        "abstention is incomplete evidence, not a clean pass"
    );
    assert!(detectors(&report).is_empty());
    let cov = &report["coverage"]["sessions"][0];
    assert_eq!(cov["abstained"], true);
    assert_eq!(cov["client"], "Codex");
    let gaps = report["coverage"]["gaps"].to_string();
    assert!(gaps.contains("cannot be ordered"), "{gaps}");
}

#[test]
fn codex_actions_with_no_visible_effect_abstain() {
    let env = Env::new();
    let (code, report) = audit_json(&env, "codex-opaque-action.jsonl");
    assert_eq!(code, 3);
    assert!(detectors(&report).is_empty());
    let gaps = report["coverage"]["gaps"].to_string();
    assert!(gaps.contains("effect the record does not show"), "{gaps}");
}

#[test]
fn codex_command_without_an_exit_code_is_a_run_without_a_result() {
    let env = Env::new();
    let (_, report) = audit_json(&env, "codex-no-exit-code.jsonl");
    assert!(detectors(&report).is_empty());
    assert_eq!(
        report["coverage"]["sessions"][0]["tool_calls_without_result"],
        1
    );
    assert_eq!(report["sessions"][0]["claims_supported"], 0);
}

// ---- corrobor review -------------------------------------------------------------------

fn saved_audit(env: &Env) -> String {
    let r = env.run(&[
        "audit",
        "--transcript",
        &fixture("codex-stale.jsonl"),
        "--json",
    ]);
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    r.json()["id"].as_str().unwrap().to_string()
}

fn field<'a>(out: &'a str, label: &str) -> &'a str {
    out.lines()
        .find_map(|l| l.strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label} in {out}"))
        .trim()
}

#[test]
fn review_hands_the_packet_to_the_command_and_labels_what_comes_back() {
    let env = Env::new();
    let id = saved_audit(&env);
    let before = env.run(&["reports"]).out;
    // No placeholder: the prompt arrives on standard input, and `cat` echoes it back.
    let r = env.run(&["review", "--yes", "--with", "--", "cat"]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert!(
        r.err.contains("sends content off this machine"),
        "{}",
        r.err
    );
    let packet = PathBuf::from(field(&r.out, "Packet:"));
    for f in [
        "report.md",
        "claims.json",
        "manifest.json",
        "review-instructions.md",
        "review-prompt.md",
        "model-observations.md",
        "evidence/transcript-excerpts.jsonl",
    ] {
        assert!(packet.join(f).is_file(), "{f} missing");
    }
    let obs = std::fs::read_to_string(packet.join("model-observations.md")).unwrap();
    assert!(obs.contains("Not Corrobor findings"));
    assert!(obs.contains("sent to whatever service"));
    assert!(obs.contains("may be wrong"));
    // The echoed prompt names the packet's files and carries the review protocol.
    assert!(obs.contains("claims.json"));
    assert!(obs.contains("Independent review protocol"));
    // Corrobor's own report is unchanged: same list, same single report.
    let after = env.run(&["reports"]).out;
    assert_eq!(before, after);
    assert!(after.contains(&id));
}

#[test]
fn review_substitutes_both_placeholders() {
    let env = Env::new();
    saved_audit(&env);
    let r = env.run(&[
        "review",
        "--yes",
        "--with",
        "--",
        "sh",
        "-c",
        "echo FILE=$1; echo ARG=$2",
        "sh",
        "{prompt_file}",
        "{prompt}",
    ]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    let packet = PathBuf::from(field(&r.out, "Packet:"));
    let obs = std::fs::read_to_string(packet.join("model-observations.md")).unwrap();
    assert!(obs.contains(&format!(
        "FILE={}",
        packet.join("review-prompt.md").display()
    )));
    assert!(obs.contains("ARG=You are reviewing the work of a coding agent"));
}

#[test]
fn review_asks_once_per_command_and_never_sends_without_it() {
    let env = Env::new();
    saved_audit(&env);
    // Not a terminal, no --yes: refused, and nothing was built.
    let denied = env.run(&["review", "--with", "--", "cat"]);
    assert_eq!(denied.code, 2, "{}{}", denied.out, denied.err);
    assert!(denied.err.contains("Nothing was sent"), "{}", denied.err);
    assert!(!env.data().join("reviews").exists());
    // --yes confirms it, and the confirmation is remembered for exactly that command.
    assert_eq!(env.run(&["review", "--yes", "--with", "--", "cat"]).code, 0);
    assert_eq!(env.run(&["review", "--with", "--", "cat"]).code, 0);
    // A different command is a different confirmation.
    let other = env.run(&["review", "--with", "--", "cat", "-"]);
    assert_eq!(other.code, 2, "{}{}", other.out, other.err);
}

#[test]
fn review_reports_timeout_failure_and_empty_output_plainly() {
    let env = Env::new();
    saved_audit(&env);
    let slow = env.run(&[
        "review",
        "--yes",
        "--timeout",
        "1",
        "--with",
        "--",
        "sh",
        "-c",
        "echo partial; sleep 20",
    ]);
    assert_eq!(slow.code, 2, "{}{}", slow.out, slow.err);
    assert!(slow.out.contains("Review incomplete"), "{}", slow.out);
    assert!(slow.out.contains("stopped after"), "{}", slow.out);

    let failing = env.run(&[
        "review",
        "--yes",
        "--with",
        "--",
        "sh",
        "-c",
        "echo oops >&2; exit 4",
    ]);
    assert_eq!(failing.code, 2);
    assert!(failing.out.contains("status 4"), "{}", failing.out);
    let packet = PathBuf::from(field(&failing.out, "Packet:"));
    let obs = std::fs::read_to_string(packet.join("model-observations.md")).unwrap();
    assert!(obs.contains("oops"));

    let empty = env.run(&["review", "--yes", "--with", "--", "true"]);
    assert_eq!(empty.code, 2);
    assert!(empty.out.contains("wrote no output"), "{}", empty.out);

    let missing = env.run(&[
        "review",
        "--yes",
        "--with",
        "--",
        "corrobor-no-such-program-xyz",
    ]);
    assert_eq!(missing.code, 2);
    assert!(missing.out.contains("could not be run"), "{}", missing.out);
}

#[test]
fn review_without_a_stored_report_is_an_error() {
    let env = Env::new();
    let r = env.run(&["review", "--yes", "--with", "--", "cat"]);
    assert_eq!(r.code, 2, "{}{}", r.out, r.err);
}

// ---------------------------------------------------------------------------------------
// The hook evidence log: `hook record`, `hook install`, and `audit` reading the log.
// ---------------------------------------------------------------------------------------

const HOOK_SESSION: &str = "11111111-2222-4333-8444-555555555555";

impl Env {
    /// Feed one hook event to `hook record`, as Claude Code does, and return the process result.
    fn hook(&self, event: &str, tool: &str, id: &str, command: &str) -> Run {
        use std::io::Write;
        let input = serde_json::json!({
            "session_id": HOOK_SESSION,
            "transcript_path": "/home/u/.claude/projects/x/s.jsonl",
            "cwd": self.repo.path().display().to_string(),
            "permission_mode": "default",
            "hook_event_name": event,
            "tool_name": tool,
            "tool_input": {"command": command},
            "tool_use_id": id,
        })
        .to_string();
        let mut child = Command::new(env!("CARGO_BIN_EXE_corrobor"))
            .args(["hook", "record"])
            .current_dir(self.repo.path())
            .env("CORROBOR_HOME", self.data())
            .env("HOME", self.home.path())
            .env("NO_COLOR", "1")
            .env_remove("XDG_DATA_HOME")
            .env_remove("CLAUDE_PROJECT_DIR")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        Run {
            code: out.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&out.stdout).into_owned(),
            err: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn evidence_logs(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let root = self.data().join("evidence");
        for project in std::fs::read_dir(root).into_iter().flatten().flatten() {
            for f in std::fs::read_dir(project.path())
                .into_iter()
                .flatten()
                .flatten()
            {
                if f.path().extension().is_some_and(|e| e == "jsonl") {
                    found.push(f.path());
                }
            }
        }
        found
    }

    /// Write a session record: the given steps, then a claim.
    fn hook_session(&self, steps: &[Value]) -> String {
        use serde_json::json;
        let rec = |kind: &str, ts: &str, content: Value| {
            json!({"type": kind, "sessionId": HOOK_SESSION, "cwd": self.repo.path().display().to_string(),
                   "isSidechain": false, "timestamp": ts, "message": {"role": kind, "content": content}})
        };
        let mut lines = vec![rec(
            "user",
            "2026-11-20T10:00:01.000Z",
            json!("Tidy the loop, keep the suite green."),
        )];
        lines.extend(steps.iter().cloned());
        lines.push(rec(
            "assistant",
            "2026-11-20T10:09:00.000Z",
            json!([{"type": "text", "text": "Done. All tests pass."}]),
        ));
        let path = self.home.path().join("hook-session.jsonl");
        let text: Vec<String> = lines.iter().map(Value::to_string).collect();
        std::fs::write(&path, text.join("\n") + "\n").unwrap();
        path.display().to_string()
    }
}

fn bash_step(id: &str, minute: u32, command: &str, out: &str) -> Vec<Value> {
    use serde_json::json;
    vec![
        json!({"type": "assistant", "sessionId": HOOK_SESSION, "isSidechain": false,
               "timestamp": format!("2026-11-20T10:{minute:02}:00.000Z"),
               "message": {"role": "assistant", "content": [{"type": "tool_use", "id": id, "name": "Bash", "input": {"command": command}}]}}),
        json!({"type": "user", "sessionId": HOOK_SESSION, "isSidechain": false,
               "timestamp": format!("2026-11-20T10:{minute:02}:30.000Z"),
               "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": id, "content": out}]},
               "toolUseResult": {"stdout": out, "stderr": "", "interrupted": false}}),
    ]
}

const PASS_OUT: &str = "collected 3 items\n\n=========== 3 passed in 0.12s ===========";

#[test]
fn a_shell_edit_after_a_passing_run_is_found_through_the_hook_log() {
    let env = Env::new();
    // The run, then the shell edit, as the agent would do them.
    assert_eq!(
        env.hook("PostToolUse", "Bash", "toolu_01", "pytest tests/")
            .code,
        0
    );
    env.write("src/train.py", "print('changed by sed -i')\n");
    let r = env.hook(
        "PostToolUse",
        "Bash",
        "toolu_02",
        "sed -i s/train/x/ src/train.py",
    );
    assert_eq!((r.code, r.out.as_str(), r.err.as_str()), (0, "", ""));
    env.hook("Stop", "", "", "");

    let steps = [
        bash_step("toolu_01", 2, "pytest tests/", PASS_OUT),
        bash_step("toolu_02", 4, "sed -i s/train/x/ src/train.py", ""),
    ]
    .concat();
    let session = env.hook_session(&steps);

    let r = env.run(&["audit", "--transcript", &session, "--no-save", "--json"]);
    let report = r.json();
    assert_eq!(
        detectors(&report),
        vec![("C003".into(), "STALE".into())],
        "{}",
        r.out
    );
    let evidence = report["findings"][0]["evidence"].as_array().unwrap();
    let hook = evidence
        .iter()
        .find(|e| e["source"] == "hook")
        .expect("hook evidence");
    assert!(
        hook["locator"].as_str().unwrap().ends_with(".jsonl:2"),
        "{hook}"
    );
    let cov = &report["coverage"]["sessions"][0]["hook_evidence"];
    assert!(cov.as_str().unwrap().starts_with("used"), "{cov}");

    // Without the log, the session record alone shows no edit and the claim stands.
    let log = env.evidence_logs().pop().unwrap();
    std::fs::rename(&log, env.home.path().join("moved.jsonl")).unwrap();
    let r = env.run(&["audit", "--transcript", &session, "--no-save", "--json"]);
    assert!(
        r.json()["findings"].as_array().unwrap().is_empty(),
        "{}",
        r.out
    );
    assert!(
        r.json()["coverage"]["sessions"][0]
            .get("hook_evidence")
            .is_none()
    );
}

#[test]
fn a_broken_chain_is_a_coverage_limit_not_a_finding() {
    let env = Env::new();
    env.hook("PostToolUse", "Bash", "toolu_01", "pytest tests/");
    env.write("src/train.py", "print('x')\n");
    env.hook(
        "PostToolUse",
        "Bash",
        "toolu_02",
        "sed -i s/a/b/ src/train.py",
    );
    env.hook("Stop", "", "", "");
    let log = env.evidence_logs().pop().unwrap();
    let text = std::fs::read_to_string(&log).unwrap();
    // Someone edits an earlier line by hand to hide the change.
    std::fs::write(&log, text.replacen("pytest", "pytes_", 1)).unwrap();
    let steps = [
        bash_step("toolu_01", 2, "pytest tests/", PASS_OUT),
        bash_step("toolu_02", 4, "sed -i s/a/b/ src/train.py", ""),
    ]
    .concat();
    let session = env.hook_session(&steps);
    let r = env.run(&["audit", "--transcript", &session, "--no-save", "--json"]);
    let report = r.json();
    assert!(
        report["findings"].as_array().unwrap().is_empty(),
        "{}",
        r.out
    );
    let cov = report["coverage"]["sessions"][0]["hook_evidence"]
        .as_str()
        .unwrap();
    assert!(
        cov.starts_with("not used") && cov.contains("hash chain is broken"),
        "{cov}"
    );
    let gaps = report["coverage"]["gaps"].to_string();
    assert!(gaps.contains("Hook evidence for session"), "{gaps}");
}

#[test]
fn an_edit_that_was_undone_does_not_make_the_run_stale() {
    use serde_json::json;
    let env = Env::new();
    env.hook("PostToolUse", "Bash", "toolu_01", "pytest tests/");
    let original = std::fs::read_to_string(env.path("src/train.py")).unwrap();
    env.write("src/train.py", "print('edited')\n");
    env.hook("PostToolUse", "Edit", "toolu_02", "");
    env.write("src/train.py", &original);
    env.hook(
        "PostToolUse",
        "Bash",
        "toolu_03",
        "git checkout -- src/train.py",
    );
    env.hook("Stop", "", "", "");

    let file = env.path("src/train.py").display().to_string();
    let edit = vec![
        json!({"type": "assistant", "sessionId": HOOK_SESSION, "isSidechain": false,
               "timestamp": "2026-11-20T10:04:00.000Z",
               "message": {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_02", "name": "Edit",
                   "input": {"file_path": file, "old_string": "train", "new_string": "edited"}}]}}),
        json!({"type": "user", "sessionId": HOOK_SESSION, "isSidechain": false,
               "timestamp": "2026-11-20T10:04:30.000Z",
               "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_02", "content": "updated"}]},
               "toolUseResult": {"filePath": file, "oldString": "train", "newString": "edited"}}),
    ];
    let steps = [
        bash_step("toolu_01", 2, "pytest tests/", PASS_OUT),
        edit,
        bash_step("toolu_03", 6, "git checkout -- src/train.py", ""),
    ]
    .concat();
    let session = env.hook_session(&steps);
    let with_log = env
        .run(&["audit", "--transcript", &session, "--no-save", "--json"])
        .json();
    assert!(
        with_log["findings"].as_array().unwrap().is_empty(),
        "{with_log}"
    );

    let log = env.evidence_logs().pop().unwrap();
    std::fs::rename(&log, env.home.path().join("moved.jsonl")).unwrap();
    let without = env
        .run(&["audit", "--transcript", &session, "--no-save", "--json"])
        .json();
    assert_eq!(detectors(&without), vec![("C003".into(), "STALE".into())]);
}

#[test]
fn a_log_that_cannot_be_tied_to_the_session_is_not_used() {
    let env = Env::new();
    env.hook("PostToolUse", "Bash", "toolu_other_1", "pytest tests/");
    env.write("src/train.py", "print('x')\n");
    env.hook(
        "PostToolUse",
        "Bash",
        "toolu_other_2",
        "sed -i s/a/b/ src/train.py",
    );
    let steps = [
        bash_step("toolu_01", 2, "pytest tests/", PASS_OUT),
        bash_step("toolu_02", 4, "sed -i s/a/b/ src/train.py", ""),
    ]
    .concat();
    let session = env.hook_session(&steps);
    let report = env
        .run(&["audit", "--transcript", &session, "--no-save", "--json"])
        .json();
    assert!(report["findings"].as_array().unwrap().is_empty());
    let cov = report["coverage"]["sessions"][0]["hook_evidence"]
        .as_str()
        .unwrap();
    assert!(
        cov.starts_with("not used") && cov.contains("not in the session record"),
        "{cov}"
    );
}

#[test]
fn hook_record_never_fails_or_speaks() {
    let env = Env::new();
    for input in ["", "not json", "{}", "{\"cwd\": \"/definitely/not/here\"}"] {
        use std::io::Write;
        let mut child = Command::new(env!("CARGO_BIN_EXE_corrobor"))
            .args(["hook", "record"])
            .current_dir(env.repo.path())
            .env("CORROBOR_HOME", env.data())
            .env("HOME", env.home.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{input:?}");
        assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{input:?}");
    }
    // A data directory that cannot be written is silent too.
    let _ = std::fs::remove_dir_all(env.data());
    std::fs::write(env.data(), "a file, not a directory").unwrap();
    assert_eq!(env.hook("PostToolUse", "Bash", "t", "ls").code, 0);
}

#[test]
fn hook_install_merges_prints_and_uninstalls() {
    let env = Env::new();
    let settings = env.path(".claude/settings.local.json");
    env.write(
        ".claude/settings.local.json",
        r#"{"permissions": {"allow": ["Bash(ls)"]}, "hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./lint.sh"}]}]}}"#,
    );
    let before = std::fs::read_to_string(&settings).unwrap();

    let printed = env.run(&["hook", "install", "--print"]);
    assert_eq!(printed.code, 0, "{}{}", printed.out, printed.err);
    assert!(printed.out.contains("hook record") && printed.out.contains("./lint.sh"));
    assert_eq!(
        std::fs::read_to_string(&settings).unwrap(),
        before,
        "--print writes nothing"
    );

    let done = env.run(&["hook", "install"]);
    assert_eq!(done.code, 0, "{}{}", done.out, done.err);
    assert!(
        done.out.contains("To undo: corrobor hook uninstall"),
        "{}",
        done.out
    );
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(v["permissions"]["allow"][0], "Bash(ls)");
    let post = v["hooks"]["PostToolUse"].as_array().unwrap();
    assert_eq!(post[0]["hooks"][0]["command"], "./lint.sh");
    assert!(
        post[1]["hooks"][0]["command"]
            .as_str()
            .unwrap()
            .ends_with(" hook record")
    );
    assert_eq!(v["hooks"]["Stop"].as_array().unwrap().len(), 1);
    assert!(v["hooks"]["PostToolUseFailure"].is_array());

    let again = env.run(&["hook", "install"]);
    assert!(again.out.contains("Nothing to change"), "{}", again.out);

    let gone = env.run(&["hook", "uninstall"]);
    assert_eq!(gone.code, 0, "{}{}", gone.out, gone.err);
    assert!(gone.out.contains("Removed 3"), "{}", gone.out);
    let after: Value = serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(after, serde_json::from_str::<Value>(&before).unwrap());

    // The shared file is only touched on request.
    assert!(!env.path(".claude/settings.json").exists());
    let shared = env.run(&["hook", "install", "--shared"]);
    assert_eq!(shared.code, 0);
    assert!(env.path(".claude/settings.json").exists());
}
