//! Regression corpus: every recorded false alarm and its paired true positives.
//!
//! Cases live in `tests/corpus/<group>/<subgroup>/<case>/`, each with a `session.jsonl` and an
//! `expected.json`. See `tests/corpus/held_out/README.md` for the reserved folder.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;

fn corpus_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus")
}

/// Every directory below `dir` that holds a `session.jsonl`, skipping `held_out`.
fn find_cases(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    if paths
        .iter()
        .any(|p| p.file_name().is_some_and(|n| n == "session.jsonl"))
    {
        out.push(dir.to_path_buf());
        return;
    }
    for p in paths {
        if p.is_dir() && p.file_name().is_none_or(|n| n != "held_out") {
            find_cases(&p, out);
        }
    }
}

fn all_cases() -> Vec<PathBuf> {
    let mut out = Vec::new();
    find_cases(&corpus_root(), &mut out);
    out
}

fn rel(case: &Path) -> String {
    case.strip_prefix(corpus_root())
        .unwrap_or(case)
        .display()
        .to_string()
}

fn len_of(v: &Value, key: &str) -> usize {
    v.get(key).and_then(Value::as_array).map_or(0, Vec::len)
}

fn finding_set(v: &Value) -> BTreeMap<(String, String, String), usize> {
    let mut m = BTreeMap::new();
    for f in v
        .get("findings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let g = |k: &str| f.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        *m.entry((g("detector"), g("verdict"), g("tier")))
            .or_insert(0) += 1;
    }
    m
}

fn fmt_set(m: &BTreeMap<(String, String, String), usize>) -> String {
    let items: Vec<String> = m
        .iter()
        .map(|((d, v, t), n)| format!("{d} {v} {t} x{n}"))
        .collect();
    format!("[{}]", items.join(", "))
}

fn check_case(case: &Path) -> Vec<String> {
    let name = rel(case);
    let expected: Value = match std::fs::read_to_string(case.join("expected.json"))
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(v) => v,
        Err(e) => return vec![format!("{name}: cannot read expected.json: {e}")],
    };

    let home = TempDir::new().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_corrobor"));
    cmd.args([
        "audit",
        "--json",
        "--no-save",
        "--transcript",
        "session.jsonl",
    ]);
    let mut extra: Vec<String> = std::fs::read_dir(case)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".jsonl") && n != "session.jsonl")
        .collect();
    extra.sort();
    for n in extra {
        cmd.args(["--transcript", &n]);
    }
    // An optional hook evidence log, kept next to the session record.
    if case.join("evidence.log").exists() {
        cmd.args(["--evidence", "evidence.log"]);
    }
    if case.join("corrobor.toml").exists() {
        cmd.args(["--suite-config", "corrobor.toml"]);
    }
    let output = cmd
        .current_dir(case)
        .env("CORROBOR_HOME", home.path())
        .env("HOME", home.path())
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let actual: Value = match serde_json::from_str(&stdout) {
        Ok(v) => v,
        Err(e) => {
            return vec![format!(
                "{name}: stdout is not JSON ({e}); stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            )];
        }
    };

    let mut errs = Vec::new();
    let want = finding_set(&expected);
    let got = finding_set(&actual);
    if want != got {
        errs.push(format!(
            "{name}: findings expected {} actual {}",
            fmt_set(&want),
            fmt_set(&got)
        ));
    }
    let mut num = |key: &str, actual_n: usize, at_least: bool| {
        if let Some(e) = expected.get(key).and_then(Value::as_u64) {
            let e = e as usize;
            let ok = if at_least {
                actual_n >= e
            } else {
                actual_n == e
            };
            if !ok {
                let rel_op = if at_least { "at least " } else { "" };
                errs.push(format!(
                    "{name}: {key} expected {rel_op}{e} actual {actual_n}"
                ));
            }
        }
    };
    let supported: u64 = actual
        .get("sessions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|s| s.get("claims_supported").and_then(Value::as_u64))
        .sum();
    num("supported", supported as usize, false);
    num("unverified", len_of(&actual, "unverified"), false);
    num("inconclusive", len_of(&actual, "inconclusive"), false);
    num("observations_min", len_of(&actual, "observations"), true);
    // Coverage lines that must appear, by a distinctive phrase.
    for (key, pointer) in [
        ("gaps_contain", "/coverage/gaps"),
        ("checks_run_contain", "/coverage/checks_run"),
    ] {
        let lines: Vec<String> = actual
            .pointer(pointer)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|g| g.as_str().map(String::from))
            .collect();
        for want in expected
            .get(key)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !lines.iter().any(|g| g.contains(want)) {
                errs.push(format!(
                    "{name}: {pointer} has no line with {want:?}: {lines:?}"
                ));
            }
        }
    }
    errs
}

#[test]
fn corpus_behaviour() {
    let cases = all_cases();
    assert!(!cases.is_empty(), "no corpus cases found");
    let mut failures = Vec::new();
    for case in &cases {
        failures.extend(check_case(case));
    }
    assert!(
        failures.is_empty(),
        "{} corpus mismatch(es) over {} cases:\n{}",
        failures.len(),
        cases.len(),
        failures.join("\n")
    );
}

#[test]
fn corpus_is_large_enough_and_explained() {
    let cases = all_cases();
    let count = |prefix: &str| cases.iter().filter(|c| rel(c).starts_with(prefix)).count();
    assert!(count("true_positives/") >= 6, "need 6 true positives");
    assert!(count("false_positives/") >= 17, "need 17 false positives");
    assert!(
        count("incomplete_evidence/") >= 6,
        "need 6 incomplete-evidence cases"
    );
    for case in &cases {
        let text = std::fs::read_to_string(case.join("expected.json")).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        let why = v.get("why").and_then(Value::as_str).unwrap_or("");
        assert!(!why.trim().is_empty(), "{}: empty why", rel(case));
    }
}
