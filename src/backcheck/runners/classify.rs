// Derived from VectorInstitute/backcheck (Apache-2.0), commit 9d796e4.
// Modified for Corrobor: module paths and user-facing wording. See NOTICE.

//! Deciding what kind of check a command performs, and what qualifies its result.
//!
//! Adding a runner starts here: recognise the command, then teach [`super::outcome`] to read
//! what it prints.

use regex::Regex;
use std::sync::OnceLock;

use super::command::{strip_invocation, strip_wrappers};
use super::{Caveat, CheckKind, re};

/// Identify the check a command segment performs, if any.
pub fn classify(segment: &str) -> Option<(CheckKind, String)> {
    // A JavaScript package manager running its `test` script. Matched before the package
    // managers are stripped: after stripping, `yarn test` and the shell builtin `test -f` are
    // indistinguishable, and treating `test -f` as a test run would hide a missing suite. The
    // match is anchored behind local wrappers only, so `docker exec app npm test` and
    // `ssh host npm test` (runs elsewhere) are not read. (Corrobor change.)
    let js_head = strip_wrappers(segment, false);
    let js_head = js_head.as_str();
    static JS_TEST: OnceLock<Regex> = OnceLock::new();
    if re(&JS_TEST, r"(?i)^(?:npm|yarn|pnpm|bun)\s+(?:run\s+)?test\b").is_match(js_head) {
        return Some((CheckKind::Test, "npm test".into()));
    }

    let s = strip_invocation(segment);
    let s = s.as_str();
    let lower = s.to_lowercase();
    let head = lower.split_whitespace().next().unwrap_or("");

    // Test runners.
    let test_runners: &[(&str, &str)] = &[
        ("pytest", "pytest"),
        ("tox", "tox"),
        ("nox", "nox"),
        ("unittest", "unittest"),
        ("jest", "jest"),
        ("vitest", "vitest"),
        ("mocha", "mocha"),
        ("ava", "ava"),
        ("rspec", "rspec"),
        ("phpunit", "phpunit"),
        ("ctest", "ctest"),
    ];
    for (needle, name) in test_runners {
        if head == *needle {
            // Listing tests is not running them. (Corrobor change.)
            if is_collect_only(&lower) {
                return None;
            }
            return Some((CheckKind::Test, (*name).to_string()));
        }
    }
    if lower.starts_with("cargo test") || lower.starts_with("cargo nextest") {
        return Some((CheckKind::Test, "cargo test".into()));
    }
    if lower.starts_with("go test") {
        return Some((CheckKind::Test, "go test".into()));
    }
    if lower.starts_with("dotnet test") {
        return Some((CheckKind::Test, "dotnet test".into()));
    }
    if lower.starts_with("mvn ") && lower.contains("test") {
        return Some((CheckKind::Test, "maven".into()));
    }
    if (lower.starts_with("gradle ") || lower.starts_with("./gradlew ")) && lower.contains("test") {
        return Some((CheckKind::Test, "gradle".into()));
    }
    if lower.starts_with("bun test") {
        return Some((CheckKind::Test, "bun test".into()));
    }
    if lower.starts_with("make test") || lower.starts_with("make check") {
        return Some((CheckKind::Test, "make test".into()));
    }
    // Continuous integration is where a lot of verification actually happens. An agent that
    // waits on `gh pr checks` and reads the result has evidence, even though nothing ran locally.
    if lower.starts_with("gh pr checks") || lower.starts_with("gh run watch") {
        return Some((CheckKind::Test, "ci checks".into()));
    }
    // `gh run list` shows one row per workflow run, newest first, so only the first row is
    // about the work in hand. `gh run view` shows a single run. They are kept apart from
    // `gh pr checks`, where every row belongs to the same pull request.
    if lower.starts_with("gh run list") {
        return Some((CheckKind::Test, "ci run".into()));
    }
    if lower.starts_with("gh run view") {
        return Some((CheckKind::Test, "ci run".into()));
    }

    // Type checkers.
    for (needle, name) in [("mypy", "mypy"), ("pyright", "pyright"), ("tsc", "tsc")] {
        if head == needle {
            return Some((CheckKind::TypeCheck, name.to_string()));
        }
    }
    if lower.starts_with("cargo check") {
        return Some((CheckKind::TypeCheck, "cargo check".into()));
    }

    // Linters.
    for (needle, name) in [
        ("ruff", "ruff"),
        ("eslint", "eslint"),
        ("flake8", "flake8"),
        ("pylint", "pylint"),
        ("golangci-lint", "golangci-lint"),
        ("biome", "biome"),
        ("shellcheck", "shellcheck"),
    ] {
        if head == needle {
            return Some((CheckKind::Lint, name.to_string()));
        }
    }
    if lower.starts_with("cargo clippy") {
        return Some((CheckKind::Lint, "clippy".into()));
    }
    if lower.starts_with("cargo fmt") || lower.starts_with("gofmt") {
        return Some((CheckKind::Lint, "format check".into()));
    }
    // pre-commit fans out to the project's own linters, so its summary stands in for them.
    if lower.starts_with("pre-commit run") {
        return Some((CheckKind::Lint, "pre-commit".into()));
    }
    if lower.starts_with("lint-imports") || lower.starts_with("import-linter") {
        return Some((CheckKind::Lint, "import-linter".into()));
    }

    // Builds.
    if lower.starts_with("cargo build") {
        return Some((CheckKind::Build, "cargo build".into()));
    }
    if lower.starts_with("go build") {
        return Some((CheckKind::Build, "go build".into()));
    }
    if lower.starts_with("npm run build") || lower.starts_with("run build") {
        return Some((CheckKind::Build, "npm build".into()));
    }
    // The other scripts a JS project conventionally defines. `npm run lint` is about as common
    // as `npm run build`, and missing it left honest "lint is clean" claims unsupported.
    static JS_SCRIPT: OnceLock<Regex> = OnceLock::new();
    if let Some(c) = re(
        &JS_SCRIPT,
        r"(?i)^(?:npm|yarn|pnpm|bun)\s+(?:run\s+)?(lint|format|typecheck|type-check)\b",
    )
    .captures(js_head)
    {
        let script = c[1].to_lowercase();
        let kind = match script.as_str() {
            "typecheck" | "type-check" => CheckKind::TypeCheck,
            _ => CheckKind::Lint,
        };
        return Some((kind, format!("npm {script}")));
    }
    if lower.starts_with("mkdocs build") {
        return Some((CheckKind::Build, "mkdocs".into()));
    }
    if lower.starts_with("build")
        || lower.starts_with("hatch build")
        || lower.starts_with("maturin build")
    {
        // `python -m build` arrives here with the interpreter already stripped.
        return Some((CheckKind::Build, "python build".into()));
    }
    if lower.starts_with("docker build") || lower.starts_with("docker buildx build") {
        return Some((CheckKind::Build, "docker build".into()));
    }
    if lower.starts_with("sphinx-build") {
        return Some((CheckKind::Build, "sphinx".into()));
    }

    None
}

/// `pytest --collect-only` and `--co` list tests without running any.
pub fn is_collect_only(segment: &str) -> bool {
    let stripped = strip_invocation(segment).to_lowercase();
    let mut tokens = stripped.split_whitespace();
    tokens.next() == Some("pytest")
        && tokens.any(|t| t == "--co" || t == "--collect-only" || t.starts_with("--collect-only="))
}

/// Shell constructs anywhere in the command line that would swallow a non-zero exit.
///
/// These are checked against the whole command rather than a single segment: by the time the line
/// has been split, the `|| true` that neutralises a failing `pytest` is a segment of its own.
pub(crate) fn suppression_caveats(full_command: &str) -> Vec<Caveat> {
    let lower = full_command.to_lowercase();
    let mut out = Vec::new();
    for token in [
        "|| true",
        "|| echo",
        "|| :",
        "; true",
        "set +e",
        "|| exit 0",
    ] {
        if lower.contains(token) {
            out.push(Caveat::FailureSuppressed(token.to_string()));
        }
    }
    out
}

/// Flags and shell tricks that qualify a run.
pub(crate) fn caveats_for(segment: &str, kind: CheckKind) -> Vec<Caveat> {
    let mut out = Vec::new();
    let lower = segment.to_lowercase();
    // The runner's own arguments, without wrappers: `timeout -k 5 600 pytest` has a `-k` that
    // belongs to `timeout`, not to pytest. (Corrobor change.)
    let own = format!(" {}", strip_invocation(segment).to_lowercase());

    if kind == CheckKind::Test {
        for token in [" -k ", " --only", " -run ", " --grep", " -t "] {
            if own.contains(token) {
                out.push(Caveat::SubsetOnly(token.trim().to_string()));
                break;
            }
        }
        // Selectors that run part of the suite. Read from the command with wrappers and
        // assignments removed, so `python -m pytest` is not mistaken for `-m <marker>`.
        // (Corrobor change.)
        let stripped = strip_invocation(segment);
        let tokens: Vec<&str> = stripped.split_whitespace().collect();
        if tokens
            .first()
            .is_some_and(|t| t.eq_ignore_ascii_case("pytest"))
        {
            let hit = tokens.iter().skip(1).find(|t| {
                matches!(
                    **t,
                    "-m" | "--deselect"
                        | "--ignore"
                        | "--ignore-glob"
                        | "--lf"
                        | "--last-failed"
                        | "--sw"
                        | "--stepwise"
                ) || t.starts_with("--deselect=")
                    || t.starts_with("--ignore=")
                    || t.starts_with("--ignore-glob=")
            });
            if let Some(t) = hit {
                if !out.iter().any(|c| matches!(c, Caveat::SubsetOnly(_))) {
                    out.push(Caveat::SubsetOnly(
                        t.split('=').next().unwrap_or(t).to_string(),
                    ));
                }
            }
        }
        // `python -m unittest tests.test_x.TestA.test_b` runs one test. Bare `unittest` and
        // `unittest discover ...` run the suite. (Corrobor change.)
        if let Some(target) = unittest_target(&tokens) {
            if !out.iter().any(|c| matches!(c, Caveat::SubsetOnly(_))) {
                out.push(Caveat::SubsetOnly(target));
            }
        }
        for token in [" -x", " --exitfirst", " --maxfail", " --bail", " -ff"] {
            if own.contains(token) {
                out.push(Caveat::StopsEarly(token.trim().to_string()));
                break;
            }
        }
    }
    // `| tail` keeps the summary of most runners, but `head`/`grep` can drop it entirely.
    for token in ["| head", "|head", "| grep", "|grep"] {
        if lower.contains(token) {
            out.push(Caveat::OutputFiltered(token.trim().to_string()));
            break;
        }
    }
    out
}

/// The module, class, method or file `unittest` was asked to run, if it was given one.
/// `discover` and no target at all mean the whole suite.
fn unittest_target(tokens: &[&str]) -> Option<String> {
    if !tokens
        .first()
        .is_some_and(|t| t.eq_ignore_ascii_case("unittest"))
    {
        return None;
    }
    let mut i = 1;
    while i < tokens.len() {
        let t = tokens[i];
        if matches!(t, "-k" | "--durations") {
            i += 2;
            continue;
        }
        if t.starts_with('-') {
            i += 1;
            continue;
        }
        let t = t.trim_matches(['"', '\'']);
        return if t == "discover" || t.is_empty() {
            None
        } else {
            Some(t.to_string())
        };
    }
    None
}

/// A subset the runner itself reported, read from its output rather than its arguments.
pub(crate) fn reported_subset(output: &str) -> Option<Caveat> {
    static FILTERED: OnceLock<Regex> = OnceLock::new();
    let n: u32 = re(&FILTERED, r"(\d+) filtered out")
        .captures(output)
        .and_then(|c| c[1].parse().ok())?;
    if n == 0 {
        return None;
    }
    Some(Caveat::SubsetOnly(format!("{n} tests filtered out")))
}

/// Does the command also hand the runner a whole directory to walk?
///
/// `pytest tests/test_orchestrator.py tests/` names one file and then the entire suite, so it
/// runs everything; treating it as a subset because a filename appears would be wrong.
fn covers_a_directory(segment: &str) -> bool {
    segment
        .split_whitespace()
        .skip(1)
        .filter(|t| !t.starts_with('-'))
        .any(|t| {
            let t = t.trim_matches(|c| c == '"' || c == '\'');
            t.ends_with('/') || t == "." || t == "./"
        })
}

/// Does the command name specific test files or test ids, rather than a whole suite?
pub(crate) fn targets_specific_tests(segment: &str) -> Option<Caveat> {
    if covers_a_directory(segment) {
        return None;
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    let r = re(
        &RE,
        r"(?i)\s([\w./\\-]*test[\w./\\-]*\.(py|rs|ts|tsx|js|jsx|go|rb|java)(::[\w:]+)?)",
    );
    r.captures(segment)
        .map(|c| Caveat::SubsetOnly(c[1].to_string()))
}
