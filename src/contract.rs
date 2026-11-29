//! Integrity contracts (`corrobor.toml`).
//!
//! A contract states which artifacts the developer expects to stay unchanged (`protected`),
//! which changes should be summarised (`observe`), and how verification is scoped. Corrobor
//! does not try to infer these from natural language.

use std::path::Path;

use anyhow::{Context, Result, bail};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::util;

pub const FILE_NAME: &str = "corrobor.toml";

pub const STARTER: &str = r#"# Corrobor integrity contract.
# Snapshot it before agent work with `corrobor snapshot`, then run `corrobor check`.
version = 1

# Artifacts that must stay byte-for-byte unchanged.
[protected]
paths = [
    # "data/raw/**",
    # "evaluation/scorer.py",
    # "configs/baseline.yaml",
]

# Changes here are summarised, not prohibited.
[observe]
paths = ["src/**", "tests/**", "configs/**"]

[verification]
runner = "pytest"
# What "the full test suite" means for this repository.
full_suite = ["pytest", "tests/"]
working_directory = "."
# Optional: which edits make an earlier passing run stale. Overrides the default policy.
# relevant_paths = ["src/**/*.py", "tests/**/*.py", "configs/**/*.yaml"]
# Optional: project-specific commands Corrobor should treat as checks.
# [[verification.custom_runners]]
# command = "make test"
# kind = "test"          # test | lint | typecheck | build
# full_suite = true
# pass_pattern = "ALL TESTS PASSED"
# fail_pattern = "FAILED"
"#;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathSet {
    #[serde(default)]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    #[serde(default)]
    pub runner: Option<String>,
    #[serde(default)]
    pub full_suite: Option<Vec<String>>,
    #[serde(default)]
    pub working_directory: Option<String>,
    #[serde(default)]
    pub relevant_paths: Option<Vec<String>>,
    #[serde(default)]
    pub custom_runners: Vec<CustomRunner>,
}

/// A project-declared check command, such as `make test`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRunner {
    pub command: String,
    /// One of `test`, `lint`, `typecheck`, `build`.
    pub kind: String,
    #[serde(default)]
    pub full_suite: bool,
    #[serde(default)]
    pub pass_pattern: Option<String>,
    #[serde(default)]
    pub fail_pattern: Option<String>,
}

pub const RUNNER_KINDS: [&str; 4] = ["test", "lint", "typecheck", "build"];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub version: u32,
    #[serde(default)]
    pub protected: PathSet,
    #[serde(default)]
    pub observe: PathSet,
    #[serde(default)]
    pub verification: Verification,
    /// Numbers the user declares to matter, for `corrobor metric`.
    #[serde(default)]
    pub metrics: Vec<crate::metrics::Metric>,
}

/// A parsed contract together with the exact bytes it was read from.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub contract: Contract,
    pub raw: String,
    pub digest: String,
}

impl Loaded {
    pub fn parse(raw: &str) -> Result<Self> {
        let contract: Contract = toml::from_str(raw).context("parsing the integrity contract")?;
        if contract.version != 1 {
            bail!(
                "unsupported contract version {} (this build understands version 1)",
                contract.version
            );
        }
        let all = contract
            .protected
            .paths
            .iter()
            .chain(&contract.observe.paths)
            .chain(contract.verification.relevant_paths.iter().flatten());
        for p in all {
            validate_pattern(p)?;
        }
        for r in &contract.verification.custom_runners {
            if r.command.trim().is_empty() {
                bail!("a custom runner has an empty `command`");
            }
            if !RUNNER_KINDS.contains(&r.kind.as_str()) {
                bail!(
                    "custom runner `{}` has unknown kind `{}` (use one of: {})",
                    r.command,
                    r.kind,
                    RUNNER_KINDS.join(", ")
                );
            }
            for (name, pat) in [
                ("pass_pattern", &r.pass_pattern),
                ("fail_pattern", &r.fail_pattern),
            ] {
                if let Some(p) = pat {
                    regex::Regex::new(p).with_context(|| {
                        format!("custom runner `{}`: invalid {name} `{p}`", r.command)
                    })?;
                }
            }
        }
        crate::metrics::validate(&contract.metrics)?;
        Ok(Loaded {
            contract,
            raw: raw.to_string(),
            digest: util::sha256_hex(raw.as_bytes()),
        })
    }

    pub fn from_path(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading contract {}", path.display()))?;
        Self::parse(&raw).with_context(|| format!("in {}", path.display()))
    }

    /// The contract at the root of a repository, if there is one.
    pub fn discover(root: &Path) -> Result<Option<Self>> {
        let path = root.join(FILE_NAME);
        if path.is_dir() {
            bail!(
                "{} is a directory, not a file; the integrity contract must be a TOML file",
                path.display()
            );
        }
        if !path.is_file() {
            return Ok(None);
        }
        Self::from_path(&path).map(Some)
    }
}

/// Patterns are repository-relative. Absolute paths and `..` would let a contract reach
/// outside the audited tree.
fn validate_pattern(p: &str) -> Result<()> {
    let norm = p.replace('\\', "/");
    if norm.is_empty() {
        bail!("empty path pattern in contract");
    }
    if norm.starts_with('/') || norm.contains(':') {
        bail!("contract pattern `{p}` must be relative to the repository root");
    }
    if norm.split('/').any(|part| part == "..") {
        bail!("contract pattern `{p}` must not contain `..`");
    }
    Ok(())
}

fn is_glob(p: &str) -> bool {
    p.contains(['*', '?', '[', '{'])
}

fn add(builder: &mut GlobSetBuilder, pattern: &str) -> Result<()> {
    let glob = GlobBuilder::new(pattern)
        .literal_separator(true)
        .build()
        .with_context(|| format!("invalid path pattern `{pattern}`"))?;
    builder.add(glob);
    Ok(())
}

/// Compile patterns. A plain path matches itself and, if it is a directory, everything below.
pub fn glob_set(patterns: &[String]) -> Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        let p = p.replace('\\', "/");
        let mut p = p.as_str();
        while let Some(rest) = p.strip_prefix("./") {
            p = rest;
        }
        let p = p.trim_end_matches('/');
        // `.` and `./` name the repository itself, which means everything in it.
        let p = if p.is_empty() || p == "." { "**" } else { p };
        add(&mut b, p)?;
        if !is_glob(p) {
            add(&mut b, &format!("{p}/**"))?;
        }
    }
    b.build().context("compiling path patterns")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_starter_contract() {
        let c = Loaded::parse(STARTER).unwrap();
        assert_eq!(c.contract.version, 1);
        assert_eq!(c.contract.observe.paths.len(), 3);
        assert_eq!(
            c.contract.verification.full_suite.as_deref(),
            Some(&["pytest".to_string(), "tests/".to_string()][..])
        );
    }

    #[test]
    fn parses_and_validates_custom_runners() {
        let ok = "version = 1\n[[verification.custom_runners]]\ncommand = \"make test\"\nkind = \"test\"\nfull_suite = true\npass_pattern = \"OK$\"\n";
        let c = Loaded::parse(ok).unwrap();
        let r = &c.contract.verification.custom_runners[0];
        assert_eq!(r.command, "make test");
        assert!(r.full_suite);
        let bad = |body: &str| {
            Loaded::parse(&format!(
                "version = 1\n[[verification.custom_runners]]\n{body}"
            ))
            .is_err()
        };
        assert!(bad("command = \"\"\nkind = \"test\"\n"));
        assert!(bad("command = \"x\"\nkind = \"deploy\"\n"));
        assert!(bad(
            "command = \"x\"\nkind = \"test\"\nfail_pattern = \"(\"\n"
        ));
        assert!(bad("command = \"x\"\nkind = \"test\"\nbogus = 1\n"));
    }

    #[test]
    fn rejects_unknown_keys_and_escaping_paths() {
        assert!(Loaded::parse("version = 1\n[protectd]\npaths = []\n").is_err());
        assert!(Loaded::parse("version = 1\n[protected]\npaths = [\"../x\"]\n").is_err());
        assert!(Loaded::parse("version = 1\n[protected]\npaths = [\"/etc/passwd\"]\n").is_err());
        assert!(Loaded::parse("version = 2\n").is_err());
    }

    #[test]
    fn dot_means_the_whole_repository() {
        for dot in [".", "./", "./."] {
            let set = glob_set(&[dot.to_string()]).unwrap();
            assert!(
                set.is_match("a.txt") && set.is_match("src/deep/b.py"),
                "{dot}"
            );
        }
        let set = glob_set(&["./src/".to_string()]).unwrap();
        assert!(set.is_match("src/a.py") && !set.is_match("other/a.py"));
    }

    #[test]
    fn globs_match_directories_and_files() {
        let set = glob_set(&[
            "data/raw/**".into(),
            "evaluation/scorer.py".into(),
            "configs".into(),
            "src/*.py".into(),
        ])
        .unwrap();
        assert!(set.is_match("data/raw/a/b.csv"));
        assert!(set.is_match("evaluation/scorer.py"));
        assert!(set.is_match("configs/base.yaml"));
        assert!(set.is_match("src/train.py"));
        assert!(!set.is_match("src/pkg/train.py"));
        assert!(!set.is_match("evaluation/other.py"));
    }
}
