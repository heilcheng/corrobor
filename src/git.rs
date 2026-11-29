//! Read-only git inspection.
//!
//! Every call uses a fixed argument list, never a shell, and switches off the mechanisms
//! through which a repository can make git run its own programs: fsmonitor, hooks, pager,
//! external diff drivers, textconv, and clean, smudge and process filters. Driver names are
//! read from the configuration (which runs nothing) and each one is blanked. Submodules are
//! ignored, because git would run in them under their own configuration.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A git command with every repository-configured program switched off.
fn base(root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(root)
        .args([
            "--no-pager",
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.pager=cat",
            "-c",
            "core.sshCommand=false",
            "-c",
            "core.gitProxy=false",
            "-c",
            "credential.helper=",
            "-c",
            "log.showSignature=false",
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env_remove("GIT_EXTERNAL_DIFF")
        .env_remove("GIT_SSH")
        .env_remove("GIT_SSH_COMMAND")
        .env_remove("GIT_PROXY_COMMAND")
        .env_remove("GIT_ASKPASS")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

/// Settings that blank every filter, diff and merge driver named in the configuration.
/// Reading configuration runs nothing.
fn driver_overrides(root: &Path) -> Vec<(String, String)> {
    let Ok(out) = base(root)
        .args([
            "config",
            "--null",
            "--name-only",
            "--get-regexp",
            r"^(filter|diff|merge)\.",
        ])
        .output()
    else {
        return Vec::new();
    };
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut seen = BTreeSet::new();
    for key in String::from_utf8_lossy(&out.stdout).split('\0') {
        let Some((section, rest)) = key.split_once('.') else {
            continue;
        };
        let Some((name, _var)) = rest.rsplit_once('.') else {
            continue;
        };
        if !seen.insert((section.to_string(), name.to_string())) {
            continue;
        }
        let blank: &[&str] = match section {
            "filter" => &["clean", "smudge", "process"],
            "diff" => &["textconv", "command"],
            "merge" => &["driver", "recursive"],
            _ => continue,
        };
        for var in blank {
            pairs.push((format!("{section}.{name}.{var}"), String::new()));
        }
        if section == "filter" {
            pairs.push((format!("filter.{name}.required"), "false".into()));
        }
    }
    pairs
}

fn git(root: &Path, args: &[&str]) -> Option<Output> {
    let mut cmd = base(root);
    // Keys travel in the environment so a driver name containing `=` cannot be misparsed.
    let overrides = driver_overrides(root);
    if !overrides.is_empty() {
        cmd.env("GIT_CONFIG_COUNT", overrides.len().to_string());
        for (i, (k, v)) in overrides.iter().enumerate() {
            cmd.env(format!("GIT_CONFIG_KEY_{i}"), k);
            cmd.env(format!("GIT_CONFIG_VALUE_{i}"), v);
        }
    }
    cmd.args(args).output().ok()
}

fn text(out: Output) -> Option<String> {
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn toplevel(dir: &Path) -> Option<PathBuf> {
    let s = text(git(dir, &["rev-parse", "--show-toplevel"])?)?;
    (!s.is_empty()).then(|| PathBuf::from(s))
}

/// Whether `root` is inside a git working tree.
pub fn is_repository(root: &Path) -> bool {
    git(root, &["rev-parse", "--is-inside-work-tree"])
        .and_then(text)
        .is_some_and(|s| s == "true")
}

pub fn head(root: &Path) -> Option<String> {
    text(git(root, &["rev-parse", "--verify", "--quiet", "HEAD"])?).filter(|s| !s.is_empty())
}

pub fn is_dirty(root: &Path) -> Option<bool> {
    text(git(
        root,
        &["status", "--porcelain", "--ignore-submodules=all"],
    )?)
    .map(|s| !s.is_empty())
}

/// Resolve a user-supplied revision to a full commit id. Anything that could be read as an
/// option is refused before it reaches git.
pub fn resolve(root: &Path, rev: &str) -> Option<String> {
    if rev.is_empty() || rev.starts_with('-') {
        return None;
    }
    let spec = format!("{rev}^{{commit}}");
    text(git(root, &["rev-parse", "--verify", "--quiet", &spec])?).filter(|s| !s.is_empty())
}

/// The best common ancestor of two commits, when git can find one in this repository.
pub fn merge_base(root: &Path, a: &str, b: &str) -> Option<String> {
    if a.is_empty() || b.is_empty() || a.starts_with('-') || b.starts_with('-') {
        return None;
    }
    text(git(root, &["merge-base", a, b])?).filter(|s| !s.is_empty())
}

/// Files that differ between a commit and the working tree, as `(status, path)`.
pub fn changed_since(root: &Path, commit: &str) -> Option<Vec<(char, String)>> {
    let out = git(
        root,
        &[
            "diff",
            "--name-status",
            "--no-renames",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=all",
            "-z",
            commit,
            "--",
        ],
    )?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut fields = raw.split('\0').filter(|f| !f.is_empty());
    let mut changes = Vec::new();
    while let (Some(status), Some(path)) = (fields.next(), fields.next()) {
        changes.push((status.chars().next().unwrap_or('M'), path.to_string()));
    }
    Some(changes)
}

/// File content at a commit, or `None` if the path did not exist there.
pub fn show(root: &Path, commit: &str, path: &str) -> Option<Vec<u8>> {
    let spec = format!("{commit}:{path}");
    let out = git(root, &["show", "--no-textconv", &spec])?;
    out.status.success().then_some(out.stdout)
}

/// A unified diff of selected paths between a commit and the working tree.
pub fn diff_patch(root: &Path, commit: &str, paths: &[String]) -> Option<String> {
    if paths.is_empty() {
        return Some(String::new());
    }
    let mut args = vec![
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--ignore-submodules=all",
        commit,
        "--",
    ];
    args.extend(paths.iter().map(String::as_str));
    let out = git(root, &args)?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}
