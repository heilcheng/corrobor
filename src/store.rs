//! Local storage layout.
//!
//! Baselines and reports live outside the audited workspace, under the user's data directory.
//! That keeps an agent editing the repository from touching them by accident. It is not a
//! security boundary: anything running with the same account can still write here.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};

use crate::util;

/// `$CORROBOR_HOME`, else `$XDG_DATA_HOME/corrobor`, else `~/.local/share/corrobor`.
pub fn data_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("CORROBOR_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(dir).join("corrobor"));
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| anyhow!("cannot locate a home directory; set CORROBOR_HOME"))?;
    Ok(PathBuf::from(home)
        .join(".local")
        .join("share")
        .join("corrobor"))
}

/// Identity of a checkout: a readable slug plus a digest of its canonical path, so two
/// repositories or worktrees that share a directory name never collide.
pub fn project_id(root: &Path) -> String {
    let canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let name = canonical
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_else(|| "root".into());
    let slug: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(40)
        .collect();
    let digest = util::sha256_hex(canonical.to_string_lossy().as_bytes());
    format!("{slug}-{}", &digest[..10])
}

pub fn baselines_dir(project: &str) -> Result<PathBuf> {
    Ok(data_dir()?.join("baselines").join(project))
}

pub fn reports_dir(project: &str) -> Result<PathBuf> {
    Ok(data_dir()?.join("reports").join(project))
}

/// Subdirectory names, sorted. Missing directories read as empty.
pub fn list_dirs(dir: &Path) -> Result<Vec<String>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with('.') {
                names.push(name);
            }
        }
    }
    names.sort();
    Ok(names)
}
