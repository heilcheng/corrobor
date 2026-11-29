//! Artifact fingerprinting: walking a tree and hashing what a contract covers.

use std::collections::BTreeMap;
use std::fs::{File, Metadata};
use std::io::Read;
use std::path::Path;
use std::time::UNIX_EPOCH;

use anyhow::{Result, bail};
use globset::GlobSet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::util;

/// Refuse to build manifests beyond this many entries rather than exhaust memory.
pub const MAX_ENTRIES: usize = 2_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    RegularFile,
    Symlink,
    Other,
}

impl Kind {
    pub fn label(&self) -> &'static str {
        match self {
            Kind::RegularFile => "regular_file",
            Kind::Symlink => "symlink",
            Kind::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub path: String,
    pub kind: Kind,
    pub size: u64,
    pub mtime_ns: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hashed {
    Ok(String),
    /// The file changed while it was being read; no stable digest exists.
    Unstable,
    Unreadable(String),
}

fn mtime_ns(meta: &Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Streaming SHA-256 with a before/after metadata check, so a file rewritten mid-read is
/// reported as unstable instead of being given a digest that matches no real state.
pub fn hash_file(path: &Path) -> Hashed {
    let before = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => return Hashed::Unreadable(e.to_string()),
    };
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => return Hashed::Unreadable(e.to_string()),
    };
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Hashed::Unreadable(e.to_string()),
        }
    }
    let after = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => return Hashed::Unreadable(e.to_string()),
    };
    if before.len() != after.len() || mtime_ns(&before) != mtime_ns(&after) {
        return Hashed::Unstable;
    }
    Hashed::Ok(util::hex(hasher.finalize().as_slice()))
}

#[derive(Debug, Default)]
pub struct Scan {
    pub entries: BTreeMap<String, Entry>,
    /// Paths that matched but could not be read consistently, with the reason.
    pub problems: BTreeMap<String, String>,
}

/// Walk `root` and record every non-directory whose relative path matches `set`.
///
/// Symlinks are recorded as symlinks and never followed, so a link cannot pull files from
/// outside the tree into the manifest or hide a substitution.
pub fn scan(root: &Path, set: &GlobSet, with_hash: bool) -> Result<Scan> {
    let mut out = Scan::default();
    let walker = WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| !(e.depth() > 0 && e.file_name() == ".git"));
    for item in walker {
        let item = match item {
            Ok(i) => i,
            Err(e) => {
                let path = e
                    .path()
                    .and_then(|p| util::rel_slash(p, root))
                    .unwrap_or_else(|| "?".into());
                out.problems.insert(path, e.to_string());
                continue;
            }
        };
        if item.file_type().is_dir() {
            continue;
        }
        let Some(rel) = util::rel_slash(item.path(), root) else {
            continue;
        };
        if rel.is_empty() || !set.is_match(&rel) {
            continue;
        }
        if out.entries.len() >= MAX_ENTRIES {
            bail!("more than {MAX_ENTRIES} files match; narrow the contract's path patterns");
        }
        match entry_for(item.path(), &rel, with_hash) {
            Ok(entry) => {
                out.entries.insert(rel, entry);
            }
            Err(reason) => {
                out.problems.insert(rel, reason);
            }
        }
    }
    Ok(out)
}

/// Build one manifest entry. `Err` carries the reason the file could not be inspected.
pub fn entry_for(path: &Path, rel: &str, with_hash: bool) -> std::result::Result<Entry, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    let ft = meta.file_type();
    let mut entry = Entry {
        path: rel.to_string(),
        kind: Kind::Other,
        size: meta.len(),
        mtime_ns: mtime_ns(&meta),
        sha256: None,
        link_target: None,
    };
    if ft.is_symlink() {
        entry.kind = Kind::Symlink;
        entry.link_target = Some(
            std::fs::read_link(path)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .into_owned(),
        );
    } else if ft.is_file() {
        entry.kind = Kind::RegularFile;
        if with_hash {
            match hash_file(path) {
                Hashed::Ok(d) => entry.sha256 = Some(d),
                Hashed::Unstable => return Err("modified while being read".into()),
                Hashed::Unreadable(e) => return Err(e),
            }
        }
    }
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::glob_set;

    #[test]
    fn scans_matching_files_and_skips_git() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("data/raw")).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join("data/raw/a.csv"), b"abc").unwrap();
        std::fs::write(root.join("data/skip.csv"), b"zzz").unwrap();
        std::fs::write(root.join(".git/config"), b"x").unwrap();

        let set = glob_set(&["data/raw/**".into(), ".git/**".into()]).unwrap();
        let scan = scan(root, &set, true).unwrap();
        assert_eq!(scan.entries.len(), 1);
        let e = &scan.entries["data/raw/a.csv"];
        assert_eq!(e.kind, Kind::RegularFile);
        assert_eq!(e.size, 3);
        assert_eq!(
            e.sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[cfg(unix)]
    #[test]
    fn records_symlinks_without_following_them() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"s").unwrap();
        std::fs::create_dir_all(root.join("data")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("data/link")).unwrap();

        let set = glob_set(&["data/**".into()]).unwrap();
        let scan = scan(root, &set, true).unwrap();
        assert_eq!(scan.entries.len(), 1);
        let e = &scan.entries["data/link"];
        assert_eq!(e.kind, Kind::Symlink);
        assert!(e.sha256.is_none());
        assert!(e.link_target.is_some());
    }
}
