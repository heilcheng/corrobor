// Derived from VectorInstitute/backcheck (Apache-2.0), commit 9d796e4.
// Modified for Corrobor: module paths and user-facing wording. See NOTICE.

//! Locating session transcripts on disk.
//!
//! Claude Code stores transcripts under `~/.claude/projects/<encoded-cwd>/<session-id>.jsonl`,
//! where the directory name is the working directory with path separators replaced by dashes.

use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};

pub fn projects_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)?;
    Some(home.join(".claude").join("projects"))
}

/// Encode a working directory the way Claude Code names its project folders: every character
/// that is not an ASCII letter or digit becomes `-`. Corrobor used to replace only `/`, `.`
/// and `_`; spaces and other punctuation in a path were then looked up under the wrong name.
/// (Corrobor change.)
pub fn encode_cwd(cwd: &Path) -> String {
    let s = cwd.to_string_lossy().replace('\\', "/");
    s.chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect()
}

/// Every encoding a project folder for `cwd` might carry: the current one, one that keeps
/// non-ASCII letters, and the older one that replaced only `/`, `.` and `_`. (Corrobor change.)
pub fn encode_variants(cwd: &Path) -> Vec<String> {
    let s = cwd.to_string_lossy().replace('\\', "/");
    let unicode: String = s
        .chars()
        .map(|ch| if ch.is_alphanumeric() { ch } else { '-' })
        .collect();
    let legacy: String = s
        .chars()
        .map(|ch| {
            if matches!(ch, '/' | '.' | '_') {
                '-'
            } else {
                ch
            }
        })
        .collect();
    let mut out = vec![encode_cwd(cwd)];
    for v in [unicode, legacy] {
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

/// The working directory a transcript recorded, read from its first records only.
pub fn transcript_cwd(path: &Path) -> Option<PathBuf> {
    use std::io::{BufRead, BufReader};
    let file = std::fs::File::open(path).ok()?;
    for line in BufReader::new(file).lines().take(200).map_while(Result::ok) {
        if !line.contains("\"cwd\"") {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<serde_json::Value>(&line) {
            if let Some(cwd) = rec.get("cwd").and_then(|c| c.as_str()) {
                return Some(PathBuf::from(cwd));
            }
        }
    }
    None
}

/// The most recently modified transcript for a directory, or across all projects.
pub fn latest_transcript(cwd: Option<&Path>) -> Result<PathBuf> {
    let root = projects_dir().ok_or_else(|| anyhow!("could not locate ~/.claude/projects"))?;
    if !root.exists() {
        return Err(anyhow!(
            "no Claude Code sessions found at {} — has Claude Code run on this machine?",
            root.display()
        ));
    }

    let dirs: Vec<PathBuf> = match cwd {
        Some(dir) => {
            let encoded = root.join(encode_cwd(dir));
            if !encoded.exists() {
                return Err(anyhow!(
                    "no sessions recorded for {} (looked in {})",
                    dir.display(),
                    encoded.display()
                ));
            }
            vec![encoded]
        }
        None => std::fs::read_dir(&root)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect(),
    };

    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let Ok(modified) = meta.modified() else {
                continue;
            };
            if best.as_ref().is_none_or(|(t, _)| modified > *t) {
                best = Some((modified, path));
            }
        }
    }

    best.map(|(_, p)| p)
        .ok_or_else(|| anyhow!("no .jsonl transcripts found under {}", root.display()))
}

/// All transcripts for a directory, newest first.
pub fn transcripts_for(cwd: &Path) -> Result<Vec<PathBuf>> {
    let root = projects_dir().ok_or_else(|| anyhow!("could not locate ~/.claude/projects"))?;
    let dir = root.join(encode_cwd(cwd));
    if !dir.exists() {
        return Ok(vec![]);
    }
    let mut items: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(&dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("jsonl"))
        .filter_map(|e| {
            let m = e.metadata().ok()?.modified().ok()?;
            Some((m, e.path()))
        })
        .collect();
    items.sort_by_key(|(modified, _)| std::cmp::Reverse(*modified));
    Ok(items.into_iter().map(|(_, p)| p).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_paths_like_claude_code() {
        assert_eq!(
            encode_cwd(Path::new("/Users/ann/src/my-app")),
            "-Users-ann-src-my-app"
        );
        assert_eq!(
            encode_cwd(Path::new("/home/bo/proj.v2")),
            "-home-bo-proj-v2"
        );
        // Spaces and other punctuation are replaced too.
        assert_eq!(
            encode_cwd(Path::new("/Users/ann/Library/Application Support/x_y")),
            "-Users-ann-Library-Application-Support-x-y"
        );
        assert_eq!(encode_cwd(Path::new("/a/b~c@d")), "-a-b-c-d");
        let v = encode_variants(Path::new("/a/b c"));
        assert!(v.contains(&"-a-b-c".to_string()) && v.contains(&"-a-b c".to_string()));
    }
}
