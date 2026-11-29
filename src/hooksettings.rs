//! `corrobor hook install` and `uninstall`: add or remove Corrobor's entries in a project's
//! Claude Code settings file, leaving everything else in it as it was.
//!
//! The entries call `corrobor hook record`. Settings live in `.claude/settings.local.json`
//! (personal, not shared) by default, or `.claude/settings.json` (shared with the team) with
//! `--shared`. Hooks merge across settings levels, so nothing here replaces another hook.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};

use crate::util;

/// (event, matcher). The tools that can change files, and the end of a turn. A Bash command
/// that exits non-zero fires `PostToolUseFailure`, not `PostToolUse`, and it may well have
/// changed files before failing, so Bash is recorded there too.
const ENTRIES: [(&str, Option<&str>); 3] = [
    (
        "PostToolUse",
        Some("Bash|Edit|Write|MultiEdit|NotebookEdit"),
    ),
    ("PostToolUseFailure", Some("Bash")),
    ("Stop", None),
];
const TIMEOUT_SECONDS: u64 = 10;

/// The settings file for a repository.
pub fn settings_path(root: &Path, shared: bool) -> PathBuf {
    root.join(".claude").join(if shared {
        "settings.json"
    } else {
        "settings.local.json"
    })
}

/// The command a hook entry runs: this binary, by absolute path, so it does not depend on
/// the hook's `PATH`.
pub fn command_for(exe: &Path) -> String {
    format!("{} hook record", util::shell_quote(&exe.to_string_lossy()))
}

/// Is this hook command one of ours? It ends in `hook record` and starts with a program
/// whose name begins with `corrobor`.
pub fn is_ours(command: &str) -> bool {
    let trimmed = command.trim();
    let Some(program) = trimmed.strip_suffix(" hook record") else {
        return false;
    };
    let program = program.trim().trim_matches(|c| c == '\'' || c == '"');
    Path::new(program)
        .file_name()
        .is_some_and(|n| n.to_string_lossy().starts_with("corrobor"))
}

fn read_settings(path: &Path) -> Result<Value> {
    match std::fs::read_to_string(path) {
        Ok(text) if text.trim().is_empty() => Ok(json!({})),
        Ok(text) => {
            let v: Value = serde_json::from_str(&text).with_context(|| {
                format!(
                    "{} is not plain JSON, so it was not changed. Add the hooks by hand with \
                     `corrobor hook install --print`.",
                    path.display()
                )
            })?;
            if !v.is_object() {
                bail!("{} does not hold a JSON object", path.display());
            }
            Ok(v)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn handlers_of(group: &mut Value) -> Option<&mut Vec<Value>> {
    group.get_mut("hooks").and_then(Value::as_array_mut)
}

/// Add our entries to a settings value. Returns the events that gained or changed an entry.
pub fn merge_install(settings: &mut Value, command: &str) -> Result<Vec<String>> {
    let Some(root) = settings.as_object_mut() else {
        bail!("the settings are not a JSON object");
    };
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(hooks) = hooks.as_object_mut() else {
        bail!("`hooks` in the settings is not an object, so it was not changed");
    };
    let mut touched = Vec::new();
    for (event, matcher) in ENTRIES {
        let groups = hooks
            .entry(event)
            .or_insert_with(|| Value::Array(Vec::new()));
        let Some(groups) = groups.as_array_mut() else {
            bail!("`hooks.{event}` in the settings is not a list, so it was not changed");
        };
        let mut present = false;
        let mut changed = false;
        for group in groups.iter_mut() {
            let Some(list) = handlers_of(group) else {
                continue;
            };
            for h in list.iter_mut() {
                let theirs = h.get("command").and_then(Value::as_str).unwrap_or("");
                if h.get("type").and_then(Value::as_str) == Some("command") && is_ours(theirs) {
                    present = true;
                    if theirs != command {
                        // The binary moved: point our own entry at it, leave the rest alone.
                        h["command"] = json!(command);
                        changed = true;
                    }
                }
            }
        }
        if !present {
            let mut group = Map::new();
            if let Some(m) = matcher {
                group.insert("matcher".into(), json!(m));
            }
            group.insert(
                "hooks".into(),
                json!([{"type": "command", "command": command, "timeout": TIMEOUT_SECONDS}]),
            );
            groups.push(Value::Object(group));
            changed = true;
        }
        if changed {
            touched.push(event.to_string());
        }
    }
    Ok(touched)
}

/// Remove our entries, and any group or event they leave empty. Returns how many were removed.
pub fn merge_uninstall(settings: &mut Value) -> usize {
    let mut removed = 0;
    let Some(root) = settings.as_object_mut() else {
        return 0;
    };
    let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) else {
        return 0;
    };
    for groups in hooks.values_mut() {
        let Some(groups) = groups.as_array_mut() else {
            continue;
        };
        for group in groups.iter_mut() {
            if let Some(list) = handlers_of(group) {
                let before = list.len();
                list.retain(|h| {
                    !(h.get("type").and_then(Value::as_str) == Some("command")
                        && is_ours(h.get("command").and_then(Value::as_str).unwrap_or("")))
                });
                removed += before - list.len();
            }
        }
        groups.retain(|g| {
            // A group we emptied goes; a group that was already empty is not ours to touch.
            g.get("hooks")
                .and_then(Value::as_array)
                .is_none_or(|l| !l.is_empty())
        });
    }
    hooks.retain(|_, v| v.as_array().is_none_or(|a| !a.is_empty()));
    if hooks.is_empty() && removed > 0 {
        root.remove("hooks");
    }
    removed
}

pub struct Outcome {
    pub path: PathBuf,
    pub text: String,
    pub wrote: bool,
    pub touched: Vec<String>,
}

/// Install into the settings file at `path`. With `write` false nothing is written.
pub fn install(path: &Path, command: &str, write: bool) -> Result<Outcome> {
    let mut settings = read_settings(path)?;
    let touched = merge_install(&mut settings, command)?;
    let text = serde_json::to_string_pretty(&settings)? + "\n";
    let wrote = write && !touched.is_empty();
    if wrote {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        std::fs::write(path, &text).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(Outcome {
        path: path.to_path_buf(),
        text,
        wrote,
        touched,
    })
}

/// Uninstall from the settings file at `path`. A file that does not exist is left alone.
pub fn uninstall(path: &Path, write: bool) -> Result<(Outcome, usize)> {
    if !path.exists() {
        return Ok((
            Outcome {
                path: path.to_path_buf(),
                text: String::new(),
                wrote: false,
                touched: Vec::new(),
            },
            0,
        ));
    }
    let mut settings = read_settings(path)?;
    let removed = merge_uninstall(&mut settings);
    let text = serde_json::to_string_pretty(&settings)? + "\n";
    let wrote = write && removed > 0;
    if wrote {
        std::fs::write(path, &text).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok((
        Outcome {
            path: path.to_path_buf(),
            text,
            wrote,
            touched: Vec::new(),
        },
        removed,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CMD: &str = "'/usr/local/bin/corrobor' hook record";

    #[test]
    fn recognises_only_its_own_command() {
        assert!(is_ours(CMD));
        assert!(is_ours("/home/me/.cargo/bin/corrobor hook record"));
        assert!(is_ours("\"C:/tools/corrobor.exe\" hook record"));
        assert!(!is_ours("corrobor audit"));
        assert!(!is_ours("/usr/bin/other hook record"));
        assert!(!is_ours("echo corrobor hook record x"));
    }

    #[test]
    fn install_merges_with_existing_hooks_and_settings() {
        let mut s = json!({
            "permissions": {"allow": ["Bash(ls)"]},
            "hooks": {
                "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./lint.sh"}]}],
                "SessionStart": [{"hooks": [{"type": "command", "command": "./hello.sh"}]}]
            }
        });
        let before = s.clone();
        let touched = merge_install(&mut s, CMD).unwrap();
        assert_eq!(touched, vec!["PostToolUse", "PostToolUseFailure", "Stop"]);
        assert_eq!(s["permissions"], before["permissions"]);
        assert_eq!(s["hooks"]["SessionStart"], before["hooks"]["SessionStart"]);
        let post = s["hooks"]["PostToolUse"].as_array().unwrap();
        assert_eq!(post.len(), 2);
        assert_eq!(post[0], before["hooks"]["PostToolUse"][0]);
        assert_eq!(post[1]["hooks"][0]["command"], CMD);
        assert_eq!(s["hooks"]["Stop"][0].get("matcher"), None);
    }

    #[test]
    fn install_twice_changes_nothing_and_a_moved_binary_is_repointed() {
        let mut s = json!({});
        merge_install(&mut s, CMD).unwrap();
        let once = s.clone();
        assert!(merge_install(&mut s, CMD).unwrap().is_empty());
        assert_eq!(s, once);
        let moved = "'/opt/corrobor' hook record";
        let touched = merge_install(&mut s, moved).unwrap();
        assert_eq!(touched.len(), 3);
        assert_eq!(s["hooks"]["Stop"].as_array().unwrap().len(), 1);
        assert_eq!(s["hooks"]["Stop"][0]["hooks"][0]["command"], moved);
    }

    #[test]
    fn uninstall_removes_only_ours_and_tidies_up() {
        let mut s = json!({
            "model": "x",
            "hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./lint.sh"}]}]}
        });
        let original = s.clone();
        merge_install(&mut s, CMD).unwrap();
        assert_eq!(merge_uninstall(&mut s), 3);
        assert_eq!(s, original);
        // Our handler sitting in a group with someone else's keeps the group.
        let mut shared = json!({"hooks": {"Stop": [{"hooks": [
            {"type": "command", "command": "./a.sh"},
            {"type": "command", "command": CMD}]}]}});
        assert_eq!(merge_uninstall(&mut shared), 1);
        assert_eq!(
            shared["hooks"]["Stop"][0]["hooks"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        // Nothing of ours: nothing changes, not even an empty `hooks` removed.
        let mut other = json!({"hooks": {}});
        assert_eq!(merge_uninstall(&mut other), 0);
        assert_eq!(other, json!({"hooks": {}}));
    }

    #[test]
    fn files_are_created_merged_and_never_clobbered() {
        let dir = tempfile::tempdir().unwrap();
        let path = settings_path(dir.path(), false);
        assert!(path.ends_with(".claude/settings.local.json"));
        let printed = install(&path, CMD, false).unwrap();
        assert!(!path.exists() && !printed.wrote);
        assert!(printed.text.contains("PostToolUseFailure"));
        let done = install(&path, CMD, true).unwrap();
        assert!(done.wrote && path.exists());
        let again = install(&path, CMD, true).unwrap();
        assert!(!again.wrote);
        let (gone, removed) = uninstall(&path, true).unwrap();
        assert_eq!((removed, gone.wrote), (3, true));
        assert_eq!(
            serde_json::from_str::<Value>(&std::fs::read_to_string(&path).unwrap()).unwrap(),
            json!({})
        );
        // A file that is not JSON is refused and left as it was.
        std::fs::write(&path, "{ // comment\n}").unwrap();
        assert!(install(&path, CMD, true).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ // comment\n}");
        // Uninstalling where there is no file is not an error.
        let missing = settings_path(dir.path(), true);
        assert_eq!(uninstall(&missing, true).unwrap().1, 0);
    }
}
