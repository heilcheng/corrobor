//! One timeline for a session: the main record plus what its subagents recorded.
//!
//! A test run inside a subagent is real evidence, but only if it can be placed relative to
//! the claim it would support. Events from a foreground subagent sit inside the parent call
//! that spawned it (structural placement). Events from a background subagent are placed by
//! timestamp when both records carry comparable ones. Anything else is kept apart as
//! unplaced, and its mere existence is enough to make a finding abstain.

use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use crate::backcheck::evidence::{GitOpKind, Ledger};
use crate::backcheck::runners::{self, CheckKind, CheckRun};
use crate::backcheck::transcript::Transcript;
use crate::changes::{self, RecordedChange};
use crate::contract::CustomRunner;
use crate::{custom_runners, session_graph, util};

/// Position on the session timeline: the main event it falls at or after, then an index
/// inside that slot. Main events use index 0.
pub type Pos = (usize, usize);

const MAX_CHILD_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// Recorded in the main session.
    Main,
    /// Inside the parent tool call that ran the subagent in the foreground.
    Structural,
    /// Ordered against the main session by recorded timestamps only.
    Timestamp,
}

#[derive(Debug, Clone)]
pub struct Origin {
    pub agent: Option<String>,
    pub transcript: String,
    pub placement: Placement,
}

#[derive(Debug, Clone)]
pub struct Run {
    pub pos: Pos,
    pub origin: usize,
    pub run: CheckRun,
}

#[derive(Debug, Clone)]
pub struct Edit {
    pub pos: Pos,
    pub origin: usize,
    pub change: RecordedChange,
    /// Set when the hook evidence log, not the session record, is the source: the line of the
    /// log in which the file was seen to differ.
    pub hook_line: Option<usize>,
}

/// A command that looks like verification but that no recogniser understood.
#[derive(Debug, Clone)]
pub struct Unreadable {
    pub pos: Pos,
    pub origin: usize,
    pub seq: usize,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct GitEvent {
    pub pos: Pos,
    pub origin: usize,
    pub kind: GitOpKind,
    pub succeeded: bool,
}

/// What subagent transcripts recorded that could not be placed on the timeline.
#[derive(Debug, Default, Clone)]
pub struct Unplaced {
    pub transcripts: usize,
    pub run_kinds: Vec<CheckKind>,
    pub check_like: bool,
    pub edits: usize,
    pub commit: bool,
    pub push: bool,
}

#[derive(Debug, Default)]
pub struct Timeline {
    pub origins: Vec<Origin>,
    pub runs: Vec<Run>,
    pub edits: Vec<Edit>,
    pub unreadable: Vec<Unreadable>,
    pub git: Vec<GitEvent>,
    pub unplaced: Unplaced,
    pub subagents_seen: usize,
    pub subagents_placed: usize,
    /// A verified hook evidence log tied to this session, when there is one.
    pub hook: Option<crate::hooklog::Tie>,
}

struct Piece {
    runs: Vec<CheckRun>,
    changes: Vec<RecordedChange>,
    unreadable: Vec<(usize, String)>,
    git: Vec<(usize, GitOpKind, bool)>,
    stamps: HashMap<usize, String>,
}

/// Shell commands that look like verification but that no runner recogniser understood:
/// `make test`, a project's own gate script, a smoke test. They cannot back a claim, and
/// they cannot be ruled out as the run a claim refers to.
pub fn check_like_commands(
    transcript: &Transcript,
    custom: &[CustomRunner],
) -> Vec<(usize, String)> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r"(?i)(test|check|verif|validat|gate|smoke|lint|build|compile|audit|eval|\bci\b)",
        )
        .expect("static regex")
    });
    const NOT_A_RUN: &[&str] = &[
        "cat", "ls", "grep", "rg", "find", "head", "tail", "sed", "awk", "wc", "echo", "printf",
        "cd", "git", "gh", "mkdir", "rm", "cp", "mv", "touch", "which", "pwd", "export", "source",
        "sleep", "open", "tree", "stat", "du", "df", "diff", "less", "file", "chmod", "kill",
        "pkill", "ps", "curl", "wget", "pip", "pip3", "brew", "#",
    ];
    let mut out = Vec::new();
    for call in transcript.calls_named("Bash") {
        let (Some(command), Some(result)) = (call.input_str("command"), call.result.as_ref())
        else {
            continue;
        };
        if result.is_error {
            continue;
        }
        for segment in runners::split_segments(command) {
            let first = segment.split_whitespace().next().unwrap_or("");
            if NOT_A_RUN.contains(&first)
                || runners::classify(&segment).is_some()
                || runners::is_collect_only(&segment)
                || custom_runners::matches_any(&segment, custom)
            {
                continue;
            }
            let head: String = segment.chars().take(200).collect();
            if re.is_match(&head) {
                out.push((call.seq, util::truncate(&util::one_line(&segment), 120)));
            }
        }
    }
    out
}

fn piece(transcript: &Transcript, custom: &[CustomRunner]) -> Piece {
    let ledger = Ledger::build(transcript);
    // A declared runner replaces the built-in reading of the same command.
    let declared = custom_runners::recognise(transcript, custom);
    let mut runs: Vec<CheckRun> = ledger
        .checks
        .iter()
        .filter(|r| !declared.iter().any(|d| d.seq == r.seq && d.kind == r.kind))
        .cloned()
        .collect();
    runs.extend(declared);
    runs.sort_by_key(|r| r.seq);
    Piece {
        runs,
        changes: changes::extract(transcript),
        unreadable: check_like_commands(transcript, custom),
        git: ledger
            .git_ops
            .iter()
            .map(|g| (g.seq, g.kind, g.succeeded))
            .collect(),
        stamps: transcript
            .tool_calls
            .iter()
            .filter_map(|c| c.timestamp.clone().map(|t| (c.seq, t)))
            .collect(),
    }
}

impl Timeline {
    /// The main session on its own.
    pub fn build(main: &Transcript, main_path: &str, custom: &[CustomRunner]) -> Self {
        let mut tl = Timeline::default();
        tl.origins.push(Origin {
            agent: None,
            transcript: main_path.to_string(),
            placement: Placement::Main,
        });
        let p = piece(main, custom);
        tl.runs = p
            .runs
            .into_iter()
            .map(|run| Run {
                pos: (run.seq, 0),
                origin: 0,
                run,
            })
            .collect();
        tl.edits = p
            .changes
            .into_iter()
            .map(|change| Edit {
                pos: (change.seq, 0),
                origin: 0,
                change,
                hook_line: None,
            })
            .collect();
        tl.unreadable = p
            .unreadable
            .into_iter()
            .map(|(seq, text)| Unreadable {
                pos: (seq, 0),
                origin: 0,
                seq,
                text,
            })
            .collect();
        tl.git = p
            .git
            .into_iter()
            .map(|(seq, kind, succeeded)| GitEvent {
                pos: (seq, 0),
                origin: 0,
                kind,
                succeeded,
            })
            .collect();
        tl
    }

    /// Add what the session's subagents recorded, placing each event where the record allows.
    pub fn merge_subagents(&mut self, session: &Path, main: &Transcript, custom: &[CustomRunner]) {
        let clock = session_graph::MainClock::from_transcript(main);
        for child in session_graph::children(session, main) {
            self.subagents_seen += 1;
            let readable = std::fs::metadata(&child.transcript)
                .map(|m| m.len() <= MAX_CHILD_BYTES)
                .unwrap_or(false);
            let parsed = readable
                .then(|| Transcript::parse_file(&child.transcript).ok())
                .flatten();
            let Some(transcript) = parsed else {
                self.unplaced.transcripts += 1;
                continue;
            };
            let p = piece(&transcript, custom);
            let structural = child.parent_call_seq.filter(|_| !child.is_async);
            let origin = self.origins.len();
            self.origins.push(Origin {
                agent: Some(child.agent_id.clone()),
                transcript: child.transcript.display().to_string(),
                placement: if structural.is_some() {
                    Placement::Structural
                } else {
                    Placement::Timestamp
                },
            });
            let stamps = &p.stamps;
            let place = |seq: usize| -> Option<Pos> {
                match structural {
                    Some(parent) => Some((parent, 1 + seq)),
                    None => stamps
                        .get(&seq)
                        .and_then(|ts| clock.seq_at(ts))
                        .map(|main_seq| (main_seq, 1 + seq)),
                }
            };

            let mut lost = false;
            for run in p.runs {
                match place(run.seq) {
                    Some(pos) => self.runs.push(Run { pos, origin, run }),
                    None => {
                        lost = true;
                        if !self.unplaced.run_kinds.contains(&run.kind) {
                            self.unplaced.run_kinds.push(run.kind);
                        }
                    }
                }
            }
            for change in p.changes {
                match place(change.seq) {
                    Some(pos) => self.edits.push(Edit {
                        pos,
                        origin,
                        change,
                        hook_line: None,
                    }),
                    None => {
                        lost = true;
                        if change.succeeded {
                            self.unplaced.edits += 1;
                        }
                    }
                }
            }
            for (seq, text) in p.unreadable {
                match place(seq) {
                    Some(pos) => self.unreadable.push(Unreadable {
                        pos,
                        origin,
                        seq,
                        text,
                    }),
                    None => {
                        lost = true;
                        self.unplaced.check_like = true;
                    }
                }
            }
            for (seq, kind, succeeded) in p.git {
                match place(seq) {
                    Some(pos) => self.git.push(GitEvent {
                        pos,
                        origin,
                        kind,
                        succeeded,
                    }),
                    None => {
                        lost = true;
                        if succeeded {
                            match kind {
                                GitOpKind::Commit => self.unplaced.commit = true,
                                GitOpKind::Push => self.unplaced.push = true,
                            }
                        }
                    }
                }
            }
            if lost {
                self.unplaced.transcripts += 1;
            } else {
                self.subagents_placed += 1;
            }
        }
        self.runs.sort_by_key(|r| r.pos);
        self.edits.sort_by_key(|e| e.pos);
        self.unreadable.sort_by_key(|u| u.pos);
        self.git.sort_by_key(|g| g.pos);
    }

    /// Add what a verified hook evidence log saw: one change for each path that differed
    /// between two of its lines, placed at the session event its line belongs to.
    pub fn attach_hook(&mut self, tie: crate::hooklog::Tie) {
        for (event, line, c) in tie.placed_changes() {
            self.edits.push(Edit {
                pos: (event, 0),
                origin: 0,
                change: RecordedChange {
                    seq: event,
                    tool: "hook".into(),
                    path: c.path,
                    // Short content digests, not content: only their equality is used.
                    before: c.before,
                    after: c.after,
                    created: false,
                    fragment: false,
                    via_shell: true,
                    succeeded: true,
                    timestamp: None,
                },
                hook_line: Some(line),
            });
        }
        self.edits.sort_by_key(|e| e.pos);
        self.hook = Some(tie);
    }

    pub fn placement(&self, origin: usize) -> Placement {
        self.origins
            .get(origin)
            .map(|o| o.placement)
            .unwrap_or(Placement::Timestamp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn lines(records: &[Value]) -> String {
        records
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn bash(id: &str, command: &str, stdout: &str, ts: Option<&str>) -> Vec<Value> {
        let mut call = json!({"type":"assistant","message":{"content":[
            {"type":"tool_use","id":id,"name":"Bash","input":{"command":command}}]}});
        let mut result = json!({"type":"user","toolUseResult":{"stdout":stdout,"stderr":"","interrupted":false},
            "message":{"content":[{"type":"tool_result","tool_use_id":id,"content":stdout}]}});
        if let Some(ts) = ts {
            call["timestamp"] = json!(ts);
            result["timestamp"] = json!(ts);
        }
        vec![call, result]
    }

    fn session_with_child(
        async_child: bool,
        stamped: bool,
    ) -> (tempfile::TempDir, std::path::PathBuf, Transcript) {
        let dir = tempfile::tempdir().unwrap();
        let session = dir.path().join("s1.jsonl");
        let ts = |s: &str| stamped.then(|| format!("2026-11-20T10:00:{s}.000Z"));
        let mut agent_call = json!({"type":"assistant","message":{"content":[
            {"type":"tool_use","id":"agent1","name":"Agent","input":{"prompt":"run the tests","run_in_background":async_child}}]}});
        let mut agent_result = json!({"type":"user",
            "toolUseResult":{"isAsync":async_child,"status": if async_child {"async_launched"} else {"completed"},"agentId":"abc"},
            "message":{"content":[{"type":"tool_result","tool_use_id":"agent1","content":"done"}]}});
        let mut claim = json!({"type":"assistant","message":{"content":[{"type":"text","text":"All tests pass."}]}});
        if stamped {
            agent_call["timestamp"] = json!(ts("01"));
            agent_result["timestamp"] = json!(ts("02"));
            claim["timestamp"] = json!(ts("30"));
        }
        let main_raw = lines(&[agent_call, agent_result, claim]);
        std::fs::write(&session, &main_raw).unwrap();

        let sub = dir.path().join("s1").join("subagents");
        std::fs::create_dir_all(&sub).unwrap();
        let child = bash(
            "c1",
            "pytest tests/",
            "48 passed in 2.1s",
            ts("10").as_deref(),
        );
        std::fs::write(sub.join("agent-abc.jsonl"), lines(&child)).unwrap();
        std::fs::write(
            sub.join("agent-abc.meta.json"),
            json!({"toolUseId":"agent1","spawnDepth":1}).to_string(),
        )
        .unwrap();
        (dir, session, Transcript::parse_str(&main_raw))
    }

    #[test]
    fn a_foreground_subagent_run_sits_inside_its_parent_call() {
        let (_dir, session, main) = session_with_child(false, false);
        let mut tl = Timeline::build(&main, "s1.jsonl", &[]);
        tl.merge_subagents(&session, &main, &[]);
        assert_eq!(tl.runs.len(), 1);
        assert_eq!(tl.placement(tl.runs[0].origin), Placement::Structural);
        // After the Agent call (event 1) and before the claim (event 2).
        assert!(tl.runs[0].pos > (1, 0) && tl.runs[0].pos < (2, 0));
        assert_eq!((tl.subagents_seen, tl.subagents_placed), (1, 1));
    }

    #[test]
    fn a_background_subagent_run_is_placed_by_timestamp_or_not_at_all() {
        let (_dir, session, main) = session_with_child(true, true);
        let mut tl = Timeline::build(&main, "s1.jsonl", &[]);
        tl.merge_subagents(&session, &main, &[]);
        assert_eq!(tl.runs.len(), 1);
        assert_eq!(tl.placement(tl.runs[0].origin), Placement::Timestamp);
        assert!(tl.runs[0].pos < (2, 0));

        let (_dir, session, main) = session_with_child(true, false);
        let mut tl = Timeline::build(&main, "s1.jsonl", &[]);
        tl.merge_subagents(&session, &main, &[]);
        assert!(tl.runs.is_empty());
        assert_eq!(tl.unplaced.run_kinds, vec![CheckKind::Test]);
        assert_eq!((tl.subagents_seen, tl.subagents_placed), (1, 0));
    }

    #[test]
    fn unreadable_commands_exclude_reads_and_recognised_runners() {
        let raw = lines(
            &[
                bash("1", "cat tests/test_a.py", "x", None),
                bash("2", "pytest tests/", "3 passed", None),
                bash("3", "make test", "ok", None),
                bash("4", "./scripts/gate.sh", "ok", None),
            ]
            .concat(),
        );
        let t = Transcript::parse_str(&raw);
        let found: Vec<String> = check_like_commands(&t, &[])
            .into_iter()
            .map(|c| c.1)
            .collect();
        // `make test` is a recognised runner (with an outcome it cannot read), so only the
        // project's own script counts as unreadable.
        assert_eq!(found, vec!["./scripts/gate.sh"]);
    }
}
