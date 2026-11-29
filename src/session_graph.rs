//! Parent and subagent session records, and how they are ordered.
//!
//! A session `<dir>/<id>.jsonl` keeps its subagent transcripts in
//! `<dir>/<id>/subagents/agent-<agentId>.jsonl`, each with a `.meta.json` sidecar.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::backcheck::transcript::{ToolCall, Transcript};

const MAX_META_BYTES: u64 = 1024 * 1024;
const MAX_CHILDREN: usize = 2000;

/// A subagent transcript and how it hangs off the main session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Child {
    pub agent_id: String,
    pub transcript: PathBuf,
    /// seq of the parent tool call in the main transcript, when the association is established.
    pub parent_call_seq: Option<usize>,
    /// Launched in the background: its events are not bounded by the parent call.
    pub is_async: bool,
    pub depth: u32,
}

fn read_meta(path: &Path) -> Option<Value> {
    let len = std::fs::metadata(path).ok()?.len();
    if len > MAX_META_BYTES {
        return None;
    }
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

fn call_is_async(call: &ToolCall) -> bool {
    let s = call.result.as_ref().and_then(|r| r.structured.as_ref());
    s.and_then(|v| v.get("isAsync")).and_then(Value::as_bool) == Some(true)
        || s.and_then(|v| v.get("status")).and_then(Value::as_str) == Some("async_launched")
        || call.input.get("run_in_background").and_then(Value::as_bool) == Some(true)
}

/// Subagent transcripts of `session` (path of the main .jsonl), sorted by agent_id.
/// A missing directory gives an empty list.
pub fn children(session: &Path, main: &Transcript) -> Vec<Child> {
    let (Some(parent), Some(stem)) = (session.parent(), session.file_stem()) else {
        return Vec::new();
    };
    let dir = parent.join(stem).join("subagents");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };

    let mut found: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let id = name.strip_prefix("agent-")?.strip_suffix(".jsonl")?;
            if id.is_empty() {
                return None;
            }
            Some((id.to_string(), e.path()))
        })
        .collect();
    found.sort();
    found.truncate(MAX_CHILDREN);

    found
        .into_iter()
        .map(|(agent_id, transcript)| {
            let meta = read_meta(&dir.join(format!("agent-{agent_id}.meta.json")));
            let depth = meta
                .as_ref()
                .and_then(|m| m.get("spawnDepth"))
                .and_then(Value::as_u64)
                .map_or(1, |d| u32::try_from(d).unwrap_or(u32::MAX));

            let by_meta = meta
                .as_ref()
                .and_then(|m| m.get("toolUseId"))
                .and_then(Value::as_str)
                .and_then(|id| main.tool_calls.iter().find(|c| c.id == id));
            let call = by_meta.or_else(|| {
                main.tool_calls.iter().find(|c| {
                    c.result
                        .as_ref()
                        .and_then(|r| r.structured.as_ref())
                        .and_then(|s| s.get("agentId"))
                        .and_then(Value::as_str)
                        == Some(agent_id.as_str())
                })
            });
            // Only the main session's own spawns can be tied to a main call.
            let call = if depth > 1 { None } else { call };

            Child {
                is_async: call.is_none_or(call_is_async),
                parent_call_seq: call.map(|c| c.seq),
                agent_id,
                transcript,
                depth,
            }
        })
        .collect()
}

/// Timestamps of main-session events, for placing an event from another transcript.
#[derive(Debug, Clone)]
pub struct MainClock {
    /// (seq, timestamp) in seq order.
    events: Vec<(usize, String)>,
    ok: bool,
}

fn well_formed(ts: &str) -> bool {
    ts.len() >= 4 && ts.as_bytes()[..4].iter().all(u8::is_ascii_digit) && ts.ends_with('Z')
}

impl MainClock {
    pub fn from_transcript(main: &Transcript) -> Self {
        let mut events: Vec<(usize, String)> = main
            .tool_calls
            .iter()
            .map(|c| (c.seq, c.timestamp.as_ref()))
            .chain(
                main.assistant_texts
                    .iter()
                    .map(|a| (a.seq, a.timestamp.as_ref())),
            )
            .filter_map(|(seq, ts)| ts.map(|t| (seq, t.clone())))
            .collect();
        events.sort_by_key(|e| e.0);

        // Unparseable or differently shaped timestamps make string order meaningless.
        let ok = !events.is_empty()
            && events
                .iter()
                .all(|(_, t)| well_formed(t) && t.len() == events[0].1.len())
            && events.windows(2).all(|w| w[0].1 <= w[1].1);
        MainClock { events, ok }
    }

    /// seq of the last main event whose timestamp is <= `ts`. None when it cannot be decided.
    pub fn seq_at(&self, ts: &str) -> Option<usize> {
        if !self.ok || !well_formed(ts) || ts.len() != self.events[0].1.len() {
            return None;
        }
        let n = self.events.partition_point(|(_, t)| t.as_str() <= ts);
        n.checked_sub(1).map(|i| self.events[i].0)
    }

    /// False when the main transcript has no usable timestamps.
    pub fn usable(&self) -> bool {
        self.ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    fn transcript(records: &[Value]) -> Transcript {
        let raw = records
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        Transcript::parse_str(&raw)
    }

    fn call(id: &str, ts: &str, input: Value) -> Value {
        json!({"type":"assistant","timestamp":ts,"message":{"content":[
            {"type":"tool_use","id":id,"name":"Agent","input":input}]}})
    }

    fn result(id: &str, structured: Value) -> Value {
        json!({"type":"user","toolUseResult":structured,
            "message":{"content":[{"type":"tool_result","tool_use_id":id,"content":"ok"}]}})
    }

    fn text(ts: &str, s: &str) -> Value {
        json!({"type":"assistant","timestamp":ts,"message":{"content":[{"type":"text","text":s}]}})
    }

    /// Creates `<tmp>/s.jsonl` and the subagents dir; returns (tmp, session path).
    fn setup(agents: &[(&str, Option<Value>)]) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let session = tmp.path().join("s.jsonl");
        fs::write(&session, "").unwrap();
        let sub = tmp.path().join("s").join("subagents");
        fs::create_dir_all(&sub).unwrap();
        for (id, meta) in agents {
            fs::write(sub.join(format!("agent-{id}.jsonl")), "").unwrap();
            if let Some(m) = meta {
                fs::write(sub.join(format!("agent-{id}.meta.json")), m.to_string()).unwrap();
            }
        }
        (tmp, session)
    }

    fn main_with_one_call(input: Value, structured: Value) -> Transcript {
        transcript(&[
            call("tu1", "2026-11-20T10:00:00.000Z", input),
            result("tu1", structured),
        ])
    }

    #[test]
    fn discovers_and_sorts_children() {
        let (_t, s) = setup(&[("b2", None), ("a1", None), ("c3", None)]);
        let kids = children(&s, &Transcript::default());
        let ids: Vec<_> = kids.iter().map(|c| c.agent_id.as_str()).collect();
        assert_eq!(ids, ["a1", "b2", "c3"]);
        assert!(kids[0].transcript.ends_with("s/subagents/agent-a1.jsonl"));
    }

    #[test]
    fn associates_through_the_meta_file() {
        let (_t, s) = setup(&[("a1", Some(json!({"toolUseId":"tu1","spawnDepth":1})))]);
        let main = main_with_one_call(
            json!({"prompt":"x"}),
            json!({"agentId":"other","isAsync":false,"status":"completed"}),
        );
        let k = &children(&s, &main)[0];
        assert_eq!(k.parent_call_seq, Some(1));
        assert!(!k.is_async);
        assert_eq!(k.depth, 1);
    }

    #[test]
    fn falls_back_to_agent_id_without_meta() {
        let (_t, s) = setup(&[("a1", None)]);
        let main = main_with_one_call(
            json!({}),
            json!({"agentId":"a1","isAsync":false,"status":"completed"}),
        );
        let k = &children(&s, &main)[0];
        assert_eq!(k.parent_call_seq, Some(1));
        assert!(!k.is_async);
    }

    #[test]
    fn unreadable_meta_falls_back_too() {
        let (_t, s) = setup(&[("a1", None)]);
        let sub = s.parent().unwrap().join("s/subagents");
        fs::write(sub.join("agent-a1.meta.json"), "not json").unwrap();
        let main = main_with_one_call(json!({}), json!({"agentId":"a1","isAsync":false}));
        assert_eq!(children(&s, &main)[0].parent_call_seq, Some(1));
    }

    #[test]
    fn unassociated_child_is_never_guessed() {
        let (_t, s) = setup(&[("a1", Some(json!({"toolUseId":"nope"})))]);
        let main = main_with_one_call(json!({}), json!({"agentId":"zzz","isAsync":false}));
        let k = &children(&s, &main)[0];
        assert_eq!(k.parent_call_seq, None);
        assert!(k.is_async);
    }

    #[test]
    fn async_by_flag_status_or_input() {
        let meta = json!({"toolUseId":"tu1"});
        let (_t, s) = setup(&[("a1", Some(meta))]);
        let cases = [
            (json!({}), json!({"isAsync":true,"status":"completed"})),
            (
                json!({}),
                json!({"isAsync":false,"status":"async_launched"}),
            ),
            (
                json!({"run_in_background":true}),
                json!({"isAsync":false,"status":"completed"}),
            ),
        ];
        for (input, structured) in cases {
            let k = &children(&s, &main_with_one_call(input, structured))[0];
            assert_eq!(k.parent_call_seq, Some(1));
            assert!(k.is_async);
        }
    }

    #[test]
    fn depth_two_has_no_parent_call() {
        let (_t, s) = setup(&[("a1", Some(json!({"toolUseId":"tu1","spawnDepth":2})))]);
        let main = main_with_one_call(json!({}), json!({"agentId":"a1","isAsync":false}));
        let k = &children(&s, &main)[0];
        assert_eq!(k.depth, 2);
        assert_eq!(k.parent_call_seq, None);
    }

    #[test]
    fn missing_subagents_dir_is_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let s = tmp.path().join("s.jsonl");
        assert!(children(&s, &Transcript::default()).is_empty());
    }

    fn clock_main() -> Transcript {
        transcript(&[
            text("2026-11-20T10:00:00.000Z", "a"),
            call("t1", "2026-11-20T10:00:05.000Z", json!({})),
            text("2026-11-20T10:00:10.000Z", "b"),
        ])
    }

    #[test]
    fn seq_at_ordinary_exact_and_before() {
        let c = MainClock::from_transcript(&clock_main());
        assert!(c.usable());
        assert_eq!(c.seq_at("2026-11-20T10:00:07.000Z"), Some(2));
        assert_eq!(c.seq_at("2026-11-20T10:00:10.000Z"), Some(3));
        assert_eq!(c.seq_at("2026-11-20T10:00:05.000Z"), Some(2));
        assert_eq!(c.seq_at("2026-11-20T11:00:00.000Z"), Some(3));
        assert_eq!(c.seq_at("2026-11-20T09:59:59.000Z"), None);
    }

    #[test]
    fn seq_at_rejects_mixed_formats() {
        let c = MainClock::from_transcript(&clock_main());
        assert_eq!(c.seq_at("2026-11-20T10:00:07Z"), None);
        assert_eq!(c.seq_at("2026-11-20T10:00:07.000+00:00"), None);
        assert_eq!(c.seq_at("garbage"), None);
    }

    #[test]
    fn non_monotonic_clock_is_unusable() {
        let t = transcript(&[
            text("2026-11-20T10:00:10.000Z", "a"),
            text("2026-11-20T10:00:05.000Z", "b"),
        ]);
        let c = MainClock::from_transcript(&t);
        assert!(!c.usable());
        assert_eq!(c.seq_at("2026-11-20T10:00:20.000Z"), None);
    }

    #[test]
    fn no_timestamps_is_unusable() {
        let c = MainClock::from_transcript(&Transcript::default());
        assert!(!c.usable());
        assert_eq!(c.seq_at("2026-11-20T10:00:20.000Z"), None);
    }
}
