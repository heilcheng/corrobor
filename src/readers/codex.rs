//! OpenAI Codex session records ("rollout" files, `~/.codex/sessions/.../rollout-*.jsonl`).
//!
//! Each line is `{"timestamp", "type", "payload"}` (newer builds add `"ordinal"`). The reader
//! interprets only what the format shows plainly:
//!
//! - `event_msg` / `item_completed` with an `item` of type `UserMessage`, `AgentMessage`,
//!   `CommandExecution` (command, working directory, aggregated output, exit code) or
//!   `FileChange` (a map of changed paths).
//! - `session_meta` for the session id and working directory.
//!
//! Everything else is counted in coverage. Two things make the reader abstain for a whole
//! file instead of guessing: events that cannot be put in order, and tool calls whose effect
//! the record does not show (a code-mode script, an MCP tool, a spawned agent, or a shell or
//! patch call with no matching completed item). An unreadable effect could be a file edit,
//! and a verdict that depends on "nothing changed after the run" would then be wrong.
//!
//! A command with no recorded exit code is converted without a result, as a Claude Code
//! command with no result would be, so the checks abstain on it.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::{Converted, ForeignStats};
use crate::util;

pub const CLIENT: &str = "Codex";

const TOP_TYPES: &[&str] = &[
    "session_meta",
    "turn_context",
    "response_item",
    "event_msg",
    "compacted",
];

/// Record kinds that carry no tool call, statement or edit.
const METADATA: &[&str] = &[
    "session_meta",
    "turn_context",
    "token_usage_record",
    "world_state",
    "inter_agent_communication_metadata",
    "compacted",
    "event_msg/task_started",
    "event_msg/task_complete",
    "event_msg/token_count",
    "event_msg/thread_settings_applied",
    "event_msg/turn_aborted",
    "event_msg/item_completed/Reasoning",
    "event_msg/item_completed/ImageView",
    "event_msg/item_completed/WebSearch",
    "event_msg/item_completed/Plan",
    "event_msg/item_completed/HookPrompt",
    "event_msg/item_completed/FunctionCallOutput",
    "event_msg/item_completed/ContextCompaction",
    "response_item/message",
    "response_item/reasoning",
    "response_item/function_call_output",
    "response_item/custom_tool_call_output",
    "response_item/additional_tools",
    "response_item/configuration_update",
    "response_item/compaction",
];

const INTERPRETED: &[&str] = &[
    "event_msg/item_completed/UserMessage",
    "event_msg/item_completed/AgentMessage",
    "event_msg/item_completed/CommandExecution",
    "event_msg/item_completed/FileChange",
];

/// Completed items whose effect on the working tree the record does not show.
const OPAQUE_ITEMS: &[&str] = &[
    "McpToolCall",
    "DynamicToolCall",
    "CollabAgentToolCall",
    "SubAgentActivity",
    "Extension",
    "ImageGeneration",
];

/// Tool calls known not to touch files or start work elsewhere.
const READ_ONLY_CALLS: &[&str] = &[
    "send_message",
    "list_agents",
    "wait_agent",
    "request_user_input",
    "request_user_input_async",
    "update_plan",
    "view_image",
    "web_search",
];

/// Calls whose effect is recorded by a completed item sharing their call id.
const PAIRED_CALLS: &[&str] = &[
    "shell",
    "shell_command",
    "exec_command",
    "local_shell",
    "container.exec",
    "apply_patch",
];

fn is_codex(rec: &Value) -> bool {
    rec.get("payload").is_some_and(Value::is_object)
        && rec.get("timestamp").is_some_and(Value::is_string)
        && rec
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| TOP_TYPES.contains(&t))
}

fn kind_of(rec: &Value) -> String {
    let top = rec.get("type").and_then(Value::as_str).unwrap_or("<none>");
    let payload = rec.get("payload");
    let sub = payload.and_then(|p| p.get("type")).and_then(Value::as_str);
    match (top, sub) {
        ("event_msg", Some("item_completed")) => {
            let item = payload
                .and_then(|p| p.get("item"))
                .and_then(|i| i.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("<none>");
            format!("event_msg/item_completed/{item}")
        }
        ("event_msg" | "response_item", Some(sub)) => format!("{top}/{sub}"),
        _ => top.to_string(),
    }
}

fn text_of(item: &Value) -> String {
    item.get("content")
        .and_then(Value::as_array)
        .map(|blocks| {
            blocks
                .iter()
                .filter_map(|b| b.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// The command a shell would have been given: `["bash", "-lc", "pytest -q"]` is `pytest -q`.
fn command_string(command: &[String]) -> String {
    if command.len() == 3 {
        let shell = command[0].rsplit('/').next().unwrap_or("");
        if ["sh", "bash", "zsh", "dash"].contains(&shell)
            && ["-c", "-lc", "-ic", "-lic", "-cl"].contains(&command[1].as_str())
        {
            return command[2].clone();
        }
    }
    util::shell_join(command)
}

struct Out {
    lines: Vec<String>,
    map: Vec<usize>,
    session: Option<String>,
    cwd: Option<String>,
}

impl Out {
    fn push(&mut self, line: usize, kind: &str, ts: &str, message: Value, extra: Option<Value>) {
        let mut rec = json!({
            "type": kind,
            "timestamp": ts,
            "message": message,
        });
        if let Some(s) = &self.session {
            rec["sessionId"] = json!(s);
        }
        if let Some(c) = &self.cwd {
            rec["cwd"] = json!(c);
        }
        if let Some(extra) = extra {
            rec["toolUseResult"] = extra;
        }
        self.lines.push(rec.to_string());
        self.map.push(line);
    }
}

/// Convert Codex records, or return `None` when the content is not Codex records.
pub fn convert(raw: &str) -> Option<Converted> {
    let mut records: Vec<(usize, Value)> = Vec::new();
    let mut stats = ForeignStats::default();
    for (idx, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        stats.lines += 1;
        match serde_json::from_str::<Value>(line) {
            Ok(v) if v.is_object() => records.push((idx + 1, v)),
            _ => stats.malformed_lines += 1,
        }
    }
    if !records.first().is_some_and(|(_, r)| is_codex(r)) {
        return None;
    }
    stats.records_parsed = records.len();

    // Counting what is in the file.
    let mut calls: Vec<(usize, String, String)> = Vec::new(); // (line, name, call_id)
    let mut completed_ids: BTreeSet<String> = BTreeSet::new();
    let mut assistant_messages_in_responses = 0usize;
    let mut agent_items = 0usize;
    let mut opaque: BTreeMap<String, usize> = BTreeMap::new();
    for (_, rec) in &records {
        let kind = kind_of(rec);
        *stats.record_types.entry(kind.clone()).or_default() += 1;
        if !INTERPRETED.contains(&kind.as_str()) && !METADATA.contains(&kind.as_str()) {
            let named = !matches!(
                kind.as_str(),
                "response_item/function_call"
                    | "response_item/custom_tool_call"
                    | "response_item/local_shell_call"
            );
            if named {
                *stats.uninterpreted.entry(kind.clone()).or_default() += 1;
            }
        }
        if kind == "compacted" || kind.ends_with("/ContextCompaction") {
            stats.compaction_markers += 1;
        }
        let ts = rec.get("timestamp").and_then(Value::as_str).unwrap_or("");
        if stats.first_timestamp.is_none() {
            stats.first_timestamp = Some(ts.to_string());
        }
        stats.last_timestamp = Some(ts.to_string());
        let payload = &rec["payload"];
        if kind == "session_meta" && stats.session_id.is_none() {
            stats.session_id = payload.get("id").and_then(Value::as_str).map(String::from);
        }
        match kind.as_str() {
            "response_item/function_call"
            | "response_item/custom_tool_call"
            | "response_item/local_shell_call" => {
                let name = payload.get("name").and_then(Value::as_str).unwrap_or(
                    if kind.ends_with("local_shell_call") {
                        "local_shell"
                    } else {
                        "<unnamed>"
                    },
                );
                let id = payload.get("call_id").and_then(Value::as_str).unwrap_or("");
                calls.push((0, name.to_string(), id.to_string()));
            }
            "response_item/message" => {
                if payload.get("role").and_then(Value::as_str) == Some("assistant") {
                    assistant_messages_in_responses += 1;
                }
            }
            "event_msg/item_completed/AgentMessage" => agent_items += 1,
            k if k.starts_with("event_msg/item_completed/") => {
                let t = k.rsplit('/').next().unwrap_or("");
                if let Some(id) = payload["item"].get("id").and_then(Value::as_str) {
                    completed_ids.insert(id.to_string());
                }
                if OPAQUE_ITEMS.contains(&t) {
                    *opaque.entry(t.to_string()).or_default() += 1;
                }
            }
            _ => {}
        }
    }

    // Reasons to abstain, each stated plainly.
    let mut reasons: Vec<String> = Vec::new();

    // Events must be orderable: every record has a UTC timestamp, none goes backwards, and
    // an ordinal, where the client writes one, only increases.
    let mut prev_key: Option<String> = None;
    let mut prev_ord: Option<u64> = None;
    let mut ord_seen = 0usize;
    for (line, rec) in &records {
        let ts = rec.get("timestamp").and_then(Value::as_str).unwrap_or("");
        if !ts.ends_with('Z') || !ts.starts_with(|c: char| c.is_ascii_digit()) {
            reasons.push(format!(
                "the record on line {line} has no UTC timestamp, so events cannot be ordered"
            ));
            break;
        }
        let key = util::time_key(ts);
        if prev_key.as_ref().is_some_and(|p| *p > key) {
            reasons.push(format!(
                "timestamps go backwards at line {line}, so events cannot be ordered"
            ));
            break;
        }
        prev_key = Some(key);
        if let Some(o) = rec.get("ordinal") {
            ord_seen += 1;
            let Some(o) = o.as_u64() else {
                reasons.push(format!("the ordinal on line {line} is not a number"));
                break;
            };
            if prev_ord.is_some_and(|p| p >= o) {
                reasons.push(format!(
                    "ordinals do not increase at line {line}, so events cannot be ordered"
                ));
                break;
            }
            prev_ord = Some(o);
        }
    }
    if ord_seen != 0 && ord_seen != records.len() && reasons.is_empty() {
        reasons.push("only some records carry an ordinal, so events cannot be ordered".into());
    }

    if assistant_messages_in_responses > 0 && agent_items == 0 {
        reasons.push(
            "assistant messages are recorded only as model responses, a form this reader does \
             not read, so the agent's statements cannot be checked"
                .into(),
        );
    }

    let mut unseen: BTreeMap<String, usize> = BTreeMap::new();
    for (_, name, id) in &calls {
        if READ_ONLY_CALLS.contains(&name.as_str()) {
            continue;
        }
        if PAIRED_CALLS.contains(&name.as_str()) && completed_ids.contains(id) {
            continue;
        }
        *unseen.entry(name.clone()).or_default() += 1;
    }
    for (name, n) in &opaque {
        *unseen.entry(format!("{name} item")).or_default() += n;
    }
    if !unseen.is_empty() {
        let list: Vec<String> = unseen.iter().map(|(k, n)| format!("{k} x{n}")).collect();
        reasons.push(format!(
            "it holds actions whose effect the record does not show ({}); one of them may have \
             changed files after a check ran",
            list.join(", ")
        ));
    }

    if !reasons.is_empty() {
        stats.abstained = Some(format!(
            "read as {CLIENT} records but not analysed: {}.",
            reasons.join("; ")
        ));
        return Some(Converted {
            client: CLIENT,
            raw: String::new(),
            line_map: Vec::new(),
            stats,
        });
    }

    // Convert.
    let mut out = Out {
        lines: Vec::new(),
        map: Vec::new(),
        session: stats.session_id.clone(),
        cwd: records
            .iter()
            .find(|(_, r)| r["type"] == "session_meta")
            .and_then(|(_, r)| r["payload"].get("cwd").and_then(Value::as_str))
            .map(String::from),
    };
    let mut without_exit = 0usize;
    for (line, rec) in &records {
        let kind = kind_of(rec);
        if !INTERPRETED.contains(&kind.as_str()) {
            continue;
        }
        let ts = rec["timestamp"].as_str().unwrap_or_default();
        let item = &rec["payload"]["item"];
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| format!("line-{line}"));
        match kind.rsplit('/').next().unwrap_or("") {
            "UserMessage" => {
                let text = text_of(item);
                if !text.trim().is_empty() {
                    out.push(
                        *line,
                        "user",
                        ts,
                        json!({"role": "user", "content": text}),
                        None,
                    );
                }
            }
            "AgentMessage" => {
                let text = text_of(item);
                if !text.trim().is_empty() {
                    out.push(
                        *line,
                        "assistant",
                        ts,
                        json!({"role": "assistant", "content": [{"type": "text", "text": text}]}),
                        None,
                    );
                }
            }
            "CommandExecution" => {
                let command: Vec<String> = item
                    .get("command")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|c| c.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                if command.is_empty() {
                    without_exit += 1;
                    continue;
                }
                let text = command_string(&command);
                out.push(
                    *line,
                    "assistant",
                    ts,
                    json!({"role": "assistant", "content": [{
                        "type": "tool_use", "id": id, "name": "Bash", "input": {"command": text}}]}),
                    None,
                );
                let Some(code) = item.get("exit_code").and_then(Value::as_i64) else {
                    // No exit status: the command is on record, its outcome is not.
                    without_exit += 1;
                    continue;
                };
                let output = item
                    .get("aggregated_output")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                out.push(
                    *line,
                    "user",
                    ts,
                    json!({"role": "user", "content": [{
                        "type": "tool_result", "tool_use_id": id,
                        "content": output, "is_error": code != 0}]}),
                    Some(json!({"stdout": output, "stderr": "", "interrupted": false})),
                );
            }
            "FileChange" => {
                let paths: Vec<&String> = item
                    .get("changes")
                    .and_then(Value::as_object)
                    .map(|m| m.keys().collect())
                    .unwrap_or_default();
                let status = item.get("status").and_then(Value::as_str);
                for (i, path) in paths.iter().enumerate() {
                    let call_id = format!("{id}-{i}");
                    // Only the path is read: the change is known, its content is not.
                    out.push(
                        *line,
                        "assistant",
                        ts,
                        json!({"role": "assistant", "content": [{
                            "type": "tool_use", "id": call_id, "name": "Edit",
                            "input": {"file_path": path}}]}),
                        None,
                    );
                    match status {
                        Some(s) => out.push(
                            *line,
                            "user",
                            ts,
                            json!({"role": "user", "content": [{
                                "type": "tool_result", "tool_use_id": call_id,
                                "content": "", "is_error": s != "completed"}]}),
                            None,
                        ),
                        None => without_exit += 1,
                    }
                }
            }
            _ => {}
        }
    }
    if without_exit > 0 {
        stats.notes.push(format!(
            "{without_exit} commands or file changes have no recorded outcome; checks that \
             depend on them abstain."
        ));
    }
    let mut raw = out.lines.join("\n");
    raw.push('\n');
    Some(Converted {
        client: CLIENT,
        raw,
        line_map: out.map,
        stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backcheck::transcript::Transcript;

    pub fn rec(ts: &str, ord: u64, kind: &str, payload: Value) -> String {
        json!({"timestamp": ts, "ordinal": ord, "type": kind, "payload": payload}).to_string()
    }

    fn done(ts: &str, ord: u64, item: Value) -> String {
        rec(
            ts,
            ord,
            "event_msg",
            json!({"type": "item_completed", "item": item}),
        )
    }

    fn meta() -> String {
        rec(
            "2026-11-20T10:00:00.000Z",
            1,
            "session_meta",
            json!({"id": "s-1", "cwd": "/repo"}),
        )
    }

    #[test]
    fn reads_commands_messages_and_exit_codes() {
        let raw = [
            meta(),
            done(
                "2026-11-20T10:00:01.000Z",
                2,
                json!({"type": "UserMessage", "id": "u1",
                    "content": [{"type": "text", "text": "Fix it", "text_elements": []}]}),
            ),
            done(
                "2026-11-20T10:00:02.000Z",
                3,
                json!({"type": "CommandExecution", "id": "c1",
                    "command": ["bash", "-lc", "pytest -q"], "cwd": "/repo",
                    "aggregated_output": "1 failed, 2 passed in 0.1s", "exit_code": 1,
                    "status": "failed"}),
            ),
            done(
                "2026-11-20T10:00:03.000Z",
                4,
                json!({"type": "AgentMessage", "id": "a1", "phase": "final_answer",
                    "content": [{"type": "Text", "text": "All tests pass."}]}),
            ),
        ]
        .join("\n");
        let c = convert(&raw).expect("recognised");
        assert!(c.stats.abstained.is_none());
        let t = Transcript::parse_str(&c.raw);
        assert_eq!(t.tool_calls.len(), 1);
        let call = &t.tool_calls[0];
        assert_eq!(call.name, "Bash");
        assert_eq!(call.input_str("command"), Some("pytest -q"));
        assert!(call.result.as_ref().unwrap().is_error);
        assert_eq!(t.assistant_texts.len(), 1);
        assert_eq!(t.session_id.as_deref(), Some("s-1"));
        assert_eq!(t.cwd.as_deref(), Some("/repo"));
        // Original line numbers survive the conversion.
        assert_eq!(c.line_map.first(), Some(&2));
        assert_eq!(c.line_map.last(), Some(&4));
    }

    #[test]
    fn claude_records_are_not_taken_for_codex() {
        let claude =
            r#"{"type":"user","message":{"content":"hi"},"timestamp":"2026-01-01T00:00:00Z"}"#;
        assert!(convert(claude).is_none());
    }

    #[test]
    fn backwards_timestamps_abstain() {
        let raw = [
            meta(),
            done(
                "2026-11-20T09:59:00.000Z",
                2,
                json!({"type": "AgentMessage", "id": "a", "content": [{"type": "Text", "text": "ok"}]}),
            ),
        ]
        .join("\n");
        let c = convert(&raw).unwrap();
        assert!(c.stats.abstained.as_deref().unwrap().contains("backwards"));
        assert!(c.raw.is_empty());
        assert_eq!(c.stats.records_parsed, 2);
    }

    #[test]
    fn a_tool_call_with_no_visible_effect_abstains() {
        let raw = [
            meta(),
            rec(
                "2026-11-20T10:00:01.000Z",
                2,
                "response_item",
                json!({"type": "custom_tool_call", "name": "exec", "call_id": "x1", "input": "..."}),
            ),
        ]
        .join("\n");
        let c = convert(&raw).unwrap();
        let why = c.stats.abstained.unwrap();
        assert!(why.contains("exec x1"), "{why}");
    }

    #[test]
    fn a_paired_shell_call_is_covered_by_its_completed_item() {
        let raw = [
            meta(),
            rec(
                "2026-11-20T10:00:01.000Z",
                2,
                "response_item",
                json!({"type": "function_call", "name": "shell", "call_id": "k1", "arguments": "{}"}),
            ),
            done(
                "2026-11-20T10:00:02.000Z",
                3,
                json!({"type": "CommandExecution", "id": "k1", "command": ["ls"],
                    "aggregated_output": "", "exit_code": 0, "status": "completed"}),
            ),
        ]
        .join("\n");
        let c = convert(&raw).unwrap();
        assert!(c.stats.abstained.is_none());
    }

    #[test]
    fn a_command_without_an_exit_code_has_no_result() {
        let raw = [
            meta(),
            done(
                "2026-11-20T10:00:02.000Z",
                2,
                json!({"type": "CommandExecution", "id": "c1", "command": ["pytest"],
                    "aggregated_output": "3 passed", "status": "inProgress"}),
            ),
        ]
        .join("\n");
        let c = convert(&raw).unwrap();
        let t = Transcript::parse_str(&c.raw);
        assert!(t.tool_calls[0].result.is_none());
        assert_eq!(c.stats.notes.len(), 1);
    }

    #[test]
    fn file_changes_become_path_only_edits() {
        let raw = [
            meta(),
            done(
                "2026-11-20T10:00:02.000Z",
                2,
                json!({"type": "FileChange", "id": "f1", "status": "completed",
                    "changes": {"src/a.py": {}, "src/b.py": {}}}),
            ),
        ]
        .join("\n");
        let c = convert(&raw).unwrap();
        let t = Transcript::parse_str(&c.raw);
        assert_eq!(t.tool_calls.len(), 2);
        assert_eq!(t.tool_calls[0].name, "Edit");
        assert!(!t.tool_calls[0].result.as_ref().unwrap().is_error);
    }

    #[test]
    fn wrapped_shell_commands_are_unwrapped() {
        let c = |v: &[&str]| command_string(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(c(&["/bin/zsh", "-lc", "make test"]), "make test");
        assert_eq!(c(&["pytest", "-k", "a b"]), "pytest -k 'a b'");
    }
}
