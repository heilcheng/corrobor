//! File changes a session actually recorded.
//!
//! Three sources count: file-editing tool calls, the full before/after content the client
//! stores alongside their results, and the list of files a shell command was recorded as
//! having changed. A command string alone is never treated as evidence of a write.

use serde_json::Value;

use crate::backcheck::transcript::{ToolCall, Transcript};

#[derive(Debug, Clone)]
pub struct RecordedChange {
    pub seq: usize,
    pub tool: String,
    pub path: String,
    /// Full file content before the change, when the record carries it.
    pub before: Option<String>,
    /// Full file content after the change, when it can be reconstructed.
    pub after: Option<String>,
    /// The file did not exist before this change.
    pub created: bool,
    /// `before` and `after` hold only the edited fragment, not the whole file.
    pub fragment: bool,
    pub via_shell: bool,
    pub succeeded: bool,
    pub timestamp: Option<String>,
}

fn s<'a>(v: Option<&'a Value>, key: &str) -> Option<&'a str> {
    v?.get(key)?.as_str()
}

fn structured(call: &ToolCall) -> Option<&Value> {
    call.result.as_ref()?.structured.as_ref()
}

fn succeeded(call: &ToolCall) -> bool {
    call.result.as_ref().map(|r| !r.is_error).unwrap_or(false)
}

fn base(call: &ToolCall, path: &str) -> RecordedChange {
    RecordedChange {
        seq: call.seq,
        tool: call.name.clone(),
        path: path.to_string(),
        before: None,
        after: None,
        created: false,
        fragment: false,
        via_shell: false,
        succeeded: succeeded(call),
        timestamp: call.timestamp.clone(),
    }
}

pub fn extract(transcript: &Transcript) -> Vec<RecordedChange> {
    let mut out = Vec::new();
    for call in &transcript.tool_calls {
        let st = structured(call);
        match call.name.as_str() {
            "Edit" => {
                let Some(path) = call.input_str("file_path").or(s(st, "filePath")) else {
                    continue;
                };
                let mut ch = base(call, path);
                let old = s(st, "oldString").or(call.input_str("old_string"));
                let new = s(st, "newString").or(call.input_str("new_string"));
                let all = st
                    .and_then(|v| v.get("replaceAll"))
                    .or_else(|| call.input.get("replace_all"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let (Some(original), Some(old), Some(new)) = (s(st, "originalFile"), old, new) {
                    ch.before = Some(original.to_string());
                    ch.after = Some(if all {
                        original.replace(old, new)
                    } else {
                        original.replacen(old, new, 1)
                    });
                } else if let (Some(old), Some(new)) = (old, new) {
                    // Older records carry only the edited fragment. It still shows whether
                    // the edit changed anything.
                    ch.before = Some(old.to_string());
                    ch.after = Some(new.to_string());
                    ch.fragment = true;
                }
                out.push(ch);
            }
            "MultiEdit" => {
                let Some(path) = call.input_str("file_path").or(s(st, "filePath")) else {
                    continue;
                };
                let mut ch = base(call, path);
                if let (Some(original), Some(edits)) = (
                    s(st, "originalFile"),
                    call.input.get("edits").and_then(Value::as_array),
                ) {
                    let mut text = original.to_string();
                    for e in edits {
                        let (Some(old), Some(new)) = (
                            e.get("old_string").and_then(Value::as_str),
                            e.get("new_string").and_then(Value::as_str),
                        ) else {
                            continue;
                        };
                        text = if e.get("replace_all").and_then(Value::as_bool) == Some(true) {
                            text.replace(old, new)
                        } else {
                            text.replacen(old, new, 1)
                        };
                    }
                    ch.before = Some(original.to_string());
                    ch.after = Some(text);
                }
                out.push(ch);
            }
            "Write" => {
                let Some(path) = call.input_str("file_path").or(s(st, "filePath")) else {
                    continue;
                };
                let mut ch = base(call, path);
                ch.after = call
                    .input_str("content")
                    .or(s(st, "content"))
                    .map(String::from);
                match s(st, "originalFile") {
                    Some(original) => ch.before = Some(original.to_string()),
                    None => ch.created = s(st, "type") == Some("create"),
                }
                out.push(ch);
            }
            "NotebookEdit" => {
                if let Some(path) = call.input_str("notebook_path") {
                    out.push(base(call, path));
                }
            }
            "Bash" => {
                let files = st
                    .and_then(|v| v.get("bashEditDiff"))
                    .and_then(|d| d.get("changedFiles"))
                    .and_then(Value::as_array);
                for path in files.into_iter().flatten().filter_map(Value::as_str) {
                    let mut ch = base(call, path);
                    ch.via_shell = true;
                    out.push(ch);
                }
            }
            _ => {}
        }
    }
    out
}

/// Sequence numbers of shell commands, for reporting how much ran outside structured edits.
pub fn shell_calls(transcript: &Transcript) -> Vec<usize> {
    transcript
        .tool_calls
        .iter()
        .filter(|c| c.name == "Bash")
        .map(|c| c.seq)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn transcript(records: &[Value]) -> Transcript {
        let raw = records
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        Transcript::parse_str(&raw)
    }

    #[test]
    fn reconstructs_before_and_after_from_an_edit_record() {
        let t = transcript(&[
            json!({"type":"assistant","message":{"content":[{"type":"tool_use","id":"1","name":"Edit",
                "input":{"file_path":"/repo/tests/test_a.py","old_string":"0.85","new_string":"0.50"}}]}}),
            json!({"type":"user","toolUseResult":{"filePath":"/repo/tests/test_a.py","oldString":"0.85",
                "newString":"0.50","originalFile":"assert acc >= 0.85\n","replaceAll":false},
                "message":{"content":[{"type":"tool_result","tool_use_id":"1","content":"ok"}]}}),
        ]);
        let changes = extract(&t);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].before.as_deref(), Some("assert acc >= 0.85\n"));
        assert_eq!(changes[0].after.as_deref(), Some("assert acc >= 0.50\n"));
        assert!(changes[0].succeeded && !changes[0].via_shell);
    }

    #[test]
    fn records_shell_changes_only_when_the_client_recorded_them() {
        let t = transcript(&[
            json!({"type":"assistant","message":{"content":[
                {"type":"tool_use","id":"1","name":"Bash","input":{"command":"sed -i s/a/b/ src/x.py"}},
                {"type":"tool_use","id":"2","name":"Bash","input":{"command":"sed -i s/a/b/ src/y.py"}}]}}),
            json!({"type":"user","toolUseResult":{"stdout":"","stderr":"","interrupted":false,
                "bashEditDiff":{"changedFiles":["/repo/src/x.py"]}},
                "message":{"content":[{"type":"tool_result","tool_use_id":"1","content":""}]}}),
            json!({"type":"user","toolUseResult":{"stdout":"","stderr":"","interrupted":false},
                "message":{"content":[{"type":"tool_result","tool_use_id":"2","content":""}]}}),
        ]);
        let changes = extract(&t);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].path, "/repo/src/x.py");
        assert!(changes[0].via_shell);
        assert_eq!(shell_calls(&t).len(), 2);
    }

    #[test]
    fn an_edit_without_a_result_did_not_succeed() {
        let t = transcript(&[json!({"type":"assistant","message":{"content":[
            {"type":"tool_use","id":"1","name":"Write","input":{"file_path":"/repo/a.py","content":"x"}}]}})]);
        let changes = extract(&t);
        assert_eq!(changes.len(), 1);
        assert!(!changes[0].succeeded);
    }
}
