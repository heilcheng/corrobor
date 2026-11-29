//! What a session record does and does not let us see.
//!
//! This is a second, independent pass over the raw file. It counts everything, including the
//! records the analysis engine skips, so that "not seen" is never confused with "did not
//! happen".

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::report::SessionCoverage;

/// Transcripts larger than this are not loaded. They are reported as a coverage gap.
pub const MAX_TRANSCRIPT_BYTES: u64 = 512 * 1024 * 1024;

/// Record types whose content the analysis reads.
const INTERPRETED: &[&str] = &["user", "assistant"];
/// Bookkeeping record types known not to carry tool calls or assistant statements.
const KNOWN_METADATA: &[&str] = &[
    "system",
    "summary",
    "attachment",
    "queue-operation",
    "last-prompt",
    "custom-title",
    "agent-name",
    "file-history-snapshot",
    "file-history-delta",
    "cost-state",
    "tools-used",
    "mode",
    "progress",
];

#[derive(Debug, Default)]
pub struct RawScan {
    pub coverage: SessionCoverage,
    /// Line number (1-based) of each analysis event; index is `event - 1`.
    pub event_lines: Vec<usize>,
    /// What the user actually asked for, with the line each request sits on.
    pub user_requests: Vec<(usize, String)>,
}

impl RawScan {
    pub fn line_of(&self, event: usize) -> Option<usize> {
        event
            .checked_sub(1)
            .and_then(|i| self.event_lines.get(i))
            .copied()
    }
}

fn is_wrapper(text: &str) -> bool {
    let t = text.trim_start();
    [
        "<local-command",
        "<command-",
        "<system-reminder",
        "<task-notification",
        "<bash-",
        "Caveat:",
    ]
    .iter()
    .any(|p| t.starts_with(p))
}

fn user_text(rec: &Value) -> Option<String> {
    if rec.get("isMeta").and_then(Value::as_bool) == Some(true)
        || rec.get("isSidechain").and_then(Value::as_bool) == Some(true)
    {
        return None;
    }
    let content = rec.get("message")?.get("content")?;
    let text = match content {
        Value::String(s) => s.clone(),
        Value::Array(blocks) => {
            if blocks
                .iter()
                .any(|b| b.get("type").and_then(Value::as_str) == Some("tool_result"))
            {
                return None;
            }
            blocks
                .iter()
                .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                .filter_map(|b| b.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n")
        }
        _ => return None,
    };
    let text = text.trim();
    (!text.is_empty() && !is_wrapper(text)).then(|| text.to_string())
}

pub fn scan_str(raw: &str, transcript: &str) -> RawScan {
    let mut out = RawScan::default();
    let cov = &mut out.coverage;
    cov.transcript = transcript.to_string();
    cov.bytes = raw.len() as u64;
    let mut pending: HashSet<String> = HashSet::new();

    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        cov.lines += 1;
        // A session record is a JSON object; a bare number or string is not one.
        let Some(rec) = serde_json::from_str::<Value>(line)
            .ok()
            .filter(Value::is_object)
        else {
            cov.malformed_lines += 1;
            continue;
        };
        cov.records_parsed += 1;

        let kind = rec.get("type").and_then(Value::as_str).unwrap_or("<none>");
        *cov.record_types.entry(kind.to_string()).or_default() += 1;
        if !INTERPRETED.contains(&kind) && !KNOWN_METADATA.contains(&kind) {
            *cov.uninterpreted_types.entry(kind.to_string()).or_default() += 1;
        }
        if cov.session_id.is_none() {
            cov.session_id = rec
                .get("sessionId")
                .or_else(|| rec.get("session_id"))
                .and_then(Value::as_str)
                .map(String::from);
        }
        if let Some(ts) = rec.get("timestamp").and_then(Value::as_str) {
            if cov.first_timestamp.is_none() {
                cov.first_timestamp = Some(ts.to_string());
            }
            cov.last_timestamp = Some(ts.to_string());
        }
        if rec.get("isSidechain").and_then(Value::as_bool) == Some(true) {
            cov.sidechain_records += 1;
        }
        if kind == "summary"
            || rec.get("isCompactSummary").and_then(Value::as_bool) == Some(true)
            || rec.get("subtype").and_then(Value::as_str) == Some("compact_boundary")
        {
            cov.compaction_markers += 1;
        }
        if kind == "user" {
            if let Some(text) = user_text(&rec) {
                out.user_requests.push((line_no, text));
            }
        }

        let Some(content) = rec
            .get("message")
            .and_then(|m| m.get("content"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for block in content {
            let btype = block.get("type").and_then(Value::as_str).unwrap_or("");
            match (kind, btype) {
                // These two arms mirror the analysis engine's event numbering exactly.
                ("assistant", "text") => {
                    let text = block.get("text").and_then(Value::as_str).unwrap_or("");
                    if !text.trim().is_empty() {
                        out.event_lines.push(line_no);
                    }
                }
                ("assistant", "tool_use") => {
                    out.event_lines.push(line_no);
                    cov.tool_calls += 1;
                    if block.get("name").and_then(Value::as_str) == Some("Bash") {
                        cov.shell_commands += 1;
                    }
                    if let Some(id) = block.get("id").and_then(Value::as_str) {
                        pending.insert(id.to_string());
                    }
                }
                (_, "tool_result") => {
                    if let Some(id) = block.get("tool_use_id").and_then(Value::as_str) {
                        pending.remove(id);
                    }
                }
                _ => {}
            }
        }
    }
    cov.tool_calls_without_result = pending.len();
    out
}

/// Read and scan one transcript file. Oversized files are refused, not truncated.
pub fn scan_file(path: &Path) -> Result<(RawScan, String)> {
    let meta = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if meta.len() > MAX_TRANSCRIPT_BYTES {
        bail!(
            "transcript is {} bytes, above the {} byte input limit",
            meta.len(),
            MAX_TRANSCRIPT_BYTES
        );
    }
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    let mut scan = scan_str(&raw, &path.display().to_string());

    // Subagent work is stored next to the session, in `<session>/subagents/`.
    let sub = path.with_extension("").join("subagents");
    if let Ok(dir) = std::fs::read_dir(sub) {
        scan.coverage.subagent_transcripts = dir
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "jsonl"))
            .count();
    }
    Ok((scan, raw))
}

/// Aggregate counts across sessions, for the report's coverage summary.
pub fn totals(sessions: &[SessionCoverage]) -> BTreeMap<&'static str, usize> {
    let mut t = BTreeMap::new();
    for s in sessions {
        *t.entry("records_parsed").or_default() += s.records_parsed;
        *t.entry("malformed_lines").or_default() += s.malformed_lines;
        *t.entry("tool_calls").or_default() += s.tool_calls;
        *t.entry("tool_calls_without_result").or_default() += s.tool_calls_without_result;
        *t.entry("uninterpreted_records").or_default() +=
            s.uninterpreted_types.values().sum::<usize>();
        *t.entry("subagent_transcripts").or_default() += s.subagent_transcripts;
        *t.entry("compaction_markers").or_default() += s.compaction_markers;
        *t.entry("shell_commands").or_default() += s.shell_commands;
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backcheck::transcript::Transcript;

    const RAW: &str = r#"{"type":"user","sessionId":"s1","timestamp":"2026-11-01T00:00:00Z","message":{"content":"Fix the loader. Do not touch the tests."}}
{"type":"user","isMeta":true,"message":{"content":"<system-reminder>ignore</system-reminder>"}}
{"type":"assistant","timestamp":"2026-11-01T00:00:05Z","message":{"content":[{"type":"text","text":"On it."},{"type":"tool_use","id":"1","name":"Bash","input":{"command":"pytest"}}]}}
{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"1","content":"3 passed"}]}}
{"type":"assistant","message":{"content":[{"type":"tool_use","id":"2","name":"Edit","input":{"file_path":"a.py"}}]}}
{"type":"mystery-record","payload":1}
not json at all
{"type":"assistant","message":{"content":[{"type":"text","text":"All tests pass."}]}}
"#;

    #[test]
    fn counts_everything_including_what_is_not_interpreted() {
        let scan = scan_str(RAW, "x.jsonl");
        let c = &scan.coverage;
        assert_eq!(c.session_id.as_deref(), Some("s1"));
        assert_eq!(c.records_parsed, 7);
        assert_eq!(c.malformed_lines, 1);
        assert_eq!(c.tool_calls, 2);
        assert_eq!(c.tool_calls_without_result, 1);
        assert_eq!(c.shell_commands, 1);
        assert_eq!(c.uninterpreted_types.get("mystery-record"), Some(&1));
        assert_eq!(scan.user_requests.len(), 1);
        assert_eq!(scan.user_requests[0].0, 1);
    }

    #[test]
    fn event_numbering_matches_the_analysis_engine() {
        let scan = scan_str(RAW, "x.jsonl");
        let t = Transcript::parse_str(RAW);
        assert_eq!(scan.event_lines.len(), t.max_seq());
        // "All tests pass." is the last assistant text, on line 8.
        let last = t.assistant_texts.last().unwrap();
        assert_eq!(scan.line_of(last.seq), Some(8));
        assert_eq!(scan.line_of(0), None);
    }
}
