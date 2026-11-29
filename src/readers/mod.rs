//! Readers for session records written by agent clients other than Claude Code.
//!
//! A reader turns one client's records into the shape the analysis already understands (the
//! Claude Code record shape), so every check runs unchanged on it. It never guesses: a record
//! whose events cannot be put in order, or that holds actions whose effect the record does not
//! show, is not analysed at all, and the coverage section says why.
//!
//! Clients are detected from the content of the file, never from its name.

pub mod codex;

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::coverage::{self, MAX_TRANSCRIPT_BYTES, RawScan};
use crate::report::Report;

pub const CLAUDE_CODE: &str = "Claude Code";

/// What a reader hands back: the records in the analysis shape, and what it saw in the file.
pub struct Converted {
    pub client: &'static str,
    /// Records in the Claude Code shape, one JSON object per line. Empty when the reader
    /// abstained.
    pub raw: String,
    /// For each line of `raw`, the 1-based line of the original file it came from.
    pub line_map: Vec<usize>,
    pub stats: ForeignStats,
}

/// Counts taken from the original file, kept apart from the converted records so that
/// coverage describes what the client wrote, not what was translated.
#[derive(Default)]
pub struct ForeignStats {
    pub lines: usize,
    pub records_parsed: usize,
    pub malformed_lines: usize,
    pub record_types: BTreeMap<String, usize>,
    pub uninterpreted: BTreeMap<String, usize>,
    pub compaction_markers: usize,
    pub session_id: Option<String>,
    pub first_timestamp: Option<String>,
    pub last_timestamp: Option<String>,
    /// Why the file was not analysed. When set, no event was handed to the checks.
    pub abstained: Option<String>,
    pub notes: Vec<String>,
}

/// Recognise a client's records from their content and convert them.
pub fn convert(raw: &str) -> Option<Converted> {
    codex::convert(raw)
}

/// Read one transcript file for analysis. Claude Code records go through unchanged; records
/// from another client are converted first.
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
    let text = String::from_utf8_lossy(&bytes);
    let Some(conv) = convert(&text) else {
        let (mut scan, raw) = coverage::scan_file(path)?;
        scan.coverage.client = Some(CLAUDE_CODE.into());
        return Ok((scan, raw));
    };

    let mut scan = coverage::scan_str(&conv.raw, &path.display().to_string());
    let remap = |line: usize| {
        conv.line_map
            .get(line.wrapping_sub(1))
            .copied()
            .unwrap_or(line)
    };
    for l in &mut scan.event_lines {
        *l = remap(*l);
    }
    for (l, _) in &mut scan.user_requests {
        *l = remap(*l);
    }
    let s = conv.stats;
    let c = &mut scan.coverage;
    c.client = Some(conv.client.into());
    c.bytes = bytes.len() as u64;
    c.lines = s.lines;
    c.records_parsed = s.records_parsed;
    c.malformed_lines = s.malformed_lines;
    c.record_types = s.record_types;
    c.uninterpreted_types = s.uninterpreted;
    c.compaction_markers = s.compaction_markers;
    c.session_id = s.session_id;
    c.first_timestamp = s.first_timestamp;
    c.last_timestamp = s.last_timestamp;
    c.notes = s.notes;
    if let Some(why) = s.abstained {
        c.notes.push(why);
        c.abstained = true;
    }
    Ok((scan, conv.raw))
}

/// Add the client and abstention lines to a report's coverage. Abstention is incomplete
/// evidence, never a clean result.
pub fn note_coverage(report: &mut Report) {
    let mut clients: BTreeMap<String, usize> = BTreeMap::new();
    let mut gaps = Vec::new();
    let mut incomplete = false;
    for c in &report.coverage.sessions {
        if let Some(client) = &c.client {
            *clients.entry(client.clone()).or_default() += 1;
        }
        for note in &c.notes {
            gaps.push(format!("{}: {note}", c.transcript));
        }
        incomplete |= c.abstained;
    }
    if clients.keys().any(|k| k != CLAUDE_CODE) {
        let list: Vec<String> = clients.iter().map(|(k, n)| format!("{k} ({n})")).collect();
        report.coverage.gaps.push(format!(
            "Session records were read as: {}.",
            list.join(", ")
        ));
    }
    report.coverage.gaps.extend(gaps);
    if incomplete {
        report.required_incomplete = true;
    }
}
