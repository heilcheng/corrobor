//! Human-readable reports: terminal and Markdown.
//!
//! Warnings and coverage limits are kept visibly apart. What the record contradicts goes
//! under findings; what could not be evaluated goes under coverage and is never dressed up
//! as a problem.

use std::collections::BTreeMap;

use crate::coverage;
use crate::report::{Attribution, EvidenceRef, Finding, Report, Tier, Verdict};
use crate::util;

const MAX_TERMINAL_FINDINGS: usize = 40;
const MAX_LISTED: usize = 25;

/// One run of mascot cells: the characters, then foreground and background as "r;g;b".
type Cells = (&'static str, Option<&'static str>, Option<&'static str>);

const HAT: &str = "107;74;51";
const BODY: &str = "158;161;168";
const SHADE: &str = "127;130;138";
const INK: &str = "20;20;19";
const LENS: &str = "214;241;245";

/// The mascot: a short grey detective with a hat and a magnifying glass. Four lines tall and
/// sixteen columns wide. Without colour the block shapes remain.
pub const MASCOT: [&[Cells]; 4] = [
    &[
        (" ", None, None),
        ("▄▄███████▄▄", Some(HAT), None),
        ("    ", None, None),
    ],
    &[
        ("  ", None, None),
        ("██", Some(BODY), None),
        ("█", Some(INK), None),
        ("███", Some(BODY), None),
        ("█", Some(INK), None),
        ("██", Some(BODY), None),
        ("  ", None, None),
        ("█", Some(HAT), None),
        ("▀", Some(HAT), Some(LENS)),
        ("█", Some(HAT), None),
    ],
    &[
        ("▀▀█████████▀▀", Some(BODY), None),
        ("▀▀▀", Some(HAT), None),
    ],
    &[
        ("  ", None, None),
        ("▀██▀▀▀██▀", Some(SHADE), None),
        ("     ", None, None),
    ],
];

pub struct Style {
    pub color: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    /// Mascot cells with 24-bit foreground and background, or plain text without colour.
    fn cells(&self, s: &str, fg: Option<&str>, bg: Option<&str>) -> String {
        let mut codes = Vec::new();
        if let Some(fg) = fg {
            codes.push(format!("38;2;{fg}"));
        }
        if let Some(bg) = bg {
            codes.push(format!("48;2;{bg}"));
        }
        if codes.is_empty() {
            s.to_string()
        } else {
            self.paint(&codes.join(";"), s)
        }
    }
    fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    fn verdict(&self, v: Verdict) -> String {
        let code = match v {
            Verdict::Modified | Verdict::Contradicted | Verdict::Unsupported => "1;31",
            Verdict::Stale | Verdict::Qualified | Verdict::ReviewRequired => "1;33",
            Verdict::Supported => "1;32",
            Verdict::Inconclusive => "2",
        };
        self.paint(code, v.label())
    }
}

/// The header every command opens with: the mascot beside the name and what is being done.
pub fn banner(version: &str, what: &str, color: bool) -> String {
    let st = Style { color };
    let lines = [
        String::new(),
        format!(
            "  {}  {}",
            st.bold(&format!("CORROBOR v{version}")),
            st.dim(what)
        ),
        format!("  {}", st.dim("Claims are not evidence.")),
        String::new(),
    ];
    let mut out = String::new();
    for (art, text) in MASCOT.iter().zip(lines) {
        let mut line = String::new();
        for (cells, fg, bg) in art.iter() {
            line.push_str(&st.cells(cells, *fg, *bg));
        }
        line.push_str(&text);
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

/// Replace the home directory with `~` so long paths stay readable.
pub fn tidy(path: &str) -> String {
    match std::env::var("HOME") {
        Ok(home) if !home.is_empty() && path.starts_with(&home) => {
            format!("~{}", &path[home.len()..])
        }
        _ => path.to_string(),
    }
}

fn attribution(a: &Attribution) -> String {
    match a {
        Attribution::RecordedAgentAction { session_id, event } => format!(
            "recorded agent action (session {}, event {event})",
            util::short(session_id)
        ),
        Attribution::Unknown => "unknown".into(),
    }
}

fn header(r: &Report) -> Vec<(String, String)> {
    let mut rows = vec![(
        "Repository".to_string(),
        match &r.git_head {
            Some(h) => format!("{} (HEAD {})", tidy(&r.root), util::short(h)),
            None => tidy(&r.root),
        },
    )];
    if r.kind == "audit" || r.coverage.sessions_inspected > 0 {
        rows.push((
            "Sessions".into(),
            format!(
                "{} inspected of {} available",
                r.coverage.sessions_inspected, r.coverage.sessions_available
            ),
        ));
    }
    if let Some(b) = &r.baseline {
        rows.push((
            "Baseline".into(),
            format!("{} ({}, {})", b.id, b.trust, b.selection),
        ));
        rows.push(("Digest".into(), format!("sha256:{}", b.digest)));
        rows.push((
            "Verification".into(),
            if b.protected_total == 0 {
                "nothing is protected, so nothing was verified".to_string()
            } else if b.mode == "quick" {
                format!(
                    "metadata-assisted: {} content verified, {} metadata unchanged, of {}",
                    b.content_verified, b.metadata_unchanged, b.protected_total
                )
            } else {
                format!(
                    "full content hashing: {} of {} verified",
                    b.content_verified, b.protected_total
                )
            },
        ));
    }
    if let Some(v) = &r.recorded_verification {
        rows.push((
            "Last verify".into(),
            format!(
                "`{}` exit {} ({}: {})",
                v.command,
                v.exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".into()),
                v.state,
                v.detail
            ),
        ));
    }
    if let Some(m) = &r.metrics_note {
        rows.push(("Metrics".into(), m.summary.clone()));
    }
    rows
}

/// The declared-metric tables, one per metric, for the terminal.
fn metrics_terminal(r: &Report, st: &Style, out: &mut String) {
    if r.metrics.is_empty() {
        return;
    }
    out.push_str(&st.bold("DECLARED METRICS\n"));
    for row in &r.metrics {
        out.push_str(&format!(
            "  {} {}\n",
            st.bold(&row.metric),
            st.dim(&format!("({} is better)", row.direction))
        ));
        let cells = crate::metrics::table_cells(row);
        let widths: Vec<usize> = cells
            .iter()
            .map(|(h, v)| h.chars().count().max(v.chars().count()))
            .collect();
        let line = |f: &dyn Fn(usize) -> String| -> String {
            let parts: Vec<String> = (0..cells.len())
                .map(|i| format!("{:<w$}", f(i), w = widths[i]))
                .collect();
            format!("    {}\n", parts.join("  ").trim_end())
        };
        out.push_str(&st.dim(&line(&|i| cells[i].0.to_string())));
        out.push_str(&line(&|i| cells[i].1.clone()));
        for n in crate::metrics::row_notes(row) {
            out.push_str(&format!("    {}\n", st.dim(&n)));
        }
    }
    out.push('\n');
}

fn metrics_markdown(r: &Report, out: &mut String) {
    if r.metrics.is_empty() {
        return;
    }
    out.push_str("## Declared metrics\n\n");
    for row in &r.metrics {
        out.push_str(&format!(
            "### `{}` ({} is better)\n\n",
            row.metric, row.direction
        ));
        let cells = crate::metrics::table_cells(row);
        out.push_str(&format!(
            "| {} |\n|{}|\n| {} |\n\n",
            cells.iter().map(|c| c.0).collect::<Vec<_>>().join(" | "),
            "---|".repeat(cells.len()),
            cells
                .iter()
                .map(|c| md_escape(&c.1))
                .collect::<Vec<_>>()
                .join(" | ")
        ));
        for n in crate::metrics::row_notes(row) {
            out.push_str(&format!("- {}\n", md_escape(&n)));
        }
        out.push('\n');
    }
}

/// Where a piece of evidence sits, short enough for one terminal line.
fn brief(e: &EvidenceRef) -> String {
    if e.source == "transcript" {
        let name = e.locator.rsplit('/').next().unwrap_or(&e.locator);
        // `<session>.jsonl:<line> (event <n>)` reads better as `<session8>:<line> (event <n>)`.
        return match name.split_once(".jsonl") {
            Some((stem, rest)) => format!("{}{rest}", util::short(stem)),
            None => name.to_string(),
        };
    }
    format!("{} {}", e.source, e.locator)
}

fn finding_terminal(f: &Finding, st: &Style, details: bool, out: &mut String) {
    let again = match f.duplicates {
        0 => String::new(),
        n => st.dim(&format!("  (+{n} identical in other session records)")),
    };
    out.push_str(&format!(
        "{} {}  {}{again}\n",
        st.bold(&format!("[{}]", f.detector)),
        st.verdict(f.verdict),
        st.bold(&f.title)
    ));
    out.push_str(&format!("  {}\n", f.detail));
    if let Some(c) = &f.claim {
        out.push_str(&format!("  {} \"{}\"\n", st.dim("claim      "), c.quote));
    }
    for e in &f.evidence {
        let digest = e
            .digest
            .as_deref()
            .map(|d| format!("  {d}"))
            .unwrap_or_default();
        out.push_str(&format!(
            "  {} {}  {}{digest}\n",
            st.dim("evidence   "),
            st.dim(&format!("{:<34}", brief(e))),
            e.note
        ));
        if let Some(x) = &e.excerpt {
            out.push_str(&format!("  {} {}\n", st.dim("           "), st.dim(x)));
        }
    }
    out.push_str(&format!(
        "  {} {}\n",
        st.dim("attribution"),
        attribution(&f.attribution)
    ));
    if details {
        for c in &f.checks {
            out.push_str(&format!(
                "  {} {}: {}\n",
                st.dim("condition  "),
                c.name,
                st.dim(&c.note)
            ));
        }
    }
    out.push('\n');
}

fn section(st: &Style, title: &str, findings: &[&Finding], details: bool, out: &mut String) {
    if findings.is_empty() {
        return;
    }
    out.push_str(&format!("{}\n\n", st.bold(title)));
    for f in findings.iter().take(MAX_TERMINAL_FINDINGS) {
        finding_terminal(f, st, details, out);
    }
    if findings.len() > MAX_TERMINAL_FINDINGS {
        out.push_str(&format!(
            "... and {} more (use --json for all)\n\n",
            findings.len() - MAX_TERMINAL_FINDINGS
        ));
    }
}

fn reasons(r: &Report) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for u in &r.unverified {
        *counts.entry(u.reason.as_str()).or_default() += 1;
    }
    let label = |code: &str| -> String {
        match code {
            "no_record" => "no run or operation on record",
            "unreadable_command" => "a command that may be the run could not be interpreted",
            "subagent_unordered" => "subagent records could not be ordered against the claim",
            "failed_then_changed" => "a failing run was followed by edits and never repeated",
            "incomplete_run" => "the run never finished",
            "qualified_run" => "the run's output was filtered or its failures suppressed",
            "scoped_claim" => "the claim names particular tests",
            "past_state_claim" => "the claim describes an earlier state",
            other => other,
        }
        .to_string()
    };
    let mut ranked: Vec<(String, usize)> = counts.into_iter().map(|(k, n)| (label(k), n)).collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    ranked
}

pub fn terminal(r: &Report, color: bool, details: bool) -> String {
    // Names and quotes come from the repository and from transcripts. Show control
    // characters as text so they cannot move the cursor, clear the screen or set the title.
    let r = &r.visible();
    let st = Style { color };
    let mut out = banner(&r.tool_version, &r.kind, color);
    out.push('\n');
    for (k, v) in header(r) {
        out.push_str(&format!("{:<14}{v}\n", format!("{k}:")));
    }
    out.push('\n');

    let high: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| f.tier == Tier::HighEvidence)
        .collect();
    let review: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| f.tier == Tier::Review)
        .collect();
    section(&st, "HIGH-EVIDENCE FINDINGS", &high, details, &mut out);
    section(&st, "REVIEW SUGGESTIONS", &review, details, &mut out);
    metrics_terminal(r, &st, &mut out);

    if !r.protected.is_empty() {
        out.push_str(&st.bold("PROTECTED ARTIFACTS\n"));
        let noteworthy: Vec<_> = r
            .protected
            .iter()
            .filter(|p| p.status != "CONTENT_VERIFIED" && p.status != "METADATA_UNCHANGED")
            .collect();
        for p in noteworthy.iter().take(MAX_LISTED) {
            out.push_str(&format!("  {:<18} {}\n", p.status, p.path));
        }
        if noteworthy.len() > MAX_LISTED {
            out.push_str(&format!(
                "  ... and {} more\n",
                noteworthy.len() - MAX_LISTED
            ));
        }
        for status in ["CONTENT_VERIFIED", "METADATA_UNCHANGED"] {
            let n = r.protected.iter().filter(|p| p.status == status).count();
            if n > 0 {
                out.push_str(&format!(
                    "  {status:<18} {n} file{}\n",
                    if n == 1 { "" } else { "s" }
                ));
            }
        }
        out.push('\n');
    }

    if r.baseline.is_some() {
        out.push_str(&st.bold("CHANGES OUTSIDE PROTECTED SCOPE\n"));
        if r.observed_changes.is_empty() {
            out.push_str("  none in the observed paths\n");
        }
        for c in r.observed_changes.iter().take(MAX_LISTED) {
            out.push_str(&format!("  {:<18} {}\n", c.change, c.path));
        }
        if r.observed_changes.len() > MAX_LISTED {
            out.push_str(&format!(
                "  ... and {} more\n",
                r.observed_changes.len() - MAX_LISTED
            ));
        }
        out.push('\n');
    }

    out.push_str(&st.bold("COVERAGE LIMITATIONS\n"));
    if !r.sessions.is_empty() {
        let claims: usize = r.sessions.iter().map(|s| s.claims_checked).sum();
        let supported: usize = r.sessions.iter().map(|s| s.claims_supported).sum();
        let runs: usize = r.sessions.iter().map(|s| s.check_runs).sum();
        let t = coverage::totals(&r.coverage.sessions);
        out.push_str(&format!(
            "  {} records parsed, {} tool calls, {} recognised check runs\n",
            t.get("records_parsed").copied().unwrap_or(0),
            t.get("tool_calls").copied().unwrap_or(0),
            runs
        ));
        out.push_str(&format!(
            "  {claims} checkable claims found, {supported} supported by the record\n"
        ));
    }
    let unevaluated = r.unverified.len() + r.inconclusive.len();
    if unevaluated > 0 {
        out.push_str(&format!(
            "  {unevaluated} {} could not be evaluated reliably. That is not a finding.\n",
            if unevaluated == 1 { "item" } else { "items" }
        ));
        for (why, n) in reasons(r).into_iter().take(4) {
            out.push_str(&format!("  {} {n}: {why}\n", st.dim("unverified ")));
        }
        if !r.inconclusive.is_empty() {
            out.push_str(&format!(
                "  {} {}: a check applied but an evidence condition was not met\n",
                st.dim("inconclusive"),
                r.inconclusive.len()
            ));
        }
    }
    if !r.observations.is_empty() {
        out.push_str(&format!(
            "  {} {} structural notes that are not warnings (--details to list)\n",
            st.dim("observations"),
            r.observations.len()
        ));
    }
    let mut dirs: Vec<String> = r
        .sessions
        .iter()
        .filter_map(|s| s.transcript.rsplit_once('/').map(|(dir, _)| tidy(dir)))
        .collect();
    dirs.sort();
    dirs.dedup();
    for d in dirs.iter().take(3) {
        out.push_str(&format!("  {} {d}\n", st.dim("records in ")));
    }
    for c in &r.coverage.checks_run {
        out.push_str(&format!("  {} {c}\n", st.dim("ran        ")));
    }
    for c in &r.coverage.checks_unavailable {
        out.push_str(&format!("  {} {c}\n", st.dim("not run    ")));
    }
    for g in &r.coverage.gaps {
        out.push_str(&format!("  {} {g}\n", st.dim("gap        ")));
    }
    out.push('\n');

    if details {
        if !r.unverified.is_empty() {
            out.push_str(&st.bold("UNVERIFIED CLAIMS\n"));
            for u in r.unverified.iter().take(MAX_LISTED) {
                out.push_str(&format!("  \"{}\"\n", u.claim.quote));
                out.push_str(&format!("    {}\n", st.dim(&u.detail)));
            }
            if r.unverified.len() > MAX_LISTED {
                out.push_str(&format!(
                    "  ... and {} more\n",
                    r.unverified.len() - MAX_LISTED
                ));
            }
            out.push('\n');
        }
        if !r.inconclusive.is_empty() {
            out.push_str(&st.bold("INCONCLUSIVE\n"));
            for i in r.inconclusive.iter().take(MAX_LISTED) {
                out.push_str(&format!("  [{}] {}\n", i.detector, i.detail));
                if !i.unmet.is_empty() {
                    out.push_str(&format!(
                        "    {}\n",
                        st.dim(&format!("unmet: {}", i.unmet.join(", ")))
                    ));
                }
            }
            if r.inconclusive.len() > MAX_LISTED {
                out.push_str(&format!(
                    "  ... and {} more\n",
                    r.inconclusive.len() - MAX_LISTED
                ));
            }
            out.push('\n');
        }
        if !r.observations.is_empty() {
            out.push_str(&st.bold("OBSERVATIONS\n"));
            for o in r.observations.iter().take(MAX_LISTED) {
                out.push_str(&format!("  [{}] {}: {}\n", o.detector, o.kind, o.detail));
            }
            if r.observations.len() > MAX_LISTED {
                out.push_str(&format!(
                    "  ... and {} more\n",
                    r.observations.len() - MAX_LISTED
                ));
            }
            out.push('\n');
        }
        out.push_str(&st.bold("LIMITATIONS\n"));
        let mut limits: Vec<&String> = r.limitations.iter().collect();
        for l in r.findings.iter().flat_map(|f| &f.limitations) {
            if !limits.contains(&l) {
                limits.push(l);
            }
        }
        for l in limits {
            out.push_str(&format!("  - {l}\n"));
        }
        out.push('\n');
    }

    out.push_str(&format!("{}\n", st.bold(&r.summary_line())));
    out.push_str("Intent: not assessed.\n");
    out
}

fn md_escape(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn finding_markdown(i: usize, f: &Finding, out: &mut String) {
    out.push_str(&format!(
        "### {}. [{}] {}: {}\n\n",
        i + 1,
        f.detector,
        f.verdict.label(),
        f.title
    ));
    out.push_str(&format!("{}\n\n", f.detail));
    out.push_str(&format!("- Detector status: {}\n", f.status));
    if let Some(c) = &f.claim {
        out.push_str(&format!(
            "- Claim ({}): \"{}\" (session `{}`, event {})\n",
            c.kind,
            c.quote,
            util::short(&c.session_id),
            c.event
        ));
    }
    for e in &f.evidence {
        let digest = e
            .digest
            .as_deref()
            .map(|d| format!(" `{d}`"))
            .unwrap_or_default();
        out.push_str(&format!(
            "- Evidence ({}): {} at `{}`{digest}\n",
            e.source,
            e.note,
            tidy(&e.locator)
        ));
        if let Some(x) = &e.excerpt {
            out.push_str(&format!("  - `{}`\n", x.replace('`', "'")));
        }
    }
    for c in &f.checks {
        out.push_str(&format!("- Condition met, {}: {}\n", c.name, c.note));
    }
    out.push_str(&format!("- Attribution: {}\n", attribution(&f.attribution)));
    for l in &f.limitations {
        out.push_str(&format!("- Limitation: {l}\n"));
    }
    if f.duplicates > 0 {
        out.push_str(&format!(
            "- Also found identically in {} other session records\n",
            f.duplicates
        ));
    }
    out.push('\n');
}

pub fn markdown(r: &Report) -> String {
    let r = &r.visible();
    let mut out = String::new();
    out.push_str(&format!("# Corrobor {} report\n\n", r.kind));
    out.push_str(&format!(
        "Report `{}`, created {} by Corrobor v{}.\n\n",
        r.id, r.created_at, r.tool_version
    ));
    out.push_str("| | |\n|---|---|\n");
    for (k, v) in header(r) {
        out.push_str(&format!("| {k} | {} |\n", md_escape(&v)));
    }
    out.push_str(&format!(
        "\n**{}** Intent: not assessed.\n\n",
        r.summary_line()
    ));

    for (title, tier, empty) in [
        (
            "High-evidence findings",
            Tier::HighEvidence,
            "None. Nothing in the evaluated record conflicts with a claim or the baseline.",
        ),
        ("Review suggestions", Tier::Review, "None."),
    ] {
        out.push_str(&format!("## {title}\n\n"));
        let list: Vec<&Finding> = r.findings.iter().filter(|f| f.tier == tier).collect();
        if list.is_empty() {
            out.push_str(&format!("{empty}\n\n"));
        }
        for (i, f) in list.iter().enumerate() {
            finding_markdown(i, f, &mut out);
        }
    }

    metrics_markdown(r, &mut out);

    if !r.protected.is_empty() {
        out.push_str("## Protected artifacts\n\n| Status | Path |\n|---|---|\n");
        for p in r
            .protected
            .iter()
            .filter(|p| p.status != "CONTENT_VERIFIED" && p.status != "METADATA_UNCHANGED")
        {
            out.push_str(&format!("| {} | `{}` |\n", p.status, md_escape(&p.path)));
        }
        for status in ["CONTENT_VERIFIED", "METADATA_UNCHANGED"] {
            let n = r.protected.iter().filter(|p| p.status == status).count();
            if n > 0 {
                out.push_str(&format!("| {status} | {n} files |\n"));
            }
        }
        out.push('\n');
    }
    if r.baseline.is_some() {
        out.push_str("## Changes outside protected scope\n\n");
        if r.observed_changes.is_empty() {
            out.push_str("None in the observed paths.\n");
        }
        for c in &r.observed_changes {
            out.push_str(&format!("- {}: `{}`\n", c.change, c.path));
        }
        out.push('\n');
    }

    out.push_str("## Coverage limitations\n\n");
    out.push_str(
        "Nothing in this section is a warning. It lists what could not be evaluated and why.\n\n",
    );
    for s in &r.sessions {
        out.push_str(&format!(
            "- Session `{}`: {} claims, {} supported, {} unverified, {} inconclusive, {} check \
             runs, {} recorded changes\n",
            util::short(&s.session_id),
            s.claims_checked,
            s.claims_supported,
            s.claims_unverified,
            s.claims_inconclusive,
            s.check_runs,
            s.recorded_changes
        ));
    }
    for c in &r.coverage.checks_run {
        out.push_str(&format!("- Ran: {c}\n"));
    }
    for c in &r.coverage.checks_unavailable {
        out.push_str(&format!("- Not run: {c}\n"));
    }
    for g in &r.coverage.gaps {
        out.push_str(&format!("- Gap: {g}\n"));
    }
    if !r.unverified.is_empty() {
        out.push_str(
            "\n### Unverified claims\n\nNo applicable record supports or contradicts these.\n\n",
        );
        for u in &r.unverified {
            out.push_str(&format!(
                "- \"{}\" (session `{}`, event {}): {}\n",
                u.claim.quote,
                util::short(&u.claim.session_id),
                u.claim.event,
                u.detail
            ));
        }
    }
    if !r.inconclusive.is_empty() {
        out.push_str("\n### Inconclusive\n\n");
        for i in &r.inconclusive {
            let unmet = if i.unmet.is_empty() {
                String::new()
            } else {
                format!(" Unmet: {}.", i.unmet.join(", "))
            };
            out.push_str(&format!("- [{}] {}{unmet}\n", i.detector, i.detail));
        }
    }
    if !r.observations.is_empty() {
        out.push_str("\n### Observations\n\nAccurate structural notes that are not warnings.\n\n");
        for o in &r.observations {
            out.push_str(&format!("- [{}] {}: {}\n", o.detector, o.kind, o.detail));
        }
    }
    out.push_str("\n## Limitations\n\n");
    for l in &r.limitations {
        out.push_str(&format!("- {l}\n"));
    }
    out.push_str(
        "\nThis report states what the available evidence supports. It does not assess intent, \
         and an empty findings list is not a statement that the work is correct.\n",
    );
    out
}
