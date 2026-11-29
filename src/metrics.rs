//! Declared metrics: a number the user says matters, measured at two moments and compared.
//!
//! Corrobor cannot judge the quality of work. It can run a command the user declared in
//! `corrobor.toml`, read one number from its output with a pattern the user wrote, store the
//! reading next to a fingerprint of the sources, and later say whether the number moved by
//! more than the tolerance the user chose. It does not say why it moved and it does not judge
//! intent. A command that fails, or that prints nothing the pattern can read, is stored as a
//! failed measurement and is never turned into a value.
//!
//! Only `corrobor metric run` executes anything, and only the command the contract declares
//! for the metrics the user named on the command line. `audit`, `check` and `metric compare`
//! only read stored records.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::contract::Loaded;
use crate::report::{Attribution, EvidenceRef, Finding, GateCheck, Report, Tier, Verdict};
use crate::verify_run;
use crate::{git, store, util};

pub const SCHEMA: &str = "corrobor.metric/v1";
pub const DETECTOR: &str = "C006";
const MAX_REPEAT: usize = 100;
const MAX_LABEL: usize = 80;

// ---------------------------------------------------------------------------------------
// Contract
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Lower,
    Higher,
}

impl Direction {
    pub fn word(self) -> &'static str {
        match self {
            Direction::Lower => "lower",
            Direction::Higher => "higher",
        }
    }
}

/// How the contract writes a tolerance: a number is absolute, a string such as `"2%"` is
/// relative to the earlier value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ToleranceSpec {
    Number(f64),
    Text(String),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Tolerance {
    Absolute(f64),
    /// A percentage of the earlier value's magnitude.
    Relative(f64),
}

impl ToleranceSpec {
    pub fn parse(&self) -> std::result::Result<Tolerance, String> {
        let check = |v: f64| -> std::result::Result<f64, String> {
            if !v.is_finite() {
                Err("the tolerance must be a finite number".into())
            } else if v < 0.0 {
                Err(format!("the tolerance must not be negative (got {v})"))
            } else {
                Ok(v)
            }
        };
        match self {
            ToleranceSpec::Number(v) => check(*v).map(Tolerance::Absolute),
            ToleranceSpec::Text(s) => {
                let Some(num) = s.trim().strip_suffix('%') else {
                    return Err(format!(
                        "the tolerance \"{s}\" is a string without a trailing %; write a number \
                         for an absolute tolerance or a string such as \"2%\" for a relative one"
                    ));
                };
                let v: f64 = num
                    .trim()
                    .parse()
                    .map_err(|_| format!("the tolerance \"{s}\" is not a percentage"))?;
                check(v).map(Tolerance::Relative)
            }
        }
    }

    /// The tolerance as the user wrote it.
    pub fn text(&self) -> String {
        match self {
            ToleranceSpec::Number(v) => fmt_num(*v),
            ToleranceSpec::Text(s) => s.trim().to_string(),
        }
    }
}

/// One `[[metrics]]` entry of `corrobor.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metric {
    pub name: String,
    pub command: Vec<String>,
    pub pattern: String,
    pub direction: Direction,
    pub tolerance: ToleranceSpec,
}

impl Metric {
    pub fn regex(&self) -> Result<Regex> {
        Regex::new(&self.pattern).with_context(|| format!("metric `{}`: bad pattern", self.name))
    }
}

/// Strict checks for the declared metrics. Errors name the metric and the problem.
pub fn validate(metrics: &[Metric]) -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for m in metrics {
        let n = &m.name;
        if n.is_empty()
            || !n
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            bail!(
                "metric name `{n}` is not valid: use letters, digits, `_`, `-` and `.` only, \
                 and not an empty name"
            );
        }
        if !seen.insert(n.clone()) {
            bail!("metric `{n}` is declared twice");
        }
        if m.command.first().is_none_or(|p| p.trim().is_empty()) {
            bail!(
                "metric `{n}`: `command` must be a list with the program first, such as [\"python3\", \"evaluate.py\"]"
            );
        }
        let re = Regex::new(&m.pattern).with_context(|| {
            format!("metric `{n}`: `pattern` is not a valid regular expression")
        })?;
        if re.captures_len() < 2 {
            bail!(
                "metric `{n}`: `pattern` has no capture group; put the number in parentheses, \
                 for example \"val_loss=([0-9.eE+-]+)\""
            );
        }
        m.tolerance
            .parse()
            .map_err(|e| anyhow::anyhow!("metric `{n}`: {e}"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Number extraction
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct Extracted {
    pub value: f64,
    /// How many times the pattern matched in the stream that was read.
    pub matches: usize,
    /// The line holding the match that was read.
    pub line: String,
    pub stream: &'static str,
}

/// Read the number the pattern's first capture group names. The last match in standard
/// output is used (a training loop prints many lines; the final one is the result); when
/// standard output has no match, standard error is searched the same way. A match that is not
/// a finite number is an error: Corrobor does not skip to an earlier match it was not asked
/// to trust.
pub fn extract(re: &Regex, stdout: &str, stderr: &str) -> std::result::Result<Extracted, String> {
    for (stream, text) in [("stdout", stdout), ("stderr", stderr)] {
        let mut count = 0;
        let mut last = None;
        for caps in re.captures_iter(text) {
            let Some(m) = caps.get(1) else { continue };
            count += 1;
            let whole = caps.get(0).map(|w| w.start()).unwrap_or(m.start());
            last = Some((m.as_str().to_string(), whole));
        }
        let Some((raw, at)) = last else { continue };
        let value: f64 = raw.trim().parse().map_err(|_| {
            format!("the pattern matched `{raw}` in {stream}, which is not a number")
        })?;
        if !value.is_finite() {
            return Err(format!(
                "the pattern matched `{raw}` in {stream}, which is not a finite number"
            ));
        }
        let start = text[..at].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let end = text[at..].find('\n').map(|i| at + i).unwrap_or(text.len());
        return Ok(Extracted {
            value,
            matches: count,
            line: util::truncate(text[start..end].trim(), 200),
            stream,
        });
    }
    Err("the pattern matched nothing in the command's output".into())
}

/// Mean and sample standard deviation (`None` for fewer than two values).
pub fn mean_sd(values: &[f64]) -> Option<(f64, Option<f64>)> {
    if values.is_empty() {
        return None;
    }
    let n = values.len() as f64;
    let mean = values.iter().sum::<f64>() / n;
    let sd = (values.len() > 1)
        .then(|| (values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1.0)).sqrt());
    Some((mean, sd))
}

// ---------------------------------------------------------------------------------------
// Stored measurements
// ---------------------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Measurement {
    pub schema: String,
    pub id: String,
    pub metric: String,
    #[serde(default)]
    pub label: Option<String>,
    pub root: String,
    pub project_id: String,
    pub command: Vec<String>,
    pub pattern: String,
    pub direction: Direction,
    /// The tolerance as declared when this was measured, such as `0.01` or `2%`.
    pub tolerance: String,
    pub cwd: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    /// Exit code of the last run, `None` when it never started or was killed by a signal.
    pub exit_code: Option<i32>,
    /// `ok` or `failed`. A failed measurement has no value.
    pub status: String,
    #[serde(default)]
    pub failure: Option<String>,
    /// How many runs were requested (`--repeat`).
    pub runs: usize,
    /// Every value read, one per successful run.
    #[serde(default)]
    pub values: Vec<f64>,
    /// The value (the mean when there were repeats). `None` when the measurement failed.
    #[serde(default)]
    pub value: Option<f64>,
    /// Sample standard deviation across repeats.
    #[serde(default)]
    pub stddev: Option<f64>,
    #[serde(default)]
    pub evidence_line: Option<String>,
    #[serde(default)]
    pub git_head: Option<String>,
    pub sources_before: String,
    pub sources_after: String,
    pub sources_changed_during_run: bool,
    /// Digest of `corrobor.toml` when the measurement was taken.
    #[serde(default)]
    pub contract_digest: Option<String>,
}

impl Measurement {
    pub fn ok(&self) -> bool {
        self.status == "ok" && self.value.is_some()
    }
}

fn dir_for(data_dir: &Path, project: &str) -> std::path::PathBuf {
    data_dir.join("metrics").join(project)
}

/// Every stored measurement for a project, oldest first.
pub fn load_all(data_dir: &Path, project: &str) -> Result<Vec<Measurement>> {
    let base = dir_for(data_dir, project);
    let mut out = Vec::new();
    for id in store::list_dirs(&base)? {
        let path = base.join(&id).join("record.json");
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        if let Ok(m) = serde_json::from_str::<Measurement>(&raw) {
            out.push(m);
        }
    }
    out.sort_by(|a, b| {
        util::time_key(&a.id)
            .cmp(&util::time_key(&b.id))
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(out)
}

fn save(
    data_dir: &Path,
    m: &Measurement,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<std::path::PathBuf> {
    let dir = dir_for(data_dir, &m.project_id).join(&m.id);
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    std::fs::write(dir.join("record.json"), serde_json::to_string_pretty(m)?)?;
    std::fs::write(dir.join("stdout.txt"), stdout)?;
    std::fs::write(dir.join("stderr.txt"), stderr)?;
    Ok(dir)
}

// ---------------------------------------------------------------------------------------
// Running
// ---------------------------------------------------------------------------------------

pub struct RunOptions {
    pub names: Vec<String>,
    pub label: Option<String>,
    pub repeat: usize,
}

struct Captured {
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Run one declared command exactly as written, with no shell, in the repository root. Output
/// is captured, not echoed.
fn run_command(root: &Path, command: &[String]) -> std::result::Result<Captured, String> {
    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not start `{}`: {e}", command[0]))?;
    let out = child.stdout.take().ok_or("could not capture stdout")?;
    let err = child.stderr.take().ok_or("could not capture stderr")?;
    let stop = Arc::new(AtomicBool::new(false));
    let t_out = verify_run::spawn_tee(out, std::io::sink(), &stop);
    let t_err = verify_run::spawn_tee(err, std::io::sink(), &stop);
    let status = child
        .wait()
        .map_err(|e| format!("could not wait for the command: {e}"))?;
    verify_run::settle([&t_out, &t_err], &stop);
    let (stdout, _) = t_out.take();
    let (stderr, _) = t_err.take();
    Ok(Captured {
        exit_code: status.code(),
        stdout,
        stderr,
    })
}

fn valid_label(label: &str) -> Result<()> {
    if label.trim().is_empty()
        || label.chars().count() > MAX_LABEL
        || label.chars().any(char::is_control)
    {
        bail!("a label must be 1 to {MAX_LABEL} characters with no control characters");
    }
    Ok(())
}

/// Measure one metric: run its command `repeat` times and store the outcome.
pub fn measure(
    root: &Path,
    loaded: &Loaded,
    metric: &Metric,
    label: Option<&str>,
    repeat: usize,
    data_dir: &Path,
) -> Result<Measurement> {
    let re = metric.regex()?;
    let before = verify_run::fingerprint(root)?;
    let started_at = util::now_rfc3339();
    let clock = Instant::now();

    let mut values = Vec::new();
    let mut failure = None;
    let mut exit_code = None;
    let mut evidence = None;
    let (mut all_out, mut all_err) = (Vec::new(), Vec::new());
    for i in 1..=repeat {
        let cap = match run_command(root, &metric.command) {
            Ok(c) => c,
            Err(e) => {
                failure = Some(e);
                exit_code = None;
                break;
            }
        };
        exit_code = cap.exit_code;
        let (so, se) = (
            String::from_utf8_lossy(&cap.stdout).into_owned(),
            String::from_utf8_lossy(&cap.stderr).into_owned(),
        );
        if repeat > 1 {
            all_out.extend_from_slice(format!("--- run {i} ---\n").as_bytes());
            all_err.extend_from_slice(format!("--- run {i} ---\n").as_bytes());
        }
        all_out.extend_from_slice(&cap.stdout);
        all_err.extend_from_slice(&cap.stderr);
        if cap.exit_code != Some(0) {
            failure = Some(match cap.exit_code {
                Some(c) => format!("the command exited with code {c} (run {i} of {repeat})"),
                None => format!("the command was killed by a signal (run {i} of {repeat})"),
            });
            break;
        }
        match extract(&re, &so, &se) {
            Ok(x) => {
                values.push(x.value);
                evidence = Some(format!(
                    "{} ({}, {} match(es))",
                    x.line, x.stream, x.matches
                ));
            }
            Err(e) => {
                failure = Some(format!("{e} (run {i} of {repeat})"));
                break;
            }
        }
    }
    let after = verify_run::fingerprint(root)?;
    let finished_at = util::now_rfc3339();

    let changed = before.digest != after.digest;
    let ok = failure.is_none() && values.len() == repeat;
    let stats = if ok { mean_sd(&values) } else { None };
    let project_id = store::project_id(root);
    let m = Measurement {
        schema: SCHEMA.into(),
        id: util::new_id("metric"),
        metric: metric.name.clone(),
        label: label.map(str::to_string),
        root: root.to_string_lossy().into_owned(),
        project_id,
        command: metric.command.clone(),
        pattern: metric.pattern.clone(),
        direction: metric.direction,
        tolerance: metric.tolerance.text(),
        cwd: root.to_string_lossy().into_owned(),
        started_at,
        finished_at,
        duration_ms: clock.elapsed().as_millis() as u64,
        exit_code,
        status: if ok { "ok" } else { "failed" }.into(),
        failure: if ok { None } else { failure },
        runs: repeat,
        values: if ok { values } else { Vec::new() },
        value: stats.map(|s| s.0),
        stddev: stats.and_then(|s| s.1),
        evidence_line: if ok { evidence } else { None },
        git_head: git::head(root),
        sources_before: before.digest,
        sources_after: after.digest.clone(),
        sources_changed_during_run: changed,
        contract_digest: Some(loaded.digest.clone()),
    };
    save(data_dir, &m, &all_out, &all_err)?;
    Ok(m)
}

/// `corrobor metric run`: measure the named metrics (all when none are named) and print what
/// was run and what was read. Returns 0, or 3 when any measurement failed.
pub fn run(root: &Path, opts: &RunOptions, data_dir: &Path) -> Result<i32> {
    if opts.repeat == 0 || opts.repeat > MAX_REPEAT {
        bail!("--repeat must be between 1 and {MAX_REPEAT}");
    }
    if let Some(l) = &opts.label {
        valid_label(l)?;
    }
    let root = root
        .canonicalize()
        .with_context(|| format!("reading {}", root.display()))?;
    let loaded = Loaded::discover(&root)?.ok_or_else(|| {
        anyhow::anyhow!("no {} in {}", crate::contract::FILE_NAME, root.display())
    })?;
    let declared = &loaded.contract.metrics;
    if declared.is_empty() {
        bail!(
            "{} declares no metrics; add a [[metrics]] entry",
            crate::contract::FILE_NAME
        );
    }
    let mut chosen: Vec<&Metric> = Vec::new();
    if opts.names.is_empty() {
        chosen.extend(declared.iter());
    } else {
        for n in &opts.names {
            let Some(m) = declared.iter().find(|m| &m.name == n) else {
                bail!(
                    "no metric named `{n}` in {} (declared: {})",
                    crate::contract::FILE_NAME,
                    declared
                        .iter()
                        .map(|m| m.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            };
            if !chosen.iter().any(|c| c.name == m.name) {
                chosen.push(m);
            }
        }
    }
    let mut out = std::io::stdout().lock();
    let mut failed = 0;
    for m in chosen {
        let cmd = util::shell_join(&m.command);
        let _ = writeln!(
            out,
            "metric {}: running `{cmd}` in {} ({} run{})",
            m.name,
            root.display(),
            opts.repeat,
            if opts.repeat == 1 { "" } else { "s" }
        );
        let _ = out.flush();
        let rec = measure(
            &root,
            &loaded,
            m,
            opts.label.as_deref(),
            opts.repeat,
            data_dir,
        )?;
        let _ = writeln!(out, "  record   {}", rec.id);
        if let Some(l) = &rec.label {
            let _ = writeln!(out, "  label    {l}");
        }
        match rec.value {
            Some(v) if rec.ok() => {
                if rec.runs > 1 {
                    let vals: Vec<String> = rec.values.iter().map(|v| fmt_num(*v)).collect();
                    let _ = writeln!(
                        out,
                        "  read     {} (mean of {} runs: {}; standard deviation {})",
                        fmt_num(v),
                        rec.runs,
                        vals.join(", "),
                        rec.stddev.map(fmt_num).unwrap_or_else(|| "n/a".into())
                    );
                } else {
                    let _ = writeln!(out, "  read     {}", fmt_num(v));
                }
                if let Some(l) = &rec.evidence_line {
                    let _ = writeln!(out, "  from     {}", util::visible(l));
                }
            }
            _ => {
                failed += 1;
                let _ = writeln!(
                    out,
                    "  FAILED   no value recorded: {}",
                    util::visible(rec.failure.as_deref().unwrap_or("unknown failure"))
                );
            }
        }
        let _ = writeln!(
            out,
            "  exit     {}",
            rec.exit_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "none".into())
        );
        if rec.sources_changed_during_run {
            let _ = writeln!(
                out,
                "  warning  source files changed while the command ran, so this reading does not \
                 describe a fixed tree"
            );
        }
    }
    if failed > 0 {
        let _ = writeln!(
            out,
            "\n{failed} measurement(s) failed and were recorded as failed, not as values."
        );
        return Ok(3);
    }
    Ok(0)
}

/// `corrobor metric list`.
pub fn list(root: &Path, data_dir: &Path, json: bool) -> Result<()> {
    let all = load_all(data_dir, &store::project_id(root))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&all)?);
        return Ok(());
    }
    if all.is_empty() {
        println!(
            "No measurements for {}. Run `corrobor metric run`.",
            root.display()
        );
        return Ok(());
    }
    for m in &all {
        let reading = match m.value {
            Some(v) if m.ok() => {
                if m.runs > 1 {
                    format!(
                        "{} (mean of {}, sd {})",
                        fmt_num(v),
                        m.runs,
                        m.stddev.map(fmt_num).unwrap_or_else(|| "n/a".into())
                    )
                } else {
                    fmt_num(v)
                }
            }
            _ => format!(
                "FAILED ({})",
                util::visible(m.failure.as_deref().unwrap_or("unknown"))
            ),
        };
        println!(
            "{}  {}  {:<16} {}  label {}  head {}  sources {}",
            m.id,
            m.finished_at,
            util::visible(&m.metric),
            reading,
            m.label
                .as_deref()
                .map(util::visible)
                .unwrap_or_else(|| "-".into()),
            m.git_head.as_deref().map(util::short).unwrap_or("-"),
            util::short(&m.sources_after)
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Comparison
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Unchanged,
    Improved,
    Regressed,
    NotComparable,
}

impl Outcome {
    pub fn label(self) -> &'static str {
        match self {
            Outcome::Unchanged => "unchanged",
            Outcome::Improved => "improved",
            Outcome::Regressed => "regressed",
            Outcome::NotComparable => "not comparable",
        }
    }
}

/// One side of a comparison, as stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Side {
    pub id: String,
    pub label: Option<String>,
    pub root: String,
    pub value: Option<f64>,
    pub stddev: Option<f64>,
    pub runs: usize,
    pub command: String,
    pub finished_at: String,
    pub git_head: Option<String>,
    pub sources: String,
    pub status: String,
}

impl Side {
    fn of(m: &Measurement) -> Side {
        Side {
            id: m.id.clone(),
            label: m.label.clone(),
            root: m.root.clone(),
            value: m.value.filter(|_| m.ok()),
            stddev: m.stddev,
            runs: m.runs,
            command: util::shell_join(&m.command),
            finished_at: m.finished_at.clone(),
            git_head: m.git_head.clone(),
            sources: m.sources_after.clone(),
            status: m.status.clone(),
        }
    }
}

/// The result for one metric.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricRow {
    pub metric: String,
    /// `lower` or `higher`: which direction is better.
    pub direction: String,
    /// The tolerance as declared when the earlier measurement was taken.
    pub tolerance: String,
    pub before: Option<Side>,
    pub after: Option<Side>,
    pub change: Option<f64>,
    /// The size a change had to exceed to count: the tolerance, or twice the larger standard
    /// deviation when that is bigger.
    pub threshold: Option<f64>,
    /// True when repeats were involved, so the threshold rule used the standard deviations.
    pub repeat_rule: bool,
    pub outcome: Outcome,
    pub reason: Option<String>,
    #[serde(default)]
    pub notes: Vec<String>,
}

fn exceeds(change: f64, threshold: f64, scale: f64) -> bool {
    // Decimal values such as 0.52 - 0.51 are not exact in binary; treat a difference of one
    // part in 10^12 as equal so a change of exactly the tolerance is not a regression.
    change.abs() - threshold > 1e-12 * scale.max(threshold).max(1e-300)
}

fn tolerance_of(text: &str) -> std::result::Result<Tolerance, String> {
    let spec = match text.trim().strip_suffix('%') {
        Some(_) => ToleranceSpec::Text(text.to_string()),
        None => ToleranceSpec::Number(
            text.trim()
                .parse()
                .map_err(|_| format!("`{text}` is neither a number nor a percentage"))?,
        ),
    };
    spec.parse()
}

/// Compare two measurements of the same declared metric.
pub fn compare(before: &Measurement, after: &Measurement) -> MetricRow {
    let mut row = MetricRow {
        metric: before.metric.clone(),
        direction: before.direction.word().into(),
        tolerance: before.tolerance.clone(),
        before: Some(Side::of(before)),
        after: Some(Side::of(after)),
        change: None,
        threshold: None,
        repeat_rule: false,
        outcome: Outcome::NotComparable,
        reason: None,
        notes: Vec::new(),
    };
    for (which, m) in [("earlier", before), ("later", after)] {
        if !m.ok() {
            row.reason = Some(format!(
                "the {which} measurement failed ({}), so it holds no value",
                m.failure.as_deref().unwrap_or("no reason recorded")
            ));
            return row;
        }
    }
    if before.command != after.command {
        row.reason = Some(format!(
            "the commands differ (`{}` against `{}`)",
            util::shell_join(&before.command),
            util::shell_join(&after.command)
        ));
        return row;
    }
    if before.pattern != after.pattern {
        row.reason = Some(format!(
            "the pattern that reads the number changed (`{}` against `{}`)",
            before.pattern, after.pattern
        ));
        return row;
    }
    if before.direction != after.direction {
        row.reason = Some("the declared direction (which way is better) changed".into());
        return row;
    }
    let spec = match tolerance_of(&before.tolerance) {
        Ok(t) => t,
        Err(e) => {
            row.reason = Some(format!("the stored tolerance cannot be read: {e}"));
            return row;
        }
    };
    if before.tolerance != after.tolerance {
        row.notes.push(format!(
            "the declared tolerance changed ({} then {}); the earlier one was used",
            before.tolerance, after.tolerance
        ));
    }
    if before.sources_changed_during_run || after.sources_changed_during_run {
        row.notes.push(
            "source files changed while a measurement ran, so it may not describe a fixed tree"
                .into(),
        );
    }
    let (b, a) = (before.value.unwrap_or(0.0), after.value.unwrap_or(0.0));
    let tol = match spec {
        Tolerance::Absolute(v) => v,
        Tolerance::Relative(p) => p / 100.0 * b.abs(),
    };
    let mut threshold = tol;
    if before.stddev.is_some() || after.stddev.is_some() {
        let sd = before
            .stddev
            .unwrap_or(0.0)
            .max(after.stddev.unwrap_or(0.0));
        row.repeat_rule = true;
        threshold = threshold.max(2.0 * sd);
    }
    let change = a - b;
    row.change = Some(change);
    row.threshold = Some(threshold);
    row.outcome = if !exceeds(change, threshold, b.abs().max(a.abs())) {
        Outcome::Unchanged
    } else {
        let worse = match before.direction {
            Direction::Lower => change > 0.0,
            Direction::Higher => change < 0.0,
        };
        if worse {
            Outcome::Regressed
        } else {
            Outcome::Improved
        }
    };
    row
}

fn missing_row(metric: &str, side: &str, other: &Measurement) -> MetricRow {
    let mut row = MetricRow {
        metric: metric.into(),
        direction: other.direction.word().into(),
        tolerance: other.tolerance.clone(),
        before: None,
        after: None,
        change: None,
        threshold: None,
        repeat_rule: false,
        outcome: Outcome::NotComparable,
        reason: Some(format!(
            "there is no {side} measurement of this metric to compare with"
        )),
        notes: Vec::new(),
    };
    if side == "earlier" {
        row.after = Some(Side::of(other));
    } else {
        row.before = Some(Side::of(other));
    }
    row
}

/// A set of measurements chosen by a selector.
struct Picked<'a> {
    items: Vec<&'a Measurement>,
    /// True when the selector named one measurement by id.
    single: bool,
}

fn latest_per_metric<'a>(all: impl Iterator<Item = &'a Measurement>) -> Vec<&'a Measurement> {
    let mut best: std::collections::BTreeMap<&str, &Measurement> = Default::default();
    for m in all {
        let newer = best
            .get(m.metric.as_str())
            .is_none_or(|b| util::time_key(&m.id) >= util::time_key(&b.id));
        if newer {
            best.insert(&m.metric, m);
        }
    }
    best.into_values().collect()
}

/// A label picks the latest measurement of each metric carrying it. Otherwise the selector
/// must be an id or an unambiguous prefix of one, and picks that single measurement.
fn pick<'a>(all: &'a [Measurement], selector: &str) -> Result<Picked<'a>> {
    let labelled: Vec<&Measurement> = all
        .iter()
        .filter(|m| m.label.as_deref() == Some(selector))
        .collect();
    if !labelled.is_empty() {
        return Ok(Picked {
            items: latest_per_metric(labelled.into_iter()),
            single: false,
        });
    }
    if selector.is_empty() {
        bail!("an empty selector matches nothing; give a label or an id");
    }
    let by_id: Vec<&Measurement> = all.iter().filter(|m| m.id.starts_with(selector)).collect();
    match by_id.as_slice() {
        [] => bail!("no measurement has the label or id `{selector}` (see `corrobor metric list`)"),
        [one] => Ok(Picked {
            items: vec![one],
            single: true,
        }),
        many => bail!(
            "`{selector}` matches {} measurements; use a longer id prefix",
            many.len()
        ),
    }
}

/// What to compare.
#[derive(Debug, Default, Clone)]
pub struct CompareOptions {
    pub from: Option<String>,
    pub to: Option<String>,
    pub from_root: Option<std::path::PathBuf>,
    pub to_root: Option<std::path::PathBuf>,
}

/// Rows for two chosen sets, one row per metric either side has.
fn rows_for(from: &[&Measurement], to: &[&Measurement]) -> Vec<MetricRow> {
    let mut names: Vec<&str> = from
        .iter()
        .chain(to.iter())
        .map(|m| m.metric.as_str())
        .collect();
    names.sort();
    names.dedup();
    let mut rows = Vec::new();
    for n in names {
        let f = from.iter().find(|m| m.metric == n);
        let t = to.iter().find(|m| m.metric == n);
        match (f, t) {
            (Some(f), Some(t)) => rows.push(compare(f, t)),
            (Some(f), None) => rows.push(missing_row(n, "later", f)),
            (None, Some(t)) => rows.push(missing_row(n, "earlier", t)),
            (None, None) => {}
        }
    }
    rows
}

/// The rows for the default comparison within one project: the two most recent distinct
/// labels, else the two most recent measurements of each metric.
fn default_rows(all: &[Measurement]) -> Vec<MetricRow> {
    let mut labels: Vec<(&str, String)> = Vec::new();
    for m in all {
        if let Some(l) = m.label.as_deref() {
            let key = util::time_key(&m.id);
            match labels.iter_mut().find(|(n, _)| *n == l) {
                Some(slot) => slot.1 = slot.1.clone().max(key),
                None => labels.push((l, key)),
            }
        }
    }
    labels.sort_by(|a, b| b.1.cmp(&a.1));
    if labels.len() >= 2 {
        let set = |l: &str| latest_per_metric(all.iter().filter(|m| m.label.as_deref() == Some(l)));
        return rows_for(&set(labels[1].0), &set(labels[0].0));
    }
    let mut names: Vec<&str> = all.iter().map(|m| m.metric.as_str()).collect();
    names.sort();
    names.dedup();
    let mut rows = Vec::new();
    for n in names {
        let of: Vec<&Measurement> = all.iter().filter(|m| m.metric == n).collect();
        match of.as_slice() {
            [.., a, b] => rows.push(compare(a, b)),
            [only] => rows.push(missing_row(n, "earlier", only)),
            [] => {}
        }
    }
    rows
}

/// Pair up measurements within one project for explicit selectors.
fn selected_rows(
    all: &[Measurement],
    from: Option<&str>,
    to: Option<&str>,
) -> Result<Vec<MetricRow>> {
    if all.is_empty() {
        bail!("no measurements stored for this repository; run `corrobor metric run`");
    }
    match (from, to) {
        (None, None) => Ok(default_rows(all)),
        (Some(f), None) => {
            let from = pick(all, f)?;
            let mut to = latest_per_metric(all.iter());
            if from.single {
                to.retain(|m| m.metric == from.items[0].metric);
            }
            Ok(rows_for(&from.items, &to))
        }
        (None, Some(t)) => {
            let to = pick(all, t)?;
            // The latest measurement of each metric taken before the chosen one.
            let from: Vec<&Measurement> = to
                .items
                .iter()
                .filter_map(|t| {
                    all.iter()
                        .filter(|m| {
                            m.metric == t.metric && util::time_key(&m.id) < util::time_key(&t.id)
                        })
                        .max_by_key(|m| util::time_key(&m.id))
                })
                .collect();
            Ok(rows_for(&from, &to.items))
        }
        (Some(f), Some(t)) => {
            let (from, to) = (pick(all, f)?, pick(all, t)?);
            let (mut fi, mut ti) = (from.items.clone(), to.items.clone());
            if from.single && to.single && fi[0].metric != ti[0].metric {
                bail!(
                    "`{f}` is a measurement of `{}` and `{t}` of `{}`; they are different metrics",
                    fi[0].metric,
                    ti[0].metric
                );
            }
            if from.single {
                ti.retain(|m| m.metric == fi[0].metric);
            }
            if to.single {
                fi.retain(|m| m.metric == ti[0].metric);
            }
            Ok(rows_for(&fi, &ti))
        }
    }
}

fn root_measurements(
    data_dir: &Path,
    root: &Path,
    selector: Option<&str>,
) -> Result<Vec<Measurement>> {
    let all = load_all(data_dir, &store::project_id(root))?;
    if all.is_empty() {
        bail!(
            "no measurements stored for {}; run `corrobor metric run` there",
            root.display()
        );
    }
    Ok(match selector {
        Some(s) => pick(&all, s)?.items.into_iter().cloned().collect(),
        None => latest_per_metric(all.iter()).into_iter().cloned().collect(),
    })
}

const LIMITATIONS: [&str; 3] = [
    "A declared metric can move for reasons other than the code: data order, random seeds, \
     hardware load, library versions, or a change in what the command measures. Corrobor \
     reports that the number moved; it does not say why.",
    "Corrobor does not judge intent, and a change in a number is not evidence of how the work \
     was done.",
    "The command runs as declared in corrobor.toml, which lives in the repository; read it \
     before trusting a reading if an agent could have edited it.",
];

/// `corrobor metric compare`: build the report. With `from_root` and `to_root` it compares
/// the latest stored measurements of two working copies.
pub fn compare_report(root: &Path, opts: &CompareOptions, data_dir: &Path) -> Result<Report> {
    let mut report = Report::new("metric", root);
    report
        .coverage
        .checks_run
        .push("C006 declared metrics: compared stored measurements. Nothing was run.".into());
    let mut gaps: Vec<String> = Vec::new();
    let rows = match (&opts.from_root, &opts.to_root) {
        (Some(a), Some(b)) => {
            let from = root_measurements(data_dir, a, opts.from.as_deref())?;
            let to = root_measurements(data_dir, b, opts.to.as_deref())?;
            report.root = format!("{} and {}", a.display(), b.display());
            let (f, t): (Vec<&Measurement>, Vec<&Measurement>) =
                (from.iter().collect(), to.iter().collect());
            let digests = |s: &[&Measurement]| {
                s.iter()
                    .map(|m| m.contract_digest.clone())
                    .collect::<std::collections::BTreeSet<_>>()
            };
            if digests(&f) != digests(&t) {
                gaps.push(format!(
                    "The two working copies do not share a contract: corrobor.toml differed \
                     when the measurements were taken ({} and {}).",
                    a.display(),
                    b.display()
                ));
            }
            let head = |s: &[&Measurement]| s.iter().find_map(|m| m.git_head.clone());
            match (head(&f), head(&t)) {
                (Some(x), Some(y)) if x == y => {}
                (Some(x), Some(y)) => match git::merge_base(a, &x, &y) {
                    Some(base) => gaps.push(format!(
                        "The two working copies were measured at different commits ({} and {}); \
                         their common ancestor is {}.",
                        util::short(&x),
                        util::short(&y),
                        util::short(&base)
                    )),
                    None => gaps.push(format!(
                        "The two working copies do not share a starting commit that could be \
                         found ({} and {}).",
                        util::short(&x),
                        util::short(&y)
                    )),
                },
                _ => gaps.push(
                    "The two working copies do not share a starting commit that could be \
                     determined: a git commit was not recorded for one of them."
                        .into(),
                ),
            }
            rows_for(&f, &t)
        }
        (None, None) => {
            let all = load_all(data_dir, &store::project_id(root))?;
            selected_rows(&all, opts.from.as_deref(), opts.to.as_deref())?
        }
        _ => bail!("--from-root and --to-root go together"),
    };
    if rows.is_empty() {
        bail!("nothing to compare; run `corrobor metric run` at least twice");
    }
    for row in &rows {
        match row.outcome {
            Outcome::Regressed => report.findings.push(finding(row)),
            Outcome::NotComparable => {
                report.required_incomplete = true;
                report.coverage.gaps.push(format!(
                    "metric `{}` could not be compared: {}",
                    row.metric,
                    row.reason.as_deref().unwrap_or("no reason recorded")
                ));
            }
            _ => {}
        }
    }
    report.coverage.gaps.extend(gaps);
    report.metrics = rows;
    report.limitations = LIMITATIONS.iter().map(|s| s.to_string()).collect();
    report.finalize();
    Ok(report)
}

fn side_note(label: &str, s: &Side) -> String {
    let value = match (s.value, s.stddev) {
        (Some(v), Some(sd)) => format!(
            "{} (mean of {} runs, sd {})",
            fmt_num(v),
            s.runs,
            fmt_num(sd)
        ),
        (Some(v), None) => fmt_num(v),
        _ => "no value".into(),
    };
    format!(
        "{label}: value {value}; command `{}`; label {}; sources {}; head {}",
        s.command,
        s.label.as_deref().unwrap_or("none"),
        util::short(&s.sources),
        s.git_head.as_deref().map(util::short).unwrap_or("none")
    )
}

fn finding(row: &MetricRow) -> Finding {
    let (b, a) = (row.before.as_ref().unwrap(), row.after.as_ref().unwrap());
    let (bv, av) = (b.value.unwrap_or(f64::NAN), a.value.unwrap_or(f64::NAN));
    let threshold = row.threshold.unwrap_or(0.0);
    let detail = format!(
        "`{}` ({} is better) went from {} to {}, a change of {} against a threshold of {}. \
         Corrobor reports that a declared number moved; it does not say why, and it does not \
         judge intent.",
        row.metric,
        row.direction,
        fmt_num(bv),
        fmt_num(av),
        fmt_signed(av - bv),
        fmt_num(threshold)
    );
    let evidence = |label: &str, s: &Side| EvidenceRef {
        source: "metric".into(),
        locator: s.id.clone(),
        note: side_note(label, s),
        excerpt: None,
        digest: Some(s.sources.clone()),
    };
    Finding {
        detector: DETECTOR.into(),
        detector_version: "1".into(),
        status: "experimental".into(),
        tier: Tier::Review,
        verdict: Verdict::ReviewRequired,
        title: "Declared metric got worse".into(),
        detail,
        claim: None,
        evidence: vec![evidence("earlier", b), evidence("later", a)],
        checks: vec![
            GateCheck {
                name: "both measurements hold a value".into(),
                met: true,
                note: "neither measurement failed".into(),
            },
            GateCheck {
                name: "same command and pattern".into(),
                met: true,
                note: "both were read with the same declared command and pattern".into(),
            },
            GateCheck {
                name: "change exceeds the threshold".into(),
                met: true,
                note: if row.repeat_rule {
                    format!(
                        "the change exceeds both the tolerance ({}) and twice the larger \
                         standard deviation across repeats; the threshold used was {}",
                        row.tolerance,
                        fmt_num(threshold)
                    )
                } else {
                    format!(
                        "the change exceeds the tolerance ({}); the threshold used was {}",
                        row.tolerance,
                        fmt_num(threshold)
                    )
                },
            },
        ],
        attribution: Attribution::Unknown,
        limitations: LIMITATIONS.iter().map(|s| s.to_string()).collect(),
        duplicates: 0,
    }
}

/// A one-line note for `corrobor check`: the latest comparison of stored measurements. It
/// reads records only and never runs a command.
pub fn latest_note(root: &Path, data_dir: &Path) -> Option<crate::report::MetricNote> {
    let all = load_all(data_dir, &store::project_id(root)).ok()?;
    if all.is_empty() {
        return None;
    }
    let rows = default_rows(&all);
    let regressed = rows
        .iter()
        .filter(|r| r.outcome == Outcome::Regressed)
        .count();
    let comparable = rows.iter().any(|r| r.outcome != Outcome::NotComparable);
    let summary = if !comparable {
        format!(
            "{} measurement(s) stored; none could be compared yet (needs two readings of the \
             same declared metric)",
            all.len()
        )
    } else {
        rows.iter()
            .map(|r| match (&r.before, &r.after, r.change) {
                (Some(b), Some(a), Some(_)) => format!(
                    "{} {} ({} to {})",
                    r.metric,
                    r.outcome.label(),
                    fmt_num(b.value.unwrap_or(f64::NAN)),
                    fmt_num(a.value.unwrap_or(f64::NAN))
                ),
                _ => format!("{} {}", r.metric, r.outcome.label()),
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    Some(crate::report::MetricNote {
        summary: format!(
            "{summary}. Stored readings, not re-run; Corrobor does not say why a number moved."
        ),
        regressed,
    })
}

// ---------------------------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------------------------

/// A number with at most six decimal places and no trailing zeros, in exponent form when
/// very small or very large.
pub fn fmt_num(v: f64) -> String {
    if v == 0.0 {
        return "0".into();
    }
    if v.abs() < 1e-4 || v.abs() >= 1e9 {
        return format!("{v:.4e}");
    }
    let s = format!("{v:.6}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

pub fn fmt_signed(v: f64) -> String {
    if v > 0.0 {
        format!("+{}", fmt_num(v))
    } else {
        fmt_num(v)
    }
}

/// The cells of the comparison table for one metric.
pub fn table_cells(row: &MetricRow) -> [(&'static str, String); 5] {
    let side = |s: &Option<Side>| match s {
        Some(s) => {
            let v = match (s.value, s.stddev) {
                (Some(v), Some(sd)) => format!("{} (sd {}, n={})", fmt_num(v), fmt_num(sd), s.runs),
                (Some(v), None) => fmt_num(v),
                _ => "failed".into(),
            };
            match &s.label {
                Some(l) => format!("{v} [{l}]"),
                None => v,
            }
        }
        None => "none".into(),
    };
    [
        ("before", side(&row.before)),
        ("after", side(&row.after)),
        (
            "change",
            row.change.map(fmt_signed).unwrap_or_else(|| "n/a".into()),
        ),
        ("tolerance", row.tolerance.clone()),
        ("result", row.outcome.label().into()),
    ]
}

/// The explanatory lines under a metric's table.
pub fn row_notes(row: &MetricRow) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(r) = &row.reason {
        out.push(format!("not comparable: {r}"));
    }
    if row.repeat_rule {
        out.push(format!(
            "with repeats a change counts only if it exceeds both the tolerance and twice the \
             larger standard deviation; the threshold used was {}",
            row.threshold.map(fmt_num).unwrap_or_else(|| "n/a".into())
        ));
    }
    out.extend(row.notes.iter().cloned());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn declared(body: &str) -> Result<Loaded> {
        Loaded::parse(&format!("version = 1\n[[metrics]]\n{body}"))
    }

    const OK: &str = "name = \"val_loss\"\ncommand = [\"python3\", \"evaluate.py\"]\npattern = \"val_loss=([0-9.eE+-]+)\"\ndirection = \"lower\"\ntolerance = 0.01\n";

    #[test]
    fn parses_a_valid_metric() {
        let c = declared(OK).unwrap();
        let m = &c.contract.metrics[0];
        assert_eq!(m.name, "val_loss");
        assert_eq!(m.direction, Direction::Lower);
        assert_eq!(m.tolerance.parse().unwrap(), Tolerance::Absolute(0.01));
        let rel = declared(&OK.replace("0.01", "\"2%\"")).unwrap();
        assert_eq!(
            rel.contract.metrics[0].tolerance.parse().unwrap(),
            Tolerance::Relative(2.0)
        );
        let int = declared(&OK.replace("0.01", "1")).unwrap();
        assert_eq!(
            int.contract.metrics[0].tolerance.parse().unwrap(),
            Tolerance::Absolute(1.0)
        );
    }

    #[test]
    fn rejects_bad_metrics_with_clear_messages() {
        let err = |body: String| format!("{:#}", declared(&body).unwrap_err());
        assert!(err(format!("{OK}bogus = 1\n")).contains("bogus"));
        assert!(
            err(OK.replace("val_loss=([0-9.eE+-]+)", "val_loss=(")).contains("regular expression")
        );
        assert!(err(OK.replace("([0-9.eE+-]+)", "[0-9.]+")).contains("no capture group"));
        assert!(err(OK.replace("lower", "down")).contains("down"));
        assert!(err(OK.replace("0.01", "-0.5")).contains("negative"));
        assert!(err(OK.replace("0.01", "\"-2%\"")).contains("negative"));
        assert!(err(OK.replace("0.01", "\"2\"")).contains("%"));
        assert!(err(OK.replace("0.01", "\"x%\"")).contains("percentage"));
        assert!(err(OK.replace("[\"python3\", \"evaluate.py\"]", "[]")).contains("command"));
        assert!(err(OK.replace("\"val_loss\"\n", "\"bad name\"\n")).contains("not valid"));
        assert!(err(OK.replace("tolerance = 0.01\n", "")).contains("tolerance"));
        let twice = format!("version = 1\n[[metrics]]\n{OK}[[metrics]]\n{OK}");
        assert!(format!("{:#}", Loaded::parse(&twice).unwrap_err()).contains("twice"));
    }

    #[test]
    fn extracts_the_last_match_and_refuses_what_is_not_a_number() {
        let re = Regex::new("val_loss=([0-9.eE+-]+)").unwrap();
        let x = extract(&re, "val_loss=0.9\nnoise\nval_loss=0.5\n", "").unwrap();
        assert_eq!(x.value, 0.5);
        assert_eq!(x.matches, 2);
        assert_eq!(x.line, "val_loss=0.5");
        assert_eq!(extract(&re, "val_loss=1e-3", "").unwrap().value, 0.001);
        assert_eq!(extract(&re, "", "val_loss=2").unwrap().stream, "stderr");
        assert!(extract(&re, "nothing here", "").is_err());
        // The last match is trusted or refused; an earlier one is never substituted.
        assert!(extract(&re, "val_loss=0.5\nval_loss=1.2.3", "").is_err());
        let inf = Regex::new("x=(\\w+)").unwrap();
        assert!(extract(&inf, "x=inf", "").unwrap_err().contains("finite"));
        assert!(extract(&inf, "x=NaN", "").is_err());
    }

    #[test]
    fn mean_and_deviation() {
        assert_eq!(mean_sd(&[]), None);
        assert_eq!(mean_sd(&[2.0]), Some((2.0, None)));
        let (m, sd) = mean_sd(&[1.0, 2.0, 3.0]).unwrap();
        assert_eq!(m, 2.0);
        assert!((sd.unwrap() - 1.0).abs() < 1e-12);
    }

    fn rec(metric: &str, value: Option<f64>, sd: Option<f64>) -> Measurement {
        Measurement {
            schema: SCHEMA.into(),
            id: util::new_id("metric"),
            metric: metric.into(),
            label: None,
            root: "/r".into(),
            project_id: "p".into(),
            command: vec!["python3".into(), "e.py".into()],
            pattern: "v=([0-9.]+)".into(),
            direction: Direction::Lower,
            tolerance: "0.01".into(),
            cwd: "/r".into(),
            started_at: "t".into(),
            finished_at: "t".into(),
            duration_ms: 1,
            exit_code: Some(0),
            status: if value.is_some() { "ok" } else { "failed" }.into(),
            failure: value.is_none().then(|| "boom".into()),
            runs: if sd.is_some() { 3 } else { 1 },
            values: value.into_iter().collect(),
            value,
            stddev: sd,
            evidence_line: None,
            git_head: None,
            sources_before: "s".into(),
            sources_after: "s".into(),
            sources_changed_during_run: false,
            contract_digest: None,
        }
    }

    #[test]
    fn tolerance_absolute_and_relative() {
        let b = rec("m", Some(0.50), None);
        // Exactly the tolerance is not a change, despite binary rounding.
        assert_eq!(
            compare(&b, &rec("m", Some(0.51), None)).outcome,
            Outcome::Unchanged
        );
        assert_eq!(
            compare(&b, &rec("m", Some(0.52), None)).outcome,
            Outcome::Regressed
        );
        assert_eq!(
            compare(&b, &rec("m", Some(0.40), None)).outcome,
            Outcome::Improved
        );
        let mut rb = rec("m", Some(100.0), None);
        rb.tolerance = "2%".into();
        let mut ra = rec("m", Some(102.0), None);
        ra.tolerance = "2%".into();
        assert_eq!(compare(&rb, &ra).outcome, Outcome::Unchanged);
        ra.value = Some(102.5);
        assert_eq!(compare(&rb, &ra).outcome, Outcome::Regressed);
        // Zero baseline with a relative tolerance: any change counts.
        let mut zb = rec("m", Some(0.0), None);
        zb.tolerance = "2%".into();
        let mut za = rec("m", Some(0.001), None);
        za.tolerance = "2%".into();
        assert_eq!(compare(&zb, &za).outcome, Outcome::Regressed);
    }

    #[test]
    fn higher_is_better_flips_the_sign() {
        let mut b = rec("m", Some(0.9), None);
        b.direction = Direction::Higher;
        let mut a = rec("m", Some(0.7), None);
        a.direction = Direction::Higher;
        assert_eq!(compare(&b, &a).outcome, Outcome::Regressed);
        a.value = Some(0.95);
        assert_eq!(compare(&b, &a).outcome, Outcome::Improved);
    }

    #[test]
    fn repeats_need_more_than_the_noise() {
        // The change (0.05) beats the tolerance (0.01) but not twice the deviation (0.2).
        let b = rec("m", Some(0.50), Some(0.1));
        let a = rec("m", Some(0.55), Some(0.05));
        let row = compare(&b, &a);
        assert_eq!(row.outcome, Outcome::Unchanged);
        assert!(row.repeat_rule);
        assert!((row.threshold.unwrap() - 0.2).abs() < 1e-12);
        let big = rec("m", Some(0.80), Some(0.05));
        assert_eq!(compare(&b, &big).outcome, Outcome::Regressed);
        assert!(row_notes(&row).iter().any(|n| n.contains("twice")));
    }

    #[test]
    fn not_comparable_cases() {
        let b = rec("m", Some(0.5), None);
        let failed = rec("m", None, None);
        assert_eq!(compare(&b, &failed).outcome, Outcome::NotComparable);
        assert_eq!(compare(&failed, &b).outcome, Outcome::NotComparable);
        let mut other = rec("m", Some(0.9), None);
        other.command = vec!["python3".into(), "other.py".into()];
        let row = compare(&b, &other);
        assert_eq!(row.outcome, Outcome::NotComparable);
        assert!(row.reason.unwrap().contains("commands differ"));
        let mut pat = rec("m", Some(0.9), None);
        pat.pattern = "w=([0-9.]+)".into();
        assert!(compare(&b, &pat).reason.unwrap().contains("pattern"));
        let mut dir = rec("m", Some(0.9), None);
        dir.direction = Direction::Higher;
        assert_eq!(compare(&b, &dir).outcome, Outcome::NotComparable);
    }

    #[test]
    fn selection_defaults_and_selectors() {
        let mk = |metric: &str, label: Option<&str>, v: f64| {
            std::thread::sleep(std::time::Duration::from_millis(2));
            let mut m = rec(metric, Some(v), None);
            m.label = label.map(str::to_string);
            m
        };
        let all = vec![
            mk("a", Some("base"), 1.0),
            mk("b", Some("base"), 1.0),
            mk("a", Some("agent"), 2.0),
            mk("b", Some("agent"), 1.0),
        ];
        let rows = default_rows(&all);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].outcome, Outcome::Regressed);
        assert_eq!(rows[1].outcome, Outcome::Unchanged);
        let rows = selected_rows(&all, Some("base"), Some("agent")).unwrap();
        assert_eq!(rows[0].before.as_ref().unwrap().value, Some(1.0));
        // An id names one measurement, which restricts the other side to that metric.
        let id = all[0].id.clone();
        let rows = selected_rows(&all, Some(&id), Some("agent")).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].metric, "a");
        assert!(selected_rows(&all, Some("nope"), None).is_err());
        assert!(selected_rows(&all, Some(&all[0].id), Some(&all[1].id)).is_err());
        // Without labels: the two latest of each metric.
        let plain = vec![mk("a", None, 1.0), mk("a", None, 3.0), mk("b", None, 1.0)];
        let rows = default_rows(&plain);
        assert_eq!(rows[0].outcome, Outcome::Regressed);
        assert_eq!(rows[1].outcome, Outcome::NotComparable);
    }

    #[test]
    fn numbers_print_compactly() {
        assert_eq!(fmt_num(0.5), "0.5");
        assert_eq!(fmt_num(2.0), "2");
        assert_eq!(fmt_num(0.1234567891), "0.123457");
        assert_eq!(fmt_num(0.00001), "1.0000e-5");
        assert_eq!(fmt_signed(0.25), "+0.25");
        assert_eq!(fmt_signed(-0.25), "-0.25");
    }
}
