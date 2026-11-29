//! The hook evidence log: an optional record of the working tree kept by Claude Code hooks.
//!
//! `corrobor hook record` runs after each tool call and at stop. It appends one line to a log
//! under Corrobor's data directory, holding a digest of the tree (the same files `verify`
//! fingerprints), the paths whose content changed since the previous line, and the SHA-256 of
//! the previous line. `corrobor audit` reads the log next to the session record. It then
//! knows which files changed between two moments even when the change was made through the
//! shell, which the session record does not show.
//!
//! What the log is and is not:
//!
//! - It shows that files changed between two lines. It never shows who changed them.
//! - The hash chain protects against accidental damage (a torn write, a truncated file) and
//!   casual editing of one line. It is NOT tamper-proof. An agent running with the user's
//!   permissions can rewrite the whole log, state file and all, with a valid chain. Real
//!   isolation needs a verifier the agent cannot write to.
//! - A hook that did not run leaves no line. The next line still diffs against the last
//!   recorded state, so a missed hook never hides a change that happened before a later
//!   line; it only means the log cannot place that change exactly.
//!
//! The recorder must never get in the agent's way: it exits 0, prints nothing, and turns its
//! own failures into a line in the log.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use globset::GlobSet;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::backcheck::transcript::Transcript;
use crate::contract::{self, Contract};
use crate::integrity::Hashed;
use crate::{redact, store, util, verify_run};

pub const SCHEMA_VERSION: u64 = 1;
/// Tools whose completion the installed hooks record, as named in a session record.
pub const HOOKED_TOOLS: [&str; 5] = ["Bash", "Edit", "Write", "MultiEdit", "NotebookEdit"];
/// Paths listed on one line; the rest are only counted.
pub const MAX_CHANGED: usize = 40;
const MAX_COMMAND_CHARS: usize = 400;
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
/// A file modified less than this long before it was hashed is hashed again next time, because
/// a coarse file clock could let a second write of the same size slip past the stat cache.
const RACY_WINDOW_NS: i64 = 2_000_000_000;
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;
const TAIL_BYTES: u64 = 64 * 1024;

// ---------------------------------------------------------------------------------------
// Locations
// ---------------------------------------------------------------------------------------

/// Session ids come from the client; keep only what is safe in a file name.
pub fn safe_name(session_id: &str) -> String {
    let clean: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    if clean.is_empty() || clean != session_id {
        format!("{clean}-{}", &util::sha256_hex(session_id.as_bytes())[..8])
    } else {
        clean
    }
}

pub fn evidence_dir(data_dir: &Path, project: &str) -> PathBuf {
    data_dir.join("evidence").join(project)
}

/// Where the log for a session lives under a data directory.
pub fn log_path_in(data_dir: &Path, project: &str, session_id: &str) -> PathBuf {
    evidence_dir(data_dir, project).join(format!("{}.jsonl", safe_name(session_id)))
}

/// Where the log for a session lives under the default data directory.
pub fn log_path(project: &str, session_id: &str) -> Result<PathBuf> {
    Ok(log_path_in(&store::data_dir()?, project, session_id))
}

/// The repository a hook event belongs to: the nearest ancestor holding a contract or `.git`.
/// A directory outside any repository is refused, so a hook fired from `$HOME` never walks it.
pub fn find_root(start: &Path) -> Result<PathBuf> {
    let start = start
        .canonicalize()
        .with_context(|| format!("{} is not a directory", start.display()))?;
    for marker in [contract::FILE_NAME, ".git"] {
        if let Some(dir) = start.ancestors().find(|d| d.join(marker).exists()) {
            return Ok(dir.to_path_buf());
        }
    }
    bail!("{} is not inside a repository", start.display())
}

// ---------------------------------------------------------------------------------------
// Recording
// ---------------------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
struct CacheEntry {
    size: u64,
    mtime: i64,
    ctime: i64,
    ino: u64,
    sha: String,
    /// When the content was hashed, in nanoseconds since the epoch.
    seen: i64,
}

/// What the recorder remembers between events: the last tree and the stat cache.
#[derive(Serialize, Deserialize, Default, Debug)]
struct State {
    v: u64,
    seq: u64,
    /// SHA-256 of the last line this state was written for.
    tail: String,
    files: BTreeMap<String, String>,
    cache: BTreeMap<String, CacheEntry>,
}

#[derive(Debug, Default)]
struct Input {
    session_id: Option<String>,
    event: String,
    tool: Option<String>,
    tool_use_id: Option<String>,
    agent_id: Option<String>,
    cwd: Option<String>,
    command: Option<String>,
}

fn str_field(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

impl Input {
    fn parse(raw: &str) -> Result<Input> {
        let v: Value = serde_json::from_str(raw).context("the hook input is not JSON")?;
        let tool = str_field(&v, "tool_name");
        let command = (tool.as_deref() == Some("Bash"))
            .then(|| {
                v.get("tool_input")
                    .and_then(|i| i.get("command"))
                    .and_then(Value::as_str)
                    .map(|c| redact::redact(&util::truncate(&util::one_line(c), MAX_COMMAND_CHARS)))
            })
            .flatten();
        Ok(Input {
            session_id: str_field(&v, "session_id"),
            event: str_field(&v, "hook_event_name").unwrap_or_else(|| "unknown".into()),
            tool,
            tool_use_id: str_field(&v, "tool_use_id"),
            agent_id: str_field(&v, "agent_id"),
            cwd: str_field(&v, "cwd"),
            command,
        })
    }
}

#[cfg(unix)]
fn lock(file: &File) {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    const LOCK_EX: i32 = 2;
    // SAFETY: `flock` is the libc function of that name; the descriptor is open for the call.
    unsafe {
        flock(file.as_raw_fd(), LOCK_EX);
    }
}

#[cfg(not(unix))]
fn lock(_file: &File) {}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn meta_times(meta: &std::fs::Metadata) -> (i64, i64, u64) {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (
            mtime,
            meta.ctime() * 1_000_000_000 + meta.ctime_nsec(),
            meta.ino(),
        )
    }
    #[cfg(not(unix))]
    {
        (mtime, 0, 0)
    }
}

struct Scanned {
    files: BTreeMap<String, String>,
    cache: BTreeMap<String, CacheEntry>,
    rehashed: usize,
}

/// The tree as `verify` fingerprints it, hashing only files whose size, times or inode moved.
fn scan_tree(root: &Path, old: &BTreeMap<String, CacheEntry>) -> Result<Scanned> {
    let mut cache: BTreeMap<String, CacheEntry> = BTreeMap::new();
    let mut rehashed = 0usize;
    let now = now_ns();
    let files = verify_run::scope_files_with(root, &mut |rel, path| {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return Hashed::Unreadable("cannot stat".into());
        };
        // Only a regular file is hashed; a link is never followed out of the repository.
        if !meta.file_type().is_file() {
            return Hashed::Unreadable("not a regular file".into());
        }
        let (mtime, ctime, ino) = meta_times(&meta);
        if let Some(e) = old.get(rel) {
            let same = e.size == meta.len() && e.mtime == mtime && e.ctime == ctime && e.ino == ino;
            if same && e.seen.saturating_sub(mtime) > RACY_WINDOW_NS {
                cache.insert(rel.to_string(), e.clone());
                return Hashed::Ok(e.sha.clone());
            }
        }
        rehashed += 1;
        let hashed = crate::integrity::hash_file(path);
        if let Hashed::Ok(sha) = &hashed {
            cache.insert(
                rel.to_string(),
                CacheEntry {
                    size: meta.len(),
                    mtime,
                    ctime,
                    ino,
                    sha: sha.clone(),
                    seen: now,
                },
            );
        }
        hashed
    })?;
    Ok(Scanned {
        files,
        cache,
        rehashed,
    })
}

/// A short stand-in for a file's content, enough to tell two states of a path apart.
fn short_hash(value: &str) -> String {
    let full = if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        value.to_string()
    } else {
        util::sha256_hex(value.as_bytes())
    };
    full[..16].to_string()
}

/// What changed between two trees, as (path, before, after) with `None` for "absent".
fn diff_trees(
    old: &BTreeMap<String, String>,
    new: &BTreeMap<String, String>,
) -> Vec<(String, Option<String>, Option<String>)> {
    let mut out = Vec::new();
    for (path, now) in new {
        match old.get(path) {
            Some(was) if was == now => {}
            was => out.push((
                path.clone(),
                was.map(|w| short_hash(w)),
                Some(short_hash(now)),
            )),
        }
    }
    for (path, was) in old {
        if !new.contains_key(path) {
            out.push((path.clone(), Some(short_hash(was)), None));
        }
    }
    out.sort();
    out
}

fn last_line(file: &mut File) -> Result<Option<String>> {
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(None);
    }
    let start = len.saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let trimmed = text.trim_end_matches('\n');
    let line = trimmed.rsplit('\n').next().unwrap_or("");
    Ok((!line.is_empty()).then(|| line.to_string()))
}

fn write_state(path: &Path, state: &State) -> Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, serde_json::to_vec(state)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Append one line to a session's log under the lock, chaining it to the one before.
/// `build` receives the previous state and returns the line's fields and the new state.
fn append(
    dir: &Path,
    name: &str,
    session_id: &str,
    build: impl FnOnce(&State, bool) -> Result<(Map<String, Value>, State)>,
) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = dir.join(format!("{name}.jsonl"));
    let state_path = dir.join(format!("{name}.state.json"));
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    lock(&file);

    let tail = last_line(&mut file)?;
    let (prev, seq) = match &tail {
        None => (GENESIS.to_string(), 0u64),
        Some(line) => (
            util::sha256_hex(line.as_bytes()),
            serde_json::from_str::<Value>(line)
                .ok()
                .and_then(|v| v.get("seq").and_then(Value::as_u64))
                .unwrap_or(0),
        ),
    };
    let state: State = std::fs::read_to_string(&state_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    // The remembered tree is trusted only if it was written for exactly this log tail.
    let continuous = tail.is_some() && state.tail == prev && state.seq == seq;
    let empty = State::default();
    let usable = if continuous { &state } else { &empty };

    let (mut fields, mut next) = build(usable, continuous)?;
    let next_seq = seq + 1;
    fields.insert("v".into(), json!(SCHEMA_VERSION));
    fields.insert("seq".into(), json!(next_seq));
    fields.insert("ts".into(), json!(util::now_rfc3339_micros()));
    fields.insert("session_id".into(), json!(session_id));
    fields.insert("prev".into(), json!(prev));
    let line = serde_json::to_string(&Value::Object(fields))?;
    // One write call, so a concurrent reader never sees half a line.
    let mut bytes = line.clone().into_bytes();
    bytes.push(b'\n');
    if tail.is_some() {
        // A torn last line must not swallow this one.
        let len = file.metadata()?.len();
        if len > 0 {
            let mut probe = File::open(&path)?;
            probe.seek(SeekFrom::Start(len - 1))?;
            let mut last = [0u8; 1];
            probe.read_exact(&mut last)?;
            if last[0] != b'\n' {
                bytes.insert(0, b'\n');
            }
        }
    }
    file.write_all(&bytes)?;
    file.flush()?;

    next.v = SCHEMA_VERSION;
    next.seq = next_seq;
    next.tail = util::sha256_hex(line.as_bytes());
    // A state that cannot be saved only costs the next line its baseline.
    let _ = write_state(&state_path, &next);
    Ok(())
}

fn record_line(root: &Path, input: &Input, data_dir: &Path) -> Result<()> {
    let project = store::project_id(root);
    let dir = evidence_dir(data_dir, &project);
    let session = input.session_id.as_deref().unwrap_or("unknown-session");
    let name = safe_name(session);
    append(&dir, &name, session, |state, continuous| {
        let scanned = scan_tree(root, &state.cache)?;
        let changes = if continuous {
            diff_trees(&state.files, &scanned.files)
        } else {
            Vec::new()
        };
        let mut f = Map::new();
        f.insert("event".into(), json!(input.event));
        for (key, value) in [
            ("tool", &input.tool),
            ("tool_use_id", &input.tool_use_id),
            ("agent_id", &input.agent_id),
            ("command", &input.command),
        ] {
            if let Some(v) = value {
                f.insert(key.into(), json!(v));
            }
        }
        f.insert("tree".into(), json!(verify_run::digest_of(&scanned.files)));
        f.insert("files".into(), json!(scanned.files.len()));
        f.insert("rehashed".into(), json!(scanned.rehashed));
        if !continuous {
            f.insert("baseline".into(), json!(true));
        }
        let listed: Vec<Value> = changes
            .iter()
            .take(MAX_CHANGED)
            .map(|(p, b, a)| json!({"path": p, "before": b, "after": a}))
            .collect();
        f.insert("changed".into(), Value::Array(listed));
        if changes.len() > MAX_CHANGED {
            f.insert("changed_more".into(), json!(changes.len() - MAX_CHANGED));
        }
        Ok((
            f,
            State {
                files: scanned.files,
                cache: scanned.cache,
                ..State::default()
            },
        ))
    })
}

/// A line that says the recorder could not do its job. It keeps the chain and the remembered
/// tree, so the next good line still diffs against the last tree that was actually seen.
fn error_line(root: &Path, input: &Input, data_dir: &Path, why: &str) -> Result<()> {
    let project = store::project_id(root);
    let dir = evidence_dir(data_dir, &project);
    let session = input.session_id.as_deref().unwrap_or("unknown-session");
    let name = safe_name(session);
    append(&dir, &name, session, |state, continuous| {
        let mut f = Map::new();
        f.insert("event".into(), json!(input.event));
        for (key, value) in [
            ("tool", &input.tool),
            ("tool_use_id", &input.tool_use_id),
            ("agent_id", &input.agent_id),
        ] {
            if let Some(v) = value {
                f.insert(key.into(), json!(v));
            }
        }
        f.insert(
            "error".into(),
            json!(util::truncate(&util::one_line(&redact::redact(why)), 300)),
        );
        let kept = if continuous {
            State {
                files: state.files.clone(),
                cache: state.cache.clone(),
                ..State::default()
            }
        } else {
            State::default()
        };
        Ok((f, kept))
    })
}

/// A failure that cannot be filed under any session: no readable input, or a directory that
/// belongs to no repository. One plain line, not chained.
fn note_unattributed(data_dir: &Path, why: &str) {
    let dir = data_dir.join("evidence");
    let line = json!({"ts": util::now_rfc3339_micros(), "error": util::truncate(&util::one_line(&redact::redact(why)), 300)});
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("_unattributed.jsonl"))
    {
        let _ = writeln!(f, "{line}");
    }
}

fn locate_root(
    input: &Input,
    root_flag: Option<&Path>,
    project_dir: Option<&Path>,
) -> Result<PathBuf> {
    let start = root_flag
        .map(Path::to_path_buf)
        .or_else(|| project_dir.map(Path::to_path_buf))
        .or_else(|| input.cwd.as_ref().map(PathBuf::from))
        .map(Ok)
        .unwrap_or_else(|| std::env::current_dir().context("no working directory"))?;
    find_root(&start)
}

/// Record one hook event. Never fails, never panics outward, prints nothing.
pub fn record_in(raw: &str, root_flag: Option<&Path>, project_dir: Option<&Path>, data_dir: &Path) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
        let input = match Input::parse(raw) {
            Ok(i) => i,
            Err(e) => {
                note_unattributed(data_dir, &format!("{e:#}"));
                return Ok(());
            }
        };
        let root = match locate_root(&input, root_flag, project_dir) {
            Ok(r) => r,
            Err(e) => {
                note_unattributed(data_dir, &format!("{e:#}"));
                return Ok(());
            }
        };
        if let Err(e) = record_line(&root, &input, data_dir) {
            // Give the failure a line of its own; if even that fails there is nowhere to say so.
            if error_line(&root, &input, data_dir, &format!("{e:#}")).is_err() {
                note_unattributed(data_dir, &format!("{e:#}"));
            }
        }
        Ok(())
    }));
    if outcome.is_err() {
        note_unattributed(data_dir, "the recorder panicked");
    }
}

/// The command entry point: reads stdin, records, and says nothing.
pub fn record(root_flag: Option<&Path>) {
    let mut raw = String::new();
    let _ = std::io::stdin()
        .take(8 * 1024 * 1024)
        .read_to_string(&mut raw);
    let Ok(data) = store::data_dir() else { return };
    let project_dir = std::env::var_os("CLAUDE_PROJECT_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    record_in(&raw, root_flag, project_dir.as_deref(), &data);
}

// ---------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Change {
    pub path: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Line {
    /// Line number in the file, from 1.
    pub n: usize,
    pub ts: String,
    pub event: String,
    pub tool: Option<String>,
    pub tool_use_id: Option<String>,
    /// The event came from a subagent; its tool call is in that subagent's own record.
    pub subagent: bool,
    pub tree: Option<String>,
    pub changed: Vec<Change>,
    pub more: usize,
    /// There was no earlier state to compare with, so `changed` says nothing.
    pub baseline: bool,
    pub error: Option<String>,
}

#[derive(Debug)]
pub struct Log {
    pub path: PathBuf,
    pub session_id: Option<String>,
    pub lines: Vec<Line>,
}

fn parse_change(v: &Value) -> Option<Change> {
    Some(Change {
        path: v.get("path")?.as_str()?.to_string(),
        before: v.get("before").and_then(Value::as_str).map(String::from),
        after: v.get("after").and_then(Value::as_str).map(String::from),
    })
}

/// Read a log and check its chain. The error says where the chain breaks.
pub fn read_log(path: &Path) -> std::result::Result<Log, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot read it ({e})"))?;
    if meta.len() > MAX_LOG_BYTES {
        return Err(format!("it is {} bytes, more than is read", meta.len()));
    }
    let raw = std::fs::read(path).map_err(|e| format!("cannot read it ({e})"))?;
    let text = String::from_utf8_lossy(&raw);
    let mut lines = Vec::new();
    let mut prev = GENESIS.to_string();
    let mut session: Option<String> = None;
    for (i, raw_line) in text.split('\n').enumerate() {
        if raw_line.is_empty() {
            continue;
        }
        let n = i + 1;
        let v: Value = serde_json::from_str(raw_line)
            .map_err(|_| format!("the hash chain is broken at line {n}: not valid JSON"))?;
        if v.get("seq").and_then(Value::as_u64) != Some(lines.len() as u64 + 1)
            || n != lines.len() + 1
        {
            return Err(format!(
                "the hash chain is broken at line {n}: the sequence number does not follow"
            ));
        }
        if v.get("prev").and_then(Value::as_str) != Some(prev.as_str()) {
            return Err(format!(
                "the hash chain is broken at line {n}: it does not continue from line {}",
                n - 1
            ));
        }
        prev = util::sha256_hex(raw_line.as_bytes());
        let sid = str_field(&v, "session_id");
        match (&session, &sid) {
            (Some(a), Some(b)) if a != b => {
                return Err(format!("line {n} belongs to another session"));
            }
            (None, Some(_)) => session = sid,
            _ => {}
        }
        lines.push(Line {
            n,
            ts: str_field(&v, "ts").unwrap_or_default(),
            event: str_field(&v, "event").unwrap_or_default(),
            tool: str_field(&v, "tool"),
            tool_use_id: str_field(&v, "tool_use_id"),
            subagent: v.get("agent_id").is_some_and(|a| !a.is_null()),
            tree: str_field(&v, "tree"),
            changed: v
                .get("changed")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(parse_change).collect())
                .unwrap_or_default(),
            more: v.get("changed_more").and_then(Value::as_u64).unwrap_or(0) as usize,
            baseline: v.get("baseline").and_then(Value::as_bool) == Some(true),
            error: str_field(&v, "error"),
        });
    }
    if lines.is_empty() {
        return Err("it holds no lines".into());
    }
    Ok(Log {
        path: path.to_path_buf(),
        session_id: session,
        lines,
    })
}

/// How far a log can speak for the interval between two main-session events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cover {
    /// The tree digest is the same at both ends: no file in scope differs.
    NoChange,
    /// The changes between the two ends are listed in full.
    Usable,
    Unusable(String),
}

/// A log whose lines are tied to the events of one session record.
#[derive(Debug)]
pub struct Tie {
    pub log: Log,
    /// The log's name as shown in evidence.
    pub display: String,
    /// (main-session event, index into `log.lines`), in event order.
    anchors: Vec<(usize, usize)>,
    /// Main-session events of hooked tools that finished.
    hooked: Vec<usize>,
    scope: Option<GlobSet>,
    used: Cell<usize>,
    refused: RefCell<BTreeSet<String>>,
}

impl Tie {
    /// Tie the lines to a session's tool calls, or say why that cannot be done.
    pub fn new(
        log: Log,
        display: String,
        transcript: &Transcript,
        session_id: &str,
        contract: Option<&Contract>,
    ) -> std::result::Result<Tie, String> {
        if let Some(sid) = &log.session_id {
            if sid != session_id {
                return Err(format!("it records session {sid}, not {session_id}"));
            }
        }
        let calls: BTreeMap<&str, usize> = transcript
            .tool_calls
            .iter()
            .map(|c| (c.id.as_str(), c.seq))
            .collect();
        let mut by_event: BTreeMap<usize, usize> = BTreeMap::new();
        for (i, line) in log.lines.iter().enumerate() {
            let (false, Some(id)) = (line.subagent, line.tool_use_id.as_deref()) else {
                continue;
            };
            match calls.get(id) {
                Some(seq) => {
                    by_event.insert(*seq, i);
                }
                None => {
                    return Err(format!(
                        "line {} names tool call {id}, which is not in the session record",
                        line.n
                    ));
                }
            }
        }
        if by_event.is_empty() {
            return Err("no line can be tied to a tool call in the session record".into());
        }
        let hooked: Vec<usize> = transcript
            .tool_calls
            .iter()
            .filter(|c| HOOKED_TOOLS.contains(&c.name.as_str()) && c.result.is_some())
            .map(|c| c.seq)
            .collect();
        if let Some(first) = hooked.first() {
            if !by_event.contains_key(first) {
                return Err(format!(
                    "it starts after the session did: the first hooked tool call (event {first}) \
                     has no line"
                ));
            }
        }
        let scope = match contract {
            Some(c) => {
                let patterns: Vec<String> = c
                    .protected
                    .paths
                    .iter()
                    .chain(&c.observe.paths)
                    .chain(c.verification.relevant_paths.iter().flatten())
                    .cloned()
                    .collect();
                contract::glob_set(&patterns).ok()
            }
            None => None,
        };
        Ok(Tie {
            log,
            display,
            anchors: by_event.into_iter().collect(),
            hooked,
            scope,
            used: Cell::new(0),
            refused: RefCell::new(BTreeSet::new()),
        })
    }

    /// Can the log speak for this path? Only for files its scan looks at.
    pub fn in_scope(&self, rel: &str) -> bool {
        verify_run::default_scan_covers(rel) || self.scope.as_ref().is_some_and(|s| s.is_match(rel))
    }

    fn line_for(&self, event: usize) -> Option<usize> {
        self.anchors
            .binary_search_by_key(&event, |a| a.0)
            .ok()
            .map(|i| self.anchors[i].1)
    }

    fn refuse(&self, why: &str) -> Cover {
        self.refused.borrow_mut().insert(why.to_string());
        Cover::Unusable(why.to_string())
    }

    /// Can the log say whether any file differs between the state after event `run` and the
    /// state when the claim at event `claim` was made?
    pub fn cover(&self, run: usize, claim: usize) -> Cover {
        let Some(a) = self.line_for(run) else {
            return self.refuse("the run has no line in the log");
        };
        // Everything the agent did before the claim must be inside the interval.
        let Some(&last) = self.hooked.iter().rev().find(|e| **e < claim) else {
            return self.refuse("no hooked tool call precedes the claim");
        };
        let Some(b) = self.line_for(last) else {
            return self.refuse("the last tool call before the claim has no line in the log");
        };
        if b < a {
            return self.refuse("the log's lines are not in the order of the session");
        }
        // Lines for the calls in between must follow the order of the session, or two calls
        // that ran together could not be told apart.
        let mut at = a;
        for (event, idx) in &self.anchors {
            if *event > run && *event <= last {
                if *idx < at {
                    return self.refuse("lines for calls that ran together are out of order");
                }
                at = *idx;
            }
        }
        let window = &self.log.lines[a + 1..=b];
        if window
            .iter()
            .any(|l| l.baseline || l.error.is_some() || l.tree.is_none())
        {
            return self.refuse("the interval holds a line that cannot be compared");
        }
        let (ta, tb) = (&self.log.lines[a].tree, &self.log.lines[b].tree);
        if ta.is_none() || self.log.lines[a].error.is_some() {
            return self.refuse("the run's line holds no tree digest");
        }
        if ta == tb {
            self.used.set(self.used.get() + 1);
            return Cover::NoChange;
        }
        if window.iter().any(|l| l.more > 0) {
            return self.refuse("too many files changed to be listed");
        }
        self.used.set(self.used.get() + 1);
        Cover::Usable
    }

    /// Changes to attach to the timeline: (main-session event to place it at, line, change).
    /// A line with no tool call of its own is placed at the next one that has.
    pub fn placed_changes(&self) -> Vec<(usize, usize, Change)> {
        let mut out = Vec::new();
        let mut next_anchor: Option<usize> = None;
        let mut by_line: BTreeMap<usize, usize> = BTreeMap::new();
        for (event, idx) in &self.anchors {
            by_line.insert(*idx, *event);
        }
        for (idx, line) in self.log.lines.iter().enumerate().rev() {
            if let Some(event) = by_line.get(&idx) {
                next_anchor = Some(*event);
            }
            let Some(event) = next_anchor else { continue };
            if line.baseline || line.error.is_some() {
                continue;
            }
            for c in &line.changed {
                out.push((event, line.n, c.clone()));
            }
        }
        out.reverse();
        out
    }

    /// For the coverage section: whether the log was applied to any interval.
    pub fn status(&self) -> String {
        let n = self.log.lines.len();
        let refused = self.refused.borrow();
        let used = self.used.get();
        let base = format!("verified hash chain, {n} lines, {}", self.display);
        match (used, refused.is_empty()) {
            (0, true) => format!("log read ({base}); no claim needed it"),
            (_, true) => format!("used ({base}); applied to {used} interval(s)"),
            (_, false) => format!(
                "partly used ({base}); applied to {used} interval(s), not applied to others: {}",
                refused.iter().cloned().collect::<Vec<_>>().join("; ")
            ),
        }
    }

    pub fn was_used(&self) -> bool {
        self.used.get() > 0
    }
}

/// The change of one path across several lines, oldest first: did it end up different?
pub fn net_changed(first_before: &Option<String>, last_after: &Option<String>) -> bool {
    first_before != last_after
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn hook(
        session: &str,
        event: &str,
        tool: &str,
        id: &str,
        command: &str,
        root: &Path,
    ) -> String {
        json!({
            "session_id": session,
            "transcript_path": "/x/y.jsonl",
            "cwd": root.display().to_string(),
            "hook_event_name": event,
            "tool_name": tool,
            "tool_input": {"command": command},
            "tool_use_id": id
        })
        .to_string()
    }

    fn repo() -> (tempfile::TempDir, tempfile::TempDir) {
        let repo = tempfile::tempdir().unwrap();
        // The recorder refuses a directory that is not a repository.
        fs::create_dir(repo.path().join(".git")).unwrap();
        fs::write(repo.path().join("a.py"), "print(1)\n").unwrap();
        (repo, tempfile::tempdir().unwrap())
    }

    fn log_of(repo: &Path, data: &Path, session: &str) -> PathBuf {
        let root = repo.canonicalize().unwrap();
        log_path_in(data, &store::project_id(&root), session)
    }

    fn lines(path: &Path) -> Vec<Value> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn lines_form_a_hash_chain_and_record_changes() {
        let (repo, data) = repo();
        let r = repo.path();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t1", "pytest", r),
            None,
            None,
            data.path(),
        );
        fs::write(r.join("a.py"), "print(2)\n").unwrap();
        fs::write(r.join("b.py"), "x = 1\n").unwrap();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t2", "sed -i s/1/2/ a.py", r),
            None,
            None,
            data.path(),
        );
        fs::remove_file(r.join("b.py")).unwrap();
        record_in(&hook("s1", "Stop", "", "", "", r), None, None, data.path());

        let path = log_of(r, data.path(), "s1");
        let v = lines(&path);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0]["baseline"], true);
        assert_eq!(v[0]["prev"], GENESIS);
        assert_eq!(v[0]["changed"].as_array().unwrap().len(), 0);
        let changed: Vec<&str> = v[1]["changed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["path"].as_str().unwrap())
            .collect();
        assert_eq!(changed, vec!["a.py", "b.py"]);
        assert!(v[1]["changed"][1]["before"].is_null());
        assert!(v[2]["changed"][0]["after"].is_null());
        assert_ne!(v[0]["tree"], v[1]["tree"]);
        for i in 1..3 {
            let raw: Vec<String> = fs::read_to_string(&path)
                .unwrap()
                .lines()
                .map(String::from)
                .collect();
            assert_eq!(v[i]["prev"], util::sha256_hex(raw[i - 1].as_bytes()));
        }
        let log = read_log(&path).expect("chain verifies");
        assert_eq!(log.lines.len(), 3);
        assert_eq!(log.session_id.as_deref(), Some("s1"));
    }

    #[test]
    fn an_edited_line_breaks_the_chain() {
        let (repo, data) = repo();
        let r = repo.path();
        for id in ["t1", "t2", "t3"] {
            record_in(
                &hook("s1", "PostToolUse", "Bash", id, "ls", r),
                None,
                None,
                data.path(),
            );
        }
        let path = log_of(r, data.path(), "s1");
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replacen("\"t2\"", "\"tX\"", 1)).unwrap();
        let err = read_log(&path).unwrap_err();
        assert!(err.contains("broken at line 3"), "{err}");
        // A missing middle line is caught the same way.
        let kept: Vec<&str> = text.lines().collect();
        fs::write(&path, format!("{}\n{}\n", kept[0], kept[2])).unwrap();
        assert!(read_log(&path).unwrap_err().contains("broken"));
    }

    #[test]
    fn the_stat_cache_skips_unchanged_files() {
        let (repo, data) = repo();
        let r = repo.path();
        for i in 0..20 {
            fs::write(r.join(format!("m{i}.py")), format!("v = {i}\n")).unwrap();
        }
        // Files written a moment ago are inside the racy window and are hashed again.
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
        for entry in fs::read_dir(r).unwrap().flatten() {
            if entry.path().is_file() {
                let f = File::options().write(true).open(entry.path()).unwrap();
                f.set_modified(old).unwrap();
            }
        }
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t1", "ls", r),
            None,
            None,
            data.path(),
        );
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t2", "ls", r),
            None,
            None,
            data.path(),
        );
        fs::write(r.join("m3.py"), "v = 99\n").unwrap();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t3", "ls", r),
            None,
            None,
            data.path(),
        );
        let v = lines(&log_of(r, data.path(), "s1"));
        assert_eq!(v[0]["rehashed"], 21);
        assert_eq!(v[1]["rehashed"], 0, "{}", v[1]);
        assert_eq!(v[2]["rehashed"], 1);
        assert_eq!(v[2]["changed"][0]["path"], "m3.py");
    }

    #[test]
    fn a_file_changed_inside_the_racy_window_is_not_missed() {
        let (repo, data) = repo();
        let r = repo.path();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t1", "ls", r),
            None,
            None,
            data.path(),
        );
        // Same size, written within the same moment as the first hash.
        fs::write(r.join("a.py"), "print(9)\n").unwrap();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t2", "ls", r),
            None,
            None,
            data.path(),
        );
        let v = lines(&log_of(r, data.path(), "s1"));
        assert_eq!(v[1]["changed"][0]["path"], "a.py");
    }

    #[test]
    fn the_changed_list_is_bounded_and_the_rest_counted() {
        let (repo, data) = repo();
        let r = repo.path();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t1", "ls", r),
            None,
            None,
            data.path(),
        );
        for i in 0..(MAX_CHANGED + 7) {
            fs::write(r.join(format!("f{i:03}.py")), "x\n").unwrap();
        }
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t2", "gen", r),
            None,
            None,
            data.path(),
        );
        let v = lines(&log_of(r, data.path(), "s1"));
        assert_eq!(v[1]["changed"].as_array().unwrap().len(), MAX_CHANGED);
        assert_eq!(v[1]["changed_more"], 7);
    }

    #[test]
    fn commands_are_redacted_and_cut() {
        let (repo, data) = repo();
        let r = repo.path();
        let cmd = format!(
            "API_KEY=sk-abcdefghijklmnopqrstuvwxyz123456 pytest {}",
            "x".repeat(900)
        );
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t1", &cmd, r),
            None,
            None,
            data.path(),
        );
        let text = fs::read_to_string(log_of(r, data.path(), "s1")).unwrap();
        assert!(!text.contains("abcdefghijklmnop"), "{text}");
        assert!(text.contains("[REDACTED]"));
        let v: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert!(v["command"].as_str().unwrap().chars().count() <= MAX_COMMAND_CHARS + 3);
    }

    #[test]
    fn failures_are_swallowed_into_the_log() {
        let (repo, data) = repo();
        let r = repo.path();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t1", "ls", r),
            None,
            None,
            data.path(),
        );
        let before = lines(&log_of(r, data.path(), "s1"))[0]["tree"].clone();
        // Make the scan fail: a contract that cannot be parsed.
        fs::write(r.join("corrobor.toml"), "this is not = valid [toml").unwrap();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t2", "ls", r),
            None,
            None,
            data.path(),
        );
        fs::remove_file(r.join("corrobor.toml")).unwrap();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t3", "ls", r),
            None,
            None,
            data.path(),
        );
        let path = log_of(r, data.path(), "s1");
        let v = lines(&path);
        assert!(
            v[1]["error"].as_str().unwrap().contains("contract"),
            "{}",
            v[1]
        );
        assert!(v[1].get("tree").is_none());
        // The chain holds across the error line, and the next line still diffs against the
        // last tree that was seen.
        assert!(read_log(&path).is_ok());
        assert_eq!(v[2]["tree"], before);
        assert!(v[2].get("baseline").is_none());
        // Garbage input and a directory outside any repository are noted, not raised.
        record_in("not json", None, None, data.path());
        let outside = tempfile::tempdir().unwrap();
        record_in(
            &hook("s9", "Stop", "", "", "", outside.path()),
            None,
            None,
            data.path(),
        );
        let stray = fs::read_to_string(data.path().join("evidence/_unattributed.jsonl")).unwrap();
        assert_eq!(stray.lines().count(), 2, "{stray}");
    }

    #[test]
    fn an_unwritable_data_directory_is_silent() {
        let (repo, data) = repo();
        let blocker = data.path().join("evidence");
        fs::write(&blocker, "a file where a directory should be").unwrap();
        record_in(
            &hook("s1", "Stop", "", "", "", repo.path()),
            None,
            None,
            data.path(),
        );
    }

    #[test]
    fn a_lost_state_file_restarts_the_baseline_but_keeps_the_chain() {
        let (repo, data) = repo();
        let r = repo.path();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t1", "ls", r),
            None,
            None,
            data.path(),
        );
        let path = log_of(r, data.path(), "s1");
        fs::remove_file(path.with_extension("state.json")).unwrap();
        fs::write(r.join("a.py"), "print(5)\n").unwrap();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t2", "ls", r),
            None,
            None,
            data.path(),
        );
        let v = lines(&path);
        assert_eq!(v[1]["baseline"], true);
        assert!(read_log(&path).is_ok());
    }

    #[test]
    fn symlinks_are_not_followed_out_of_the_repository() {
        #[cfg(unix)]
        {
            let (repo, data) = repo();
            let outside = tempfile::tempdir().unwrap();
            fs::write(outside.path().join("secret.py"), "KEY = 1\n").unwrap();
            std::os::unix::fs::symlink(outside.path(), repo.path().join("link")).unwrap();
            std::os::unix::fs::symlink(outside.path().join("secret.py"), repo.path().join("s.py"))
                .unwrap();
            let r = repo.path();
            record_in(
                &hook("s1", "PostToolUse", "Bash", "t1", "ls", r),
                None,
                None,
                data.path(),
            );
            fs::write(outside.path().join("secret.py"), "KEY = 2\n").unwrap();
            record_in(
                &hook("s1", "PostToolUse", "Bash", "t2", "ls", r),
                None,
                None,
                data.path(),
            );
            let v = lines(&log_of(r, data.path(), "s1"));
            assert_eq!(v[0]["files"], 1, "only a.py is in the tree: {}", v[0]);
            assert_eq!(v[1]["changed"].as_array().unwrap().len(), 0);
        }
    }

    #[test]
    fn parallel_recorders_keep_one_chain() {
        let (repo, data) = repo();
        let r = repo.path().to_path_buf();
        let d = data.path().to_path_buf();
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let (r, d) = (r.clone(), d.clone());
                std::thread::spawn(move || {
                    record_in(
                        &hook("s1", "PostToolUse", "Bash", &format!("t{i}"), "ls", &r),
                        None,
                        None,
                        &d,
                    );
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let log = read_log(&log_of(&r, &d, "s1")).expect("chain intact");
        assert_eq!(log.lines.len(), 8);
    }

    #[test]
    fn session_names_are_safe_file_names() {
        assert_eq!(safe_name("abc-123_x"), "abc-123_x");
        let n = safe_name("../../etc/passwd");
        assert!(!n.contains('/') && !n.contains(".."), "{n}");
        assert_ne!(safe_name("a/b"), safe_name("a_b"));
    }

    // -- tying and covering ---------------------------------------------------------------

    /// A session with the given Bash calls (id per call), all finished.
    fn transcript(ids: &[&str]) -> Transcript {
        let mut recs = Vec::new();
        for id in ids {
            recs.push(
                json!({"type":"assistant","sessionId":"s1","message":{"content":[
                {"type":"tool_use","id":id,"name":"Bash","input":{"command":"x"}}]}}),
            );
            recs.push(json!({"type":"user","sessionId":"s1","toolUseResult":{"stdout":"","stderr":"","interrupted":false},
                "message":{"content":[{"type":"tool_result","tool_use_id":id,"content":""}]}}));
        }
        let raw: Vec<String> = recs.iter().map(Value::to_string).collect();
        Transcript::parse_str(&raw.join("\n"))
    }

    /// Write a chained log from (tool id, tree, changed paths) triples.
    fn write_log(dir: &Path, rows: &[(&str, &str, &[&str])]) -> PathBuf {
        let mut prev = GENESIS.to_string();
        let mut out = Vec::new();
        for (i, (id, tree, changed)) in rows.iter().enumerate() {
            let changed: Vec<Value> = changed
                .iter()
                .map(|p| json!({"path": p, "before": "aaaaaaaaaaaaaaaa", "after": "bbbbbbbbbbbbbbbb"}))
                .collect();
            let line = json!({"v":1,"seq":i+1,"ts":"t","session_id":"s1","event":"PostToolUse",
                "tool":"Bash","tool_use_id":id,"tree":tree,"changed":changed,"prev":prev});
            let text = line.to_string();
            prev = util::sha256_hex(text.as_bytes());
            out.push(text);
        }
        let path = dir.join("s1.jsonl");
        fs::write(&path, out.join("\n") + "\n").unwrap();
        path
    }

    fn tie(rows: &[(&str, &str, &[&str])], ids: &[&str]) -> std::result::Result<Tie, String> {
        let dir = tempfile::tempdir().unwrap();
        let log = read_log(&write_log(dir.path(), rows))?;
        Tie::new(log, "log".into(), &transcript(ids), "s1", None)
    }

    #[test]
    fn a_log_is_tied_by_tool_use_id_or_refused() {
        let rows: &[(&str, &str, &[&str])] = &[("a", "T0", &[]), ("b", "T1", &["x.py"])];
        assert!(tie(rows, &["a", "b"]).is_ok());
        // A line naming a call the session never made.
        let err = tie(rows, &["a", "c"]).unwrap_err();
        assert!(err.contains("not in the session record"), "{err}");
        // The log starts after the session did: the first hooked call has no line.
        let err = tie(&[("b", "T1", &[])], &["a", "b"]).unwrap_err();
        assert!(err.contains("starts after the session did"), "{err}");
        // A log for another session.
        let dir = tempfile::tempdir().unwrap();
        let log = read_log(&write_log(dir.path(), rows)).unwrap();
        let err = Tie::new(log, "log".into(), &transcript(&["a", "b"]), "other", None).unwrap_err();
        assert!(err.contains("another") || err.contains("not"), "{err}");
    }

    #[test]
    fn cover_says_when_nothing_differs_and_when_something_does() {
        let t = tie(
            &[
                ("a", "T0", &[]),
                ("b", "T1", &["x.py"]),
                ("c", "T0", &["x.py"]),
            ],
            &["a", "b", "c"],
        )
        .unwrap();
        // Events are numbered in the session: call a is event 1, b is 2, c is 3 (results do not count).
        assert_eq!(t.cover(1, 3), Cover::Usable);
        // The edit in b was undone in c: the tree is the same at the run and at the claim.
        assert_eq!(t.cover(1, 4), Cover::NoChange);
        assert_eq!(t.cover(2, 4), Cover::Usable);
        assert!(t.was_used());
        assert!(t.status().starts_with("used"));
        // Placed changes sit at the call whose line recorded them.
        let placed: Vec<(usize, usize)> = t.placed_changes().iter().map(|c| (c.0, c.1)).collect();
        assert_eq!(placed, vec![(2, 2), (3, 3)]);
    }

    #[test]
    fn cover_refuses_what_it_cannot_speak_for() {
        // The last call before the claim has no line: a change it made would be invisible.
        let t = tie(&[("a", "T0", &[]), ("b", "T0", &[])], &["a", "b", "c"]).unwrap();
        match t.cover(1, 5) {
            Cover::Unusable(why) => assert!(why.contains("no line"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert!(t.status().starts_with("partly used") || t.status().contains("not applied"));
        // The run itself has no line.
        let t = tie(
            &[("a", "T0", &[]), ("c", "T1", &["x.py"])],
            &["a", "b", "c"],
        )
        .unwrap();
        assert!(matches!(t.cover(2, 5), Cover::Unusable(_)));
    }

    #[test]
    fn a_baseline_line_inside_the_interval_cannot_be_compared() {
        let (repo, data) = repo();
        let r = repo.path();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t1", "ls", r),
            None,
            None,
            data.path(),
        );
        let path = log_of(r, data.path(), "s1");
        fs::remove_file(path.with_extension("state.json")).unwrap();
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t2", "ls", r),
            None,
            None,
            data.path(),
        );
        record_in(
            &hook("s1", "PostToolUse", "Bash", "t3", "ls", r),
            None,
            None,
            data.path(),
        );
        let t = Tie::new(
            read_log(&path).unwrap(),
            "log".into(),
            &transcript(&["t1", "t2", "t3"]),
            "s1",
            None,
        )
        .unwrap();
        // From t1 to t3 the interval holds the line that started over.
        assert!(matches!(t.cover(1, 5), Cover::Unusable(_)));
        // From t2 on, the log is whole again.
        assert_eq!(t.cover(2, 5), Cover::NoChange);
    }

    #[test]
    fn a_truncated_list_is_used_only_when_the_trees_agree() {
        let dir = tempfile::tempdir().unwrap();
        let mut prev = GENESIS.to_string();
        let mut text = String::new();
        for (i, (id, tree, more)) in [("a", "T0", 0), ("b", "T1", 9), ("c", "T0", 0)]
            .iter()
            .enumerate()
        {
            let line =
                json!({"v":1,"seq":i+1,"session_id":"s1","event":"PostToolUse","tool":"Bash",
                "tool_use_id":id,"tree":tree,"changed":[],"changed_more":more,"prev":prev})
                .to_string();
            prev = util::sha256_hex(line.as_bytes());
            text.push_str(&line);
            text.push('\n');
        }
        let path = dir.path().join("s1.jsonl");
        fs::write(&path, text).unwrap();
        let t = Tie::new(
            read_log(&path).unwrap(),
            "log".into(),
            &transcript(&["a", "b", "c"]),
            "s1",
            None,
        )
        .unwrap();
        assert_eq!(
            t.cover(1, 3),
            Cover::Unusable("too many files changed to be listed".into())
        );
        assert_eq!(t.cover(1, 5), Cover::NoChange);
    }

    #[test]
    fn the_log_speaks_only_for_files_its_scan_covers() {
        let t = tie(&[("a", "T0", &[])], &["a"]).unwrap();
        assert!(t.in_scope("src/train.py") && t.in_scope("config/app.yaml"));
        assert!(!t.in_scope("README.md") && !t.in_scope("notes.txt"));
        assert!(!t.in_scope(".venv/lib/x.py") && !t.in_scope("node_modules/a/b.js"));
    }
}
