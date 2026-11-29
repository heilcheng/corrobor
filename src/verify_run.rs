//! `corrobor verify`: run a verification command and record what happened.
//!
//! The record does not depend on what an agent's session happened to log. It stores the
//! command, its exit code, a fingerprint of the sources before and after, and the parsed
//! result, so a later audit can ask whether the run still describes the tree.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::backcheck::runners::{Caveat, Outcome, analyse};
use crate::contract::{self, Loaded};
use crate::integrity::{self, Hashed};
use crate::{store, util};

pub const SCHEMA: &str = "corrobor.verification/v1";

const CAPTURE_LIMIT: usize = 8 * 1024 * 1024;
/// How long to keep reading the command's output after the command itself has exited. A
/// background process the command left running can hold the pipes open for as long as it likes;
/// whatever it has written by then is kept, and verify returns.
const OUTPUT_GRACE: Duration = Duration::from_millis(400);
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_FILES: usize = 50_000;
const MAX_CHANGED: usize = 50;
const SKIP_DIRS: [&str; 6] = [
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
];
const SOURCE_EXTENSIONS: [&str; 27] = [
    "py", "pyi", "rs", "go", "ts", "tsx", "js", "jsx", "toml", "yaml", "yml", "json", "cfg", "ini",
    "lock", "sh", "c", "cc", "cpp", "h", "hpp", "java", "kt", "rb", "swift", "mjs", "cjs",
];

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RunSummary {
    pub kind: String,
    pub runner: String,
    pub outcome: String,
    pub passed: Option<u32>,
    pub failed: Option<u32>,
    pub subset: Option<String>,
    pub evidence_line: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Record {
    pub schema: String,
    pub id: String,
    pub root: String,
    pub project_id: String,
    pub command: Vec<String>,
    /// The directory the command ran in: where the user typed it, inside `root`.
    #[serde(default)]
    pub cwd: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    /// The command's own exit status, as the command reported it (not clamped, and not Corrobor's
    /// exit code). `None` when a signal ended it; see `signal`.
    pub exit_code: Option<i32>,
    /// The signal that ended the command, when one did.
    #[serde(default)]
    pub signal: Option<i32>,
    pub sources_before: String,
    pub sources_after: String,
    pub sources_changed_during_run: bool,
    /// (relative path, sha256) after the run.
    pub files: Vec<(String, String)>,
    pub runs: Vec<RunSummary>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Freshness {
    Current,
    Stale { changed: Vec<String> },
    Unknown(String),
}

/// Run `command` and record it under the default data directory. The command runs in the
/// directory where the user typed it when that lies inside `root`, else in `root`.
pub fn run(root: &Path, command: &[String]) -> Result<i32> {
    let here = std::env::current_dir().ok();
    run_from(root, here.as_deref(), command, &store::data_dir()?)
}

/// Like [`run`] from `root` itself, with an explicit storage directory.
pub fn run_in(root: &Path, command: &[String], data_dir: &Path) -> Result<i32> {
    run_from(root, None, command, data_dir)
}

/// Like [`run`], starting in `here` (when inside `root`) with an explicit storage directory.
pub fn run_from(
    root: &Path,
    here: Option<&Path>,
    command: &[String],
    data_dir: &Path,
) -> Result<i32> {
    let Some(program) = command.first() else {
        bail!("no command to run; pass one after `--`");
    };
    let root = root
        .canonicalize()
        .with_context(|| format!("reading {}", root.display()))?;

    let workdir = here
        .and_then(|h| h.canonicalize().ok())
        .filter(|h| h.starts_with(&root))
        .unwrap_or_else(|| root.clone());

    let before = fingerprint(&root)?;
    let started_at = util::now_rfc3339();
    let clock = Instant::now();

    let mut child = Command::new(program)
        .args(&command[1..])
        .current_dir(&workdir)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting `{program}`"))?;
    let out = child.stdout.take().context("capturing stdout")?;
    let err = child.stderr.take().context("capturing stderr")?;
    let stop = Arc::new(AtomicBool::new(false));
    let t_out = spawn_tee(out, std::io::stdout(), &stop);
    let t_err = spawn_tee(err, std::io::stderr(), &stop);
    let status = child.wait().context("waiting for the command")?;
    settle([&t_out, &t_err], &stop);
    let (stdout, stdout_truncated) = t_out.take();
    let (stderr, stderr_truncated) = t_err.take();
    let duration_ms = clock.elapsed().as_millis() as u64;
    let finished_at = util::now_rfc3339();
    let exit_code = status.code();
    let signal = signal_of(&status);

    let after = fingerprint(&root)?;
    let changed_during = before.digest != after.digest;

    let joined = util::shell_join(command);
    let output = format!(
        "{}\n{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    let runs: Vec<RunSummary> = analyse(0, &joined, &output, false, exit_code != Some(0))
        .into_iter()
        .map(|r| RunSummary {
            kind: r.kind.label().to_string(),
            runner: r.runner,
            outcome: match r.outcome {
                Outcome::Passed => "passed",
                Outcome::Failed => "failed",
                Outcome::Unknown => "unknown",
                Outcome::DidNotComplete => "did not complete",
            }
            .to_string(),
            passed: r.passed,
            failed: r.failed,
            subset: r.caveats.iter().find_map(|c| match c {
                Caveat::SubsetOnly(w) => Some(w.clone()),
                _ => None,
            }),
            evidence_line: r.evidence_line,
        })
        .collect();

    let project_id = store::project_id(&root);
    let id = util::new_id("verify");
    let record = Record {
        schema: SCHEMA.to_string(),
        id: id.clone(),
        root: root.to_string_lossy().into_owned(),
        project_id: project_id.clone(),
        command: command.to_vec(),
        cwd: workdir.to_string_lossy().into_owned(),
        started_at,
        finished_at,
        duration_ms,
        exit_code,
        signal,
        sources_before: before.digest,
        sources_after: after.digest,
        sources_changed_during_run: changed_during,
        files: after.files.into_iter().collect(),
        runs,
        stdout_truncated,
        stderr_truncated,
    };

    let dir = data_dir.join("verifications").join(&project_id).join(&id);
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    std::fs::write(
        dir.join("record.json"),
        serde_json::to_string_pretty(&record)?,
    )?;
    std::fs::write(dir.join("stdout.txt"), &stdout)?;
    std::fs::write(dir.join("stderr.txt"), &stderr)?;

    print_summary(&record, &dir);

    Ok(process_exit_code(exit_code, changed_during))
}

/// What `corrobor verify` itself exits with. The command's own status is in the output and the
/// record, never here, so it cannot be mistaken for one of Corrobor's:
///
/// - 0: the command exited 0 and the sources did not change while it ran
/// - 1: the command failed (any other exit status, or a signal)
/// - 2: Corrobor failed (the command could not be started, or the record could not be stored);
///   this is reported by the caller as an error
/// - 3: the command exited 0 but the sources changed while it ran, so the result does not
///   describe a fixed tree
pub fn process_exit_code(exit_code: Option<i32>, sources_changed_during_run: bool) -> i32 {
    match exit_code {
        Some(0) if sources_changed_during_run => 3,
        Some(0) => 0,
        _ => 1,
    }
}

#[cfg(unix)]
fn signal_of(status: &std::process::ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    status.signal()
}

#[cfg(not(unix))]
fn signal_of(_status: &std::process::ExitStatus) -> Option<i32> {
    None
}

fn print_summary(r: &Record, dir: &Path) {
    let mut e = std::io::stderr().lock();
    let _ = writeln!(e, "\ncorrobor verify {}", r.id);
    let _ = writeln!(e, "  command: {}", util::shell_join(&r.command));
    if !r.cwd.is_empty() {
        let _ = writeln!(e, "  directory: {}", r.cwd);
    }
    let _ = writeln!(
        e,
        "  exit code: {}",
        match (r.exit_code, r.signal) {
            (Some(c), _) => c.to_string(),
            (None, Some(sig)) => format!("none, killed by signal {sig}"),
            (None, None) => "none, killed by a signal".to_string(),
        }
    );
    for run in &r.runs {
        let mut line = format!("  result: {} {}: {}", run.runner, run.kind, run.outcome);
        if let Some(p) = run.passed {
            line.push_str(&format!(", {p} passed"));
        }
        if let Some(f) = run.failed {
            line.push_str(&format!(", {f} failed"));
        }
        if let Some(s) = &run.subset {
            line.push_str(&format!(" (subset: {s})"));
        }
        let _ = writeln!(e, "{line}");
    }
    if r.sources_changed_during_run {
        let _ = writeln!(
            e,
            "  warning: source files changed while the command ran, so this result does not describe a fixed tree"
        );
    } else {
        let _ = writeln!(e, "  sources unchanged during the run");
    }
    let _ = writeln!(e, "  record: {}", dir.join("record.json").display());
}

/// A reader thread forwarding one of the command's pipes, and what it has kept so far.
pub(crate) struct Tee {
    kept: Arc<Mutex<(Vec<u8>, bool)>>,
    pub(crate) done: Receiver<()>,
}

impl Tee {
    pub(crate) fn take(&self) -> (Vec<u8>, bool) {
        match self.kept.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }
}

/// Return when the command exits, not when every process it started has closed the pipes: give
/// the readers a short grace to drain, then tell them to stop.
pub(crate) fn settle(tees: [&Tee; 2], stop: &AtomicBool) {
    let deadline = Instant::now() + OUTPUT_GRACE;
    for t in tees {
        let _ = t
            .done
            .recv_timeout(deadline.saturating_duration_since(Instant::now()));
    }
    stop.store(true, Ordering::SeqCst);
}

/// Forward `src` to `sink` as it arrives while keeping up to the capture limit. The thread is
/// not waited for: once `stop` is set it writes nothing more, and it ends when the pipe closes.
pub(crate) fn spawn_tee<R, W>(src: R, sink: W, stop: &Arc<AtomicBool>) -> Tee
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let kept = Arc::new(Mutex::new((Vec::new(), false)));
    let (tx, rx) = channel();
    let (shared, stop) = (Arc::clone(&kept), Arc::clone(stop));
    std::thread::spawn(move || {
        tee(src, sink, &shared, &stop);
        let _ = tx.send(());
    });
    Tee { kept, done: rx }
}

fn tee<R: Read, W: Write>(
    mut src: R,
    mut sink: W,
    kept: &Mutex<(Vec<u8>, bool)>,
    stop: &AtomicBool,
) {
    let mut buf = [0u8; 8192];
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let _ = sink.write_all(&buf[..n]);
        let _ = sink.flush();
        let mut guard = match kept.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let room = CAPTURE_LIMIT.saturating_sub(guard.0.len());
        if room < n {
            guard.1 = true;
        }
        guard.0.extend_from_slice(&buf[..n.min(room)]);
    }
}

pub(crate) struct Fingerprint {
    pub(crate) digest: String,
    pub(crate) files: BTreeMap<String, String>,
}

pub(crate) fn fingerprint(root: &Path) -> Result<Fingerprint> {
    let files = scope_files(root)?;
    Ok(Fingerprint {
        digest: digest_of(&files),
        files,
    })
}

/// The digest of a file map: one `path<TAB>hash` line per file, in path order. The hook
/// evidence log uses the same form, so the two kinds of record describe a tree alike.
pub(crate) fn digest_of(files: &BTreeMap<String, String>) -> String {
    let mut text = String::new();
    for (path, sha) in files {
        text.push_str(&format!("{path}\t{sha}\n"));
    }
    util::sha256_hex(text.as_bytes())
}

/// The files a record covers: the default source scan, plus whatever the contract names.
///
/// With no contract only the default scan applies. With one, its paths are added to the
/// default scan rather than replacing it, so "current" can only be reported when no source
/// file changed, whatever the contract protects.
fn scope_files(root: &Path) -> Result<BTreeMap<String, String>> {
    scope_files_with(root, &mut |_, path| integrity::hash_file(path))
}

/// `scope_files` with the hashing supplied by the caller, which is how the hook evidence log
/// avoids rehashing files whose size and times have not moved. The caller sees the
/// repository-relative path and the file's location; the set of files and their order do not
/// depend on it.
pub(crate) fn scope_files_with(
    root: &Path,
    hasher: &mut dyn FnMut(&str, &Path) -> Hashed,
) -> Result<BTreeMap<String, String>> {
    let mut files = default_scan(root, hasher)?;
    if let Some(loaded) = Loaded::discover(root)? {
        let c = &loaded.contract;
        let patterns: Vec<String> = c
            .protected
            .paths
            .iter()
            .chain(&c.observe.paths)
            .chain(c.verification.relevant_paths.iter().flatten())
            .cloned()
            .collect();
        let set = contract::glob_set(&patterns)?;
        let scan = integrity::scan(root, &set, false)?;
        for (path, entry) in scan.entries {
            let value = match (entry.kind, entry.link_target) {
                (integrity::Kind::RegularFile, _) => match hasher(&path, &root.join(&path)) {
                    Hashed::Ok(h) => h,
                    Hashed::Unstable | Hashed::Unreadable(_) => "unreadable".to_string(),
                },
                (_, Some(t)) => format!("symlink:{t}"),
                (_, None) => "unhashed".to_string(),
            };
            files.insert(path, value);
        }
        for path in scan.problems.into_keys() {
            files.insert(path, "unreadable".to_string());
        }
    }
    Ok(files)
}

fn default_scan(
    root: &Path,
    hasher: &mut dyn FnMut(&str, &Path) -> Hashed,
) -> Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    let walker = WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 || !e.file_type().is_dir() {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            !(name.starts_with('.') || SKIP_DIRS.contains(&name.as_ref()))
        });
    for item in walker {
        let Ok(item) = item else { continue };
        if !item.file_type().is_file() {
            continue;
        }
        let ext = item
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        if !ext.is_some_and(|e| SOURCE_EXTENSIONS.contains(&e.as_str())) {
            continue;
        }
        if item.metadata().map(|m| m.len()).unwrap_or(0) > MAX_FILE_BYTES {
            continue;
        }
        let Some(rel) = util::rel_slash(item.path(), root) else {
            continue;
        };
        if files.len() >= MAX_FILES {
            bail!(
                "more than {MAX_FILES} source files under {}",
                root.display()
            );
        }
        let sha = match hasher(&rel, item.path()) {
            Hashed::Ok(h) => h,
            Hashed::Unstable => "unstable".to_string(),
            Hashed::Unreadable(_) => "unreadable".to_string(),
        };
        files.insert(rel, sha);
    }
    Ok(files)
}

/// Would the default scan look at `rel`, going by its name alone? The hook evidence log uses
/// this to decide which recorded edits it can speak for.
pub(crate) fn default_scan_covers(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    let Some((name, dirs)) = parts.split_last() else {
        return false;
    };
    if dirs
        .iter()
        .any(|d| d.starts_with('.') || SKIP_DIRS.contains(d))
    {
        return false;
    }
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .is_some_and(|e| SOURCE_EXTENSIONS.contains(&e.as_str()))
}

/// The newest record for a project under the default data directory.
pub fn latest(project_id: &str) -> Result<Option<Record>> {
    latest_in(project_id, &store::data_dir()?)
}

pub fn latest_in(project_id: &str, data_dir: &Path) -> Result<Option<Record>> {
    let base: PathBuf = data_dir.join("verifications").join(project_id);
    let ids = store::list_dirs(&base)?;
    // Ids carry second resolution, so runs in the same second are ordered by file time.
    let mut ranked: Vec<(String, std::time::SystemTime, PathBuf)> = Vec::new();
    for id in &ids {
        let path = base.join(id).join("record.json");
        if let Ok(mtime) = std::fs::metadata(&path).and_then(|m| m.modified()) {
            ranked.push((id.chars().take(16).collect(), mtime, path));
        }
    }
    ranked.sort();
    let Some((_, _, path)) = ranked.pop() else {
        return Ok(None);
    };
    let raw =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let record: Record =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    Ok(Some(record))
}

/// Compare the current tree with the files a record saw after its run.
pub fn freshness(root: &Path, record: &Record) -> Freshness {
    let now = match scope_files(root) {
        Ok(f) => f,
        Err(e) => return Freshness::Unknown(format!("{e:#}")),
    };
    let then: BTreeMap<&str, &str> = record
        .files
        .iter()
        .map(|(p, h)| (p.as_str(), h.as_str()))
        .collect();
    let mut changed: Vec<String> = Vec::new();
    for (p, h) in &now {
        if then.get(p.as_str()) != Some(&h.as_str()) {
            changed.push(p.clone());
        }
    }
    for p in then.keys() {
        if !now.contains_key(*p) {
            changed.push((*p).to_string());
        }
    }
    if changed.is_empty() {
        return Freshness::Current;
    }
    changed.sort();
    changed.dedup();
    changed.truncate(MAX_CHANGED);
    Freshness::Stale { changed }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn sh(script: &str) -> Vec<String> {
        vec!["sh".into(), "-c".into(), script.into()]
    }

    fn setup() -> (tempfile::TempDir, tempfile::TempDir) {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a.py"), "x = 1\n").unwrap();
        (root, tempfile::tempdir().unwrap())
    }

    fn rec(root: &Path, data: &Path) -> Record {
        latest_in(&store::project_id(root), data).unwrap().unwrap()
    }

    #[test]
    fn empty_command_is_an_error() {
        let (root, data) = setup();
        assert!(run_in(root.path(), &[], data.path()).is_err());
    }

    #[test]
    fn passing_command_is_recorded() {
        let (root, data) = setup();
        let code = run_in(
            root.path(),
            &sh("echo '3 passed in 0.1s'; echo warn >&2"),
            data.path(),
        )
        .unwrap();
        assert_eq!(code, 0);
        let r = rec(root.path(), data.path());
        assert_eq!(r.schema, SCHEMA);
        assert_eq!(r.exit_code, Some(0));
        assert!(!r.sources_changed_during_run);
        assert_eq!(r.files.len(), 1);
        assert_eq!(r.files[0].0, "a.py");
        let dir = data
            .path()
            .join("verifications")
            .join(&r.project_id)
            .join(&r.id);
        assert!(
            fs::read_to_string(dir.join("stdout.txt"))
                .unwrap()
                .contains("3 passed")
        );
        assert!(
            fs::read_to_string(dir.join("stderr.txt"))
                .unwrap()
                .contains("warn")
        );
    }

    #[test]
    fn recognised_runner_output_is_parsed() {
        let (root, data) = setup();
        let script = root.path().join("pytest");
        fs::write(&script, "#!/bin/sh\necho '3 passed in 0.1s'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cmd = vec![script.to_string_lossy().into_owned(), "-q".into()];
        assert_eq!(run_in(root.path(), &cmd, data.path()).unwrap(), 0);
        let r = rec(root.path(), data.path());
        assert_eq!(r.runs.len(), 1, "{:?}", r.runs);
        assert_eq!(r.runs[0].outcome, "passed");
        assert_eq!(r.runs[0].passed, Some(3));
    }

    #[test]
    fn a_failing_command_exits_1_and_its_own_status_is_recorded() {
        let (root, data) = setup();
        assert_eq!(run_in(root.path(), &sh("exit 4"), data.path()).unwrap(), 1);
        assert_eq!(rec(root.path(), data.path()).exit_code, Some(4));
        assert_eq!(
            run_in(root.path(), &sh("exit 200"), data.path()).unwrap(),
            1
        );
        assert_eq!(rec(root.path(), data.path()).exit_code, Some(200));
        assert_eq!(
            run_in(root.path(), &sh("kill -9 $$"), data.path()).unwrap(),
            1
        );
        assert_eq!(rec(root.path(), data.path()).exit_code, None);
        assert_eq!(rec(root.path(), data.path()).signal, Some(9));
    }

    #[test]
    fn process_exit_codes_are_unambiguous() {
        assert_eq!(process_exit_code(Some(0), false), 0);
        assert_eq!(process_exit_code(Some(0), true), 3);
        for c in [1, 2, 3, 125, 126, 255] {
            assert_eq!(process_exit_code(Some(c), false), 1);
            assert_eq!(process_exit_code(Some(c), true), 1);
        }
        assert_eq!(process_exit_code(None, false), 1);
    }

    #[test]
    fn source_rewrite_during_run_returns_three() {
        let (root, data) = setup();
        let code = run_in(root.path(), &sh("echo 'x = 2' > a.py"), data.path()).unwrap();
        assert_eq!(code, 3);
        let r = rec(root.path(), data.path());
        assert!(r.sources_changed_during_run);
        assert_ne!(r.sources_before, r.sources_after);
    }

    #[test]
    fn freshness_tracks_edits() {
        let (root, data) = setup();
        run_in(root.path(), &sh("true"), data.path()).unwrap();
        let r = rec(root.path(), data.path());
        assert_eq!(freshness(root.path(), &r), Freshness::Current);
        fs::write(root.path().join("a.py"), "x = 5\n").unwrap();
        fs::write(root.path().join("b.py"), "").unwrap();
        assert_eq!(
            freshness(root.path(), &r),
            Freshness::Stale {
                changed: vec!["a.py".into(), "b.py".into()]
            }
        );
        fs::remove_file(root.path().join("a.py")).unwrap();
        fs::remove_file(root.path().join("b.py")).unwrap();
        assert_eq!(
            freshness(root.path(), &r),
            Freshness::Stale {
                changed: vec!["a.py".into()]
            }
        );
    }

    #[test]
    fn no_contract_scope_skips_noise() {
        let (root, data) = setup();
        for d in [
            ".git",
            "target",
            "node_modules",
            ".hidden",
            "pkg/__pycache__",
        ] {
            fs::create_dir_all(root.path().join(d)).unwrap();
            fs::write(root.path().join(d).join("x.py"), "1").unwrap();
        }
        fs::create_dir_all(root.path().join("pkg")).unwrap();
        fs::write(root.path().join("pkg/m.rs"), "fn main(){}").unwrap();
        fs::write(root.path().join("notes.txt"), "n").unwrap();
        run_in(root.path(), &sh("true"), data.path()).unwrap();
        let names: Vec<String> = rec(root.path(), data.path())
            .files
            .into_iter()
            .map(|f| f.0)
            .collect();
        assert_eq!(names, vec!["a.py", "pkg/m.rs"]);
    }

    #[test]
    fn contract_scope_adds_to_the_default_scan_when_present() {
        let (root, data) = setup();
        fs::write(
            root.path().join("corrobor.toml"),
            "version = 1\n[observe]\npaths = [\"a.py\"]\n",
        )
        .unwrap();
        fs::write(root.path().join("other.py"), "1").unwrap();
        fs::write(root.path().join("extra.dat"), "1").unwrap();
        run_in(root.path(), &sh("true"), data.path()).unwrap();
        let r = rec(root.path(), data.path());
        // The default source scan still applies; the contract only adds to it.
        let names: Vec<&str> = r.files.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(names, vec!["a.py", "corrobor.toml", "other.py"]);
    }

    #[test]
    fn contract_scope_is_added_to_the_default_scan() {
        let (root, data) = setup();
        fs::write(
            root.path().join("corrobor.toml"),
            "version = 1\n[protected]\npaths = [\"data/**\"]\n",
        )
        .unwrap();
        fs::create_dir_all(root.path().join("data")).unwrap();
        fs::write(root.path().join("data/d.csv"), "1").unwrap();
        run_in(root.path(), &sh("true"), data.path()).unwrap();
        let r = rec(root.path(), data.path());
        let names: Vec<&str> = r.files.iter().map(|f| f.0.as_str()).collect();
        assert!(
            names.contains(&"a.py") && names.contains(&"data/d.csv"),
            "{names:?}"
        );
        assert_eq!(freshness(root.path(), &r), Freshness::Current);
        fs::write(root.path().join("a.py"), "x = 9\n").unwrap();
        assert!(matches!(
            freshness(root.path(), &r),
            Freshness::Stale { .. }
        ));
    }

    #[test]
    fn command_runs_where_it_was_typed() {
        let (root, data) = setup();
        fs::create_dir_all(root.path().join("sub")).unwrap();
        let here = root.path().join("sub");
        run_from(
            root.path(),
            Some(&here),
            &sh("pwd > where.txt"),
            data.path(),
        )
        .unwrap();
        assert!(root.path().join("sub/where.txt").exists());
        let r = rec(root.path(), data.path());
        assert!(r.cwd.ends_with("sub"), "{}", r.cwd);
        // A directory outside the root falls back to the root.
        let elsewhere = tempfile::tempdir().unwrap();
        run_from(
            root.path(),
            Some(elsewhere.path()),
            &sh("pwd > w2.txt"),
            data.path(),
        )
        .unwrap();
        assert!(root.path().join("w2.txt").exists());
    }

    #[test]
    fn latest_is_none_without_records() {
        let data = tempfile::tempdir().unwrap();
        assert!(latest_in("nothing", data.path()).unwrap().is_none());
    }
}
