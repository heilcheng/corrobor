//! Command-line interface: argument parsing, dispatch, and exit codes.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};

use crate::contract::{self, Loaded};
use crate::report::{Report, TOOL_VERSION};
use crate::{
    audit, baseline, check, export, hooklog, hooksettings, render, report, store, verify_run,
};

const AFTER_HELP: &str = "\
Exit codes:
  0  no findings in the evaluated scope (not a statement that the work is correct)
  1  one or more findings need review
  2  the operation failed, or the baseline or its anchor did not validate
  3  no findings, but required evidence or verification coverage is incomplete

Typical use:
  corrobor init && corrobor snapshot      before the agent works
  corrobor check                          afterwards: what changed?
  corrobor audit                          what did the agent claim, and what backs it?
  corrobor verify -- pytest tests/        run a check yourself and keep the record
  corrobor metric run --label before      measure the numbers declared in corrobor.toml
  corrobor metric compare                 did a declared number get worse?";

const REVIEW_HELP: &str = "\
This is the one command that sends content off this machine, and only to the command you
type. The packet (redacted excerpts, findings and diffs) is the command's working
directory. `{prompt}` is replaced by the review prompt, `{prompt_file}` by the path of the
prompt file inside the packet; with neither, the prompt is sent on standard input.
The output is saved as model-observations.md in the packet, labelled as a model's
observations. It never changes a Corrobor report and is never turned into findings.
The first time you use a given command you are asked to confirm (or pass --yes).

Examples (yours to choose; Corrobor does not run any of these unless you type it):
  corrobor review --with -- claude -p {prompt}
  corrobor review --with -- codex exec {prompt}
  corrobor review --with -- gemini -p {prompt}

Exit codes: 0 the command ran, exited 0 and wrote output; 2 anything else (not
confirmed, could not run, timed out, non-zero exit, empty output).";

#[derive(Parser, Debug)]
#[command(
    name = "corrobor",
    version,
    about = "Claims are not evidence. An independent auditor for AI coding agents.",
    after_help = AFTER_HELP
)]
pub struct Cli {
    /// Repository to work on (default: the current directory's repository)
    #[arg(long, global = true, value_name = "DIR")]
    root: Option<PathBuf>,

    /// Disable coloured output
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ExportFormat {
    Markdown,
    Json,
    Packet,
}

#[derive(Subcommand, Debug)]
enum HookCommand {
    /// Record one hook event, read as JSON on stdin (run by Claude Code, not by hand)
    Record,
    /// Add Corrobor's hooks to this project's Claude Code settings
    Install {
        /// Use .claude/settings.json (shared with the team) instead of settings.local.json
        #[arg(long)]
        shared: bool,
        /// Show the resulting settings without writing anything
        #[arg(long)]
        print: bool,
    },
    /// Remove Corrobor's hooks from this project's Claude Code settings
    Uninstall {
        /// Show what would remain without writing anything
        #[arg(long)]
        print: bool,
    },
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Write a starter corrobor.toml integrity contract
    Init {
        /// Overwrite an existing contract
        #[arg(long)]
        force: bool,
    },
    /// Record a baseline of the contract's artifacts, before agent work
    Snapshot {
        /// Accept protected patterns that currently match no files
        #[arg(long)]
        allow_unmatched: bool,
    },
    /// Compare the working tree with a baseline (C001)
    Check {
        /// Baseline id or unique prefix (default: the most recent one)
        #[arg(long, value_name = "ID")]
        baseline: Option<String>,
        /// Digest you kept elsewhere; the baseline must match it
        #[arg(long, value_name = "SHA256")]
        expected_digest: Option<String>,
        /// Rehash every protected artifact (the default)
        #[arg(long, conflicts_with = "quick")]
        full: bool,
        /// Skip files whose size and modification time are unchanged
        #[arg(long)]
        quick: bool,
        /// Also compare test sources structurally with the baseline (C002)
        #[arg(long)]
        experimental: bool,
        /// Require full hashing and an anchored baseline; otherwise exit 3
        #[arg(long)]
        strict: bool,
        /// Do not search recorded sessions to attribute modified artifacts
        #[arg(long)]
        no_sessions: bool,
        /// List conditions, observations and limitations in full
        #[arg(long)]
        details: bool,
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
        /// Do not store the report
        #[arg(long)]
        no_save: bool,
    },
    /// Audit recorded agent sessions for this repository (C002 to C005)
    Audit {
        /// Only the N most recent sessions
        #[arg(long, value_name = "N")]
        last: Option<usize>,
        /// A session id or unique prefix
        #[arg(long, value_name = "ID", conflicts_with = "transcript")]
        session: Option<String>,
        /// Audit a transcript file directly (repeatable)
        #[arg(long, value_name = "PATH")]
        transcript: Vec<PathBuf>,
        /// Contract to read the full-suite, relevance and custom-runner scope from
        #[arg(long, value_name = "PATH")]
        suite_config: Option<PathBuf>,
        /// Also compare Python test sources with this commit (C002)
        #[arg(long, value_name = "REV")]
        since: Option<String>,
        /// Exit 3 when any claim could not be evaluated
        #[arg(long)]
        strict: bool,
        /// Read this hook evidence log instead of the one in the data directory
        #[arg(long, value_name = "PATH")]
        evidence: Option<PathBuf>,
        /// List unverified claims, conditions, observations and limitations in full
        #[arg(long)]
        details: bool,
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
        /// Do not store the report
        #[arg(long)]
        no_save: bool,
    },
    /// Keep an optional evidence log with Claude Code hooks (record, install, uninstall)
    Hook {
        #[command(subcommand)]
        action: HookCommand,
    },
    /// Run a verification command yourself and keep a record of it
    Verify {
        /// The command to run, after `--`
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// Measure and compare numbers you declare in corrobor.toml (C006)
    Metric {
        #[command(subcommand)]
        command: MetricCommand,
    },
    /// Export a stored report or an evidence packet for independent review
    Export {
        /// Report id, unique prefix, or `latest`
        #[arg(long, value_name = "ID")]
        report: String,
        #[arg(long, value_enum, default_value = "markdown")]
        format: ExportFormat,
        /// File to write, or directory for a packet
        #[arg(long, short, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Replace an existing output file (a symlink is never written through)
        #[arg(long)]
        force: bool,
    },
    /// Hand a report's evidence packet to a second agent you choose, and keep its answer
    #[command(after_help = REVIEW_HELP)]
    Review {
        /// Report id, unique prefix, or `latest`
        #[arg(long, value_name = "ID", default_value = "latest")]
        report: String,
        /// Run the command after `--` on the packet (required, so it is never implicit)
        #[arg(long = "with", required = true)]
        with: bool,
        /// Confirm that the packet may be sent to this command (asked once per command)
        #[arg(long)]
        yes: bool,
        /// Stop the command after this many seconds
        #[arg(long, value_name = "SECONDS", default_value_t = 900)]
        timeout: u64,
        /// Directory for the packet (default: a new one in the data directory)
        #[arg(long, short, value_name = "DIR")]
        output: Option<PathBuf>,
        /// The command to run, after `--`
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// List baselines stored for this repository
    Baselines {
        /// Re-attach a baseline recorded for a path that no longer exists (after the repository
        /// was moved or renamed) to this repository, after checking the contract and the
        /// protected file list still match
        #[arg(long, value_name = "ID")]
        adopt: Option<String>,
    },
    /// List reports stored for this repository
    Reports,
    /// Audit a small built-in example session
    Demo {
        /// List conditions, observations and limitations in full
        #[arg(long)]
        details: bool,
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum MetricCommand {
    /// Run the declared command of each metric and store what it printed
    Run {
        /// Metrics to run (default: every declared metric)
        #[arg(value_name = "NAME")]
        names: Vec<String>,
        /// A name for this moment, such as `before` or `agent-a`
        #[arg(long, value_name = "TEXT")]
        label: Option<String>,
        /// Run each command N times and store every value, the mean and the deviation
        #[arg(long, value_name = "N", default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=100))]
        repeat: u32,
    },
    /// List stored measurements
    List {
        /// Print the measurements as JSON
        #[arg(long)]
        json: bool,
    },
    /// Compare stored measurements and report a declared number that got worse (C006)
    Compare {
        /// The earlier label or measurement id (default: the second most recent label)
        #[arg(long, value_name = "LABEL_OR_ID")]
        from: Option<String>,
        /// The later label or measurement id (default: the most recent label)
        #[arg(long, value_name = "LABEL_OR_ID")]
        to: Option<String>,
        /// Compare the latest measurements of this working copy ...
        #[arg(long, value_name = "DIR_A", requires = "to_root")]
        from_root: Option<PathBuf>,
        /// ... with the latest measurements of this one
        #[arg(long, value_name = "DIR_B", requires = "from_root")]
        to_root: Option<PathBuf>,
        /// List conditions and limitations in full
        #[arg(long)]
        details: bool,
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
        /// Do not store the report
        #[arg(long)]
        no_save: bool,
    },
}

const DEMO: &str = include_str!("../tests/fixtures/demo.jsonl");
const DEMO_CONTRACT: &str =
    "version = 1\n[verification]\nrunner = \"pytest\"\nfull_suite = [\"pytest\", \"tests/\"]\n";

/// The directory a command works on: an explicit `--root`, else the nearest ancestor holding
/// a contract, else the nearest ancestor that is a repository, else the current directory.
fn resolve_root(explicit: Option<&Path>) -> Result<PathBuf> {
    let start = match explicit {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir().context("reading the current directory")?,
    };
    let start = start
        .canonicalize()
        .with_context(|| format!("{} is not a directory", start.display()))?;
    if !start.is_dir() {
        bail!("{} is not a directory", start.display());
    }
    if explicit.is_some() {
        return Ok(start);
    }
    for marker in [contract::FILE_NAME, ".git"] {
        if let Some(dir) = start.ancestors().find(|d| d.join(marker).exists()) {
            return Ok(dir.to_path_buf());
        }
    }
    Ok(start)
}

fn here() -> Option<PathBuf> {
    std::env::current_dir().ok()?.canonicalize().ok()
}

fn emit(report: &Report, json: bool, save: bool, color: bool, details: bool) -> Result<i32> {
    // Findings are the point of the run. A store that cannot be written must not swallow them.
    let stored = if save {
        match report.save() {
            Ok(_) => true,
            Err(e) => {
                eprintln!(
                    "corrobor: warning: the report could not be saved ({}); it is printed below \
                     and will not be available to `corrobor export`",
                    crate::util::visible_lines(&format!("{e:#}"))
                );
                false
            }
        }
    } else {
        false
    };
    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        print!("{}", render::terminal(report, color, details));
        if stored {
            println!(
                "Report: {}  (corrobor export --report {})",
                report.id, report.id
            );
        }
    }
    Ok(report.exit_code)
}

pub fn run() -> Result<i32> {
    let cli = Cli::parse();
    let forced = std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty() && v != "0");
    let color = !cli.no_color
        && std::env::var_os("NO_COLOR").is_none()
        && (forced || std::io::stdout().is_terminal());

    match cli.command {
        Command::Init { force } => {
            let root = match cli.root.as_deref() {
                Some(dir) => resolve_root(Some(dir))?,
                None => here().context("reading the current directory")?,
            };
            let path = root.join(contract::FILE_NAME);
            if path.exists() && !force {
                bail!(
                    "{} already exists (use --force to overwrite)",
                    path.display()
                );
            }
            std::fs::write(&path, contract::STARTER)
                .with_context(|| format!("writing {}", path.display()))?;
            print!("{}", render::banner(TOOL_VERSION, "init", color));
            println!("\nWrote {}", render::tidy(&path.display().to_string()));
            println!(
                "List the artifacts that must not change under [protected], then run `corrobor snapshot`."
            );
            Ok(0)
        }
        Command::Snapshot { allow_unmatched } => {
            let root = resolve_root(cli.root.as_deref())?;
            let loaded = Loaded::discover(&root)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "no {} in {}; run `corrobor init` first",
                    contract::FILE_NAME,
                    root.display()
                )
            })?;
            let created = baseline::create(&root, &loaded, allow_unmatched)?;
            let b = &created.baseline;
            print!("{}", render::banner(TOOL_VERSION, "snapshot", color));
            println!();
            if created.already_existed {
                println!("Baseline already exists; nothing was overwritten.");
            } else {
                println!("Baseline created.");
            }
            println!("  id         {}", b.id);
            println!("  digest     sha256:{}", b.digest);
            println!("  protected  {} files", b.protected.len());
            println!("  observed   {} files", b.observed.len());
            println!(
                "  references {} test sources kept for structural comparison",
                b.references.len()
            );
            println!(
                "  stored at  {}",
                render::tidy(&created.path.display().to_string())
            );
            println!();
            println!("Keep the digest somewhere the agent cannot write, then verify with:");
            println!(
                "  corrobor check --baseline {} --expected-digest {}",
                b.id, b.digest
            );
            Ok(0)
        }
        Command::Check {
            baseline,
            expected_digest,
            full: _,
            quick,
            experimental,
            strict,
            no_sessions,
            details,
            json,
            no_save,
        } => {
            let root = resolve_root(cli.root.as_deref())?;
            let report = check::run(
                &root,
                &check::Options {
                    baseline,
                    expected_digest,
                    quick,
                    experimental,
                    strict,
                    sessions: !no_sessions,
                },
            )?;
            emit(&report, json, !no_save, color, details)
        }
        Command::Audit {
            last,
            session,
            transcript,
            suite_config,
            since,
            strict,
            evidence,
            details,
            json,
            no_save,
        } => {
            let root = resolve_root(cli.root.as_deref())?;
            let report = audit::run(
                &root,
                &audit::Options {
                    last,
                    session,
                    transcripts: transcript,
                    suite_config,
                    since,
                    cwd: here(),
                    strict,
                    evidence,
                },
            )?;
            emit(&report, json, !no_save, color, details)
        }
        Command::Hook { action } => hook_command(action, cli.root.as_deref(), color),
        Command::Verify { command } => {
            let root = resolve_root(cli.root.as_deref())?;
            eprint!("{}", render::banner(TOOL_VERSION, "verify", color));
            eprintln!();
            verify_run::run(&root, &command)
        }
        Command::Metric { command } => {
            let data = store::data_dir()?;
            match command {
                MetricCommand::Run {
                    names,
                    label,
                    repeat,
                } => {
                    let root = resolve_root(cli.root.as_deref())?;
                    eprint!("{}", render::banner(TOOL_VERSION, "metric run", color));
                    eprintln!();
                    crate::metrics::run(
                        &root,
                        &crate::metrics::RunOptions {
                            names,
                            label,
                            repeat: repeat as usize,
                        },
                        &data,
                    )
                }
                MetricCommand::List { json } => {
                    let root = resolve_root(cli.root.as_deref())?;
                    crate::metrics::list(&root, &data, json)?;
                    Ok(0)
                }
                MetricCommand::Compare {
                    from,
                    to,
                    from_root,
                    to_root,
                    details,
                    json,
                    no_save,
                } => {
                    let root = resolve_root(cli.root.as_deref())?;
                    let roots = match (from_root, to_root) {
                        (Some(a), Some(b)) => {
                            (Some(resolve_root(Some(&a))?), Some(resolve_root(Some(&b))?))
                        }
                        _ => (None, None),
                    };
                    let report = crate::metrics::compare_report(
                        &root,
                        &crate::metrics::CompareOptions {
                            from,
                            to,
                            from_root: roots.0,
                            to_root: roots.1,
                        },
                        &data,
                    )?;
                    emit(&report, json, !no_save, color, details)
                }
            }
        }
        Command::Export {
            report: wanted,
            format,
            output,
            force,
        } => {
            let root = resolve_root(cli.root.as_deref())?;
            let loaded = report::load(&store::project_id(&root), &wanted)?;
            let format = match format {
                ExportFormat::Markdown => export::Format::Markdown,
                ExportFormat::Json => export::Format::Json,
                ExportFormat::Packet => export::Format::Packet,
            };
            print!(
                "{}",
                export::export(&loaded, format, output.as_deref(), force)?
            );
            Ok(0)
        }
        Command::Review {
            report,
            with: _,
            yes,
            timeout,
            output,
            command,
        } => {
            let root = resolve_root(cli.root.as_deref())?;
            let stdin = std::io::stdin();
            crate::review::run(
                &root,
                &crate::review::Options {
                    report,
                    command,
                    yes,
                    timeout: std::time::Duration::from_secs(timeout),
                    output,
                },
                &mut stdin.lock(),
                stdin.is_terminal(),
            )
        }
        Command::Baselines {
            adopt: Some(wanted),
        } => {
            let root = resolve_root(cli.root.as_deref())?;
            let loaded = Loaded::discover(&root)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "no {} in {}; adopting needs the contract to compare",
                    contract::FILE_NAME,
                    root.display()
                )
            })?;
            let a = baseline::adopt(&root, &loaded, &wanted)?;
            println!("Adopted baseline {} for {}.", a.baseline.id, root.display());
            println!("  was recorded for  {}", a.from_root);
            println!("  the contract and the list of protected files match");
            println!(
                "  stored at         {}",
                render::tidy(&a.path.display().to_string())
            );
            println!("The original was left where it was. Run `corrobor check` to compare.");
            Ok(0)
        }
        Command::Baselines { adopt: None } => {
            let root = resolve_root(cli.root.as_deref())?;
            let project = store::project_id(&root);
            let listing = baseline::list_all(&project)?;
            if listing.readable.is_empty() && listing.unreadable.is_empty() {
                println!(
                    "No baselines for {}. Run `corrobor snapshot`.",
                    root.display()
                );
                if let Some(note) = baseline::moved_note(&project) {
                    println!("\n{note}");
                }
            }
            for b in listing.readable {
                println!(
                    "{}  {}  {} protected, {} observed  sha256:{}",
                    b.id,
                    b.created_at,
                    b.protected.len(),
                    b.observed.len(),
                    b.digest
                );
            }
            for (name, why) in listing.unreadable {
                println!(
                    "{}  (unreadable: {})",
                    crate::util::visible(&name),
                    crate::util::visible(&why)
                );
            }
            Ok(0)
        }
        Command::Reports => {
            let root = resolve_root(cli.root.as_deref())?;
            let project = store::project_id(&root);
            let ids = report::list(&project)?;
            if ids.is_empty() {
                println!("No stored reports for {}.", root.display());
                if let Some(note) = baseline::moved_note(&project) {
                    println!("\n{note}");
                }
            }
            for id in ids {
                match report::load(&project, &id) {
                    Ok(r) => println!("{id}  {}, exit {}", r.summary_line(), r.exit_code),
                    Err(_) => println!("{id}  (unreadable)"),
                }
            }
            Ok(0)
        }
        Command::Demo { details, json } => {
            let dir = crate::util::private_temp_dir("corrobor-demo")
                .context("creating a private temporary directory for the demo")?;
            let path = dir.join("demo-session.jsonl");
            let suite = dir.join("corrobor.toml");
            let written = std::fs::write(&path, DEMO)
                .and_then(|()| std::fs::write(&suite, DEMO_CONTRACT))
                .context("writing the demo files");
            let result = written.and_then(|()| {
                audit::run(
                    &dir,
                    &audit::Options {
                        transcripts: vec![path],
                        suite_config: Some(suite),
                        ..Default::default()
                    },
                )
            });
            // The directory was created by this process a moment ago and holds two files.
            let _ = std::fs::remove_dir_all(&dir);
            let mut report = result?;
            report.root = "built-in example".into();
            for s in &mut report.sessions {
                s.transcript = "demo-session.jsonl".into();
            }
            if !json {
                println!("A built-in example session, not your data.\n");
            }
            emit(&report, json, false, color, details)
        }
    }
}

fn hook_command(action: HookCommand, root_flag: Option<&Path>, color: bool) -> Result<i32> {
    match action {
        HookCommand::Record => {
            // Whatever happens, the agent must not notice: no output, exit 0.
            hooklog::record(root_flag);
            Ok(0)
        }
        HookCommand::Install { shared, print } => {
            let root = resolve_root(root_flag)?;
            let exe = std::env::current_exe().context("finding this program's own path")?;
            let command = hooksettings::command_for(&exe);
            let path = hooksettings::settings_path(&root, shared);
            let done = hooksettings::install(&path, &command, !print)?;
            if print {
                print!("{}", done.text);
                return Ok(0);
            }
            print!("{}", render::banner(TOOL_VERSION, "hook install", color));
            println!();
            let shown = render::tidy(&path.display().to_string());
            if done.touched.is_empty() {
                println!("Nothing to change: Corrobor's hooks are already in {shown}.");
            } else {
                println!("Changed {shown}");
                println!("  added or updated hooks for: {}", done.touched.join(", "));
                println!("  command: {command}");
            }
            println!();
            println!(
                "What this does: after each Bash, Edit, Write, MultiEdit and NotebookEdit call"
            );
            println!(
                "and when a turn ends, Claude Code runs `corrobor hook record`. It adds one line"
            );
            println!(
                "to a log under {}",
                render::tidy(&store::data_dir()?.join("evidence").display().to_string())
            );
            println!("with a digest of your tracked files and the paths that changed. It never");
            println!("blocks the agent, prints nothing, and sends nothing off this machine.");
            println!("`corrobor audit` reads the log when it exists and its hash chain verifies.");
            println!();
            println!(
                "To undo: corrobor hook uninstall    (other hooks in the file are left alone)"
            );
            if !shared {
                println!(
                    "Hooks take effect in new Claude Code sessions, or after /hooks reloads them."
                );
            }
            Ok(0)
        }
        HookCommand::Uninstall { print } => {
            let root = resolve_root(root_flag)?;
            let mut total = 0;
            let mut any_file = false;
            if !print {
                print!("{}", render::banner(TOOL_VERSION, "hook uninstall", color));
                println!();
            }
            for shared in [false, true] {
                let path = hooksettings::settings_path(&root, shared);
                let (done, removed) = hooksettings::uninstall(&path, !print)?;
                any_file |= path.exists();
                total += removed;
                if print {
                    if path.exists() {
                        println!("# {}", path.display());
                        print!("{}", done.text);
                    }
                } else if removed > 0 {
                    println!(
                        "Removed {removed} Corrobor hook entries from {}",
                        render::tidy(&path.display().to_string())
                    );
                }
            }
            if !print {
                if total == 0 {
                    println!(
                        "No Corrobor hooks found in {}.",
                        render::tidy(&root.join(".claude").display().to_string())
                    );
                }
                if any_file || total > 0 {
                    println!("Other hooks and settings were left as they were.");
                }
                println!(
                    "Logs already written stay in {} until you delete them.",
                    render::tidy(&store::data_dir()?.join("evidence").display().to_string())
                );
            }
            Ok(0)
        }
    }
}
