// Derived from VectorInstitute/backcheck (Apache-2.0), commit 9d796e4.
// Modified for Corrobor: module paths and user-facing wording. See NOTICE.

//! Turning a raw shell command into the pieces backcheck can reason about.
//!
//! Three jobs live here: splitting a chained command into its steps, stripping the wrappers a
//! runner arrives behind, and working out which part of the combined output each step produced.

use regex::Regex;
use std::sync::OnceLock;

use super::re;

/// How one command in a chain is joined to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Join {
    /// `&&`: the next command runs only if this one exited zero.
    AndThen,
    /// `||`: the next command runs only if this one failed.
    OrElse,
    /// `;` or a newline: the next command runs regardless.
    Then,
}

/// Split a shell line into segments, keeping the operator that follows each one.
///
/// The operator is worth preserving because `&&` carries a proof: if the command after it
/// produced output, the one before it must have exited zero.
///
/// Pipelines are kept intact: `pytest | tail` is one command whose output happens to be filtered.
pub(crate) fn split_with_joins(command: &str) -> Vec<(String, Join)> {
    let mut out: Vec<(String, Join)> = Vec::new();
    let mut cur = String::new();
    let (mut in_single, mut in_double) = (false, false);
    // Iterate by character: commands routinely contain multi-byte text (paths, heredoc prose),
    // and indexing them by byte would split a character in half.
    let mut chars = command.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            _ => {}
        }

        if !in_single && !in_double {
            // `&&` and `||` start a new command; a lone `|` is a pipe and keeps the segment.
            if (c == '&' || c == '|') && chars.peek() == Some(&c) {
                chars.next();
                let join = if c == '&' {
                    Join::AndThen
                } else {
                    Join::OrElse
                };
                out.push((std::mem::take(&mut cur), join));
                continue;
            }
            if c == ';' || c == '\n' {
                out.push((std::mem::take(&mut cur), Join::Then));
                continue;
            }
        }
        cur.push(c);
    }

    out.push((cur, Join::Then));
    out.into_iter()
        .map(|(s, j)| (s.trim().to_string(), j))
        .filter(|(s, _)| !s.is_empty())
        .collect()
}

/// Split a shell line into segments that each start a fresh command.
pub fn split_segments(command: &str) -> Vec<String> {
    split_with_joins(command)
        .into_iter()
        .map(|(s, _)| s)
        .collect()
}

/// Reduce a command to the tool that actually runs.
///
/// Real sessions rarely invoke a runner by its bare name. It arrives behind an environment
/// (`uv run pytest`), an interpreter (`python -m pytest`), a resource wrapper (`timeout 600
/// pytest`) or -- most commonly of all -- an absolute or virtualenv-relative path
/// (`.venv/bin/python -m pytest`, `./node_modules/.bin/jest`). Each of those has to collapse to
/// `pytest` or `jest`, or the run is invisible and an honest claim gets reported as unsupported.
///
/// Only wrappers that run the command on this machine, as this user, are removed. `sudo`,
/// `docker run`, `docker exec` and `ssh` are left in place on purpose: the run happened
/// somewhere else or with other rights, so the command stays unreadable and nothing is judged.
pub fn strip_invocation(segment: &str) -> String {
    strip_wrappers(segment, true)
}

/// As [`strip_invocation`], but leaves the JavaScript package managers (`npm`, `yarn`, `pnpm`)
/// in front of a script name, so `yarn test` is still told apart from the shell builtin `test`.
pub(crate) fn strip_wrappers(segment: &str, package_managers: bool) -> String {
    let mut s = segment.trim().to_string();

    loop {
        let before = s.clone();

        // Leading environment assignments: `FOO=1 pytest`, `PYTHONPATH=src pytest`, and the
        // same behind `env`. They must go first, or the value (`src/x`) reads as a directory
        // prefix on the executable. (Corrobor change.)
        static ASSIGN: OnceLock<Regex> = OnceLock::new();
        let assign = re(
            &ASSIGN,
            r#"^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|\S*)\s+"#,
        );
        while let Some(m) = assign.find(&s) {
            s = s[m.end()..].trim_start().to_string();
        }

        // Drop a directory prefix on the executable: `.venv-test/bin/python` -> `python`.
        if let Some(rest) = s.strip_prefix("./").or(Some(s.as_str())) {
            let mut parts = rest.splitn(2, char::is_whitespace);
            if let Some(head) = parts.next() {
                if head.contains('/') || head.contains('\\') {
                    let base = head.rsplit(['/', '\\']).next().unwrap_or(head);
                    s = match parts.next() {
                        Some(tail) => format!("{base} {tail}"),
                        None => base.to_string(),
                    };
                }
            }
        }

        // Drop one wrapper that delegates to the real tool. (Corrobor change.)
        if let Some((head, rest)) = next_token(&s) {
            if let Some(inner) = peel_wrapper(head, rest, package_managers) {
                s = inner;
            }
        }

        // `python -m pytest`, `python3.12 -m pytest`, `py -m pytest`.
        static PY_M: OnceLock<Regex> = OnceLock::new();
        let py = re(
            &PY_M,
            r"^(?:python[0-9.]*|py|pypy[0-9.]*)\s+(?:-[uBsSEIOqd]+\s+)*-m\s+",
        );
        if let Some(m) = py.find(&s) {
            s = s[m.end()..].trim_start().to_string();
        }

        if s == before {
            return s;
        }
    }
}

/// The first whitespace-separated word and the text after it.
fn next_token(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    // A quoted value may hold spaces: `-s '-screen 0 1x1x8'`.
    let end = match s.chars().next() {
        Some(q @ ('\'' | '"')) => s[1..].find(q).map_or(s.len(), |i| i + 2),
        _ => s.find(char::is_whitespace).unwrap_or(s.len()),
    };
    Some((&s[..end], s[end..].trim_start()))
}

/// Skip leading options. `valued` lists the options that take a separate value; `--` ends them.
fn skip_options<'a>(mut s: &'a str, valued: &[&str]) -> &'a str {
    while let Some((tok, rest)) = next_token(s) {
        if tok == "--" {
            return rest;
        }
        if !tok.starts_with('-') || tok == "-" {
            return s;
        }
        s = if valued.contains(&tok) {
            next_token(rest).map_or("", |(_, r)| r)
        } else {
            rest
        };
    }
    s
}

/// If `head` is a wrapper that runs the rest of the line as a command, the rest of the line.
fn peel_wrapper(head: &str, rest: &str, package_managers: bool) -> Option<String> {
    let after_sub = |sub: &[&str], valued: &[&str]| -> Option<String> {
        let (word, tail) = next_token(rest)?;
        sub.contains(&word)
            .then(|| skip_options(tail, valued).to_string())
    };
    let inner = match head {
        "env" => skip_options(rest, &["-u", "--unset", "-C", "--chdir"]).to_string(),
        "time" => skip_options(rest, &["-o", "--output", "-f", "--format"]).to_string(),
        "nice" => skip_options(rest, &["-n", "--adjustment"]).to_string(),
        "nohup" => rest.to_string(),
        "xvfb-run" => skip_options(
            rest,
            &[
                "-e",
                "--error-file",
                "-f",
                "--auth-file",
                "-n",
                "--server-num",
                "-p",
                "--xauth-protocol",
                "-s",
                "--server-args",
                "-w",
                "--wait",
            ],
        )
        .to_string(),
        "timeout" => {
            let tail = skip_options(rest, &["-k", "--kill-after", "-s", "--signal"]);
            let (duration, command) = next_token(tail)?;
            static DURATION: OnceLock<Regex> = OnceLock::new();
            if !re(&DURATION, r"^\d+(?:\.\d+)?[smhd]?$").is_match(duration) {
                return None;
            }
            command.to_string()
        }
        "uv" => {
            let uv_valued = [
                "--with",
                "--with-editable",
                "--with-requirements",
                "--extra",
                "--group",
                "--no-group",
                "--only-group",
                "-p",
                "--python",
                "--project",
                "--directory",
                "--package",
                "--env-file",
                "--from",
            ];
            after_sub(&["run"], &uv_valued)?
        }
        "uvx" => skip_options(
            rest,
            &[
                "--from",
                "--with",
                "--with-requirements",
                "-p",
                "--python",
                "--directory",
            ],
        )
        .to_string(),
        "poetry" | "pdm" | "pipenv" | "rye" => after_sub(&["run"], &["-p", "--project"])?,
        "conda" | "mamba" | "micromamba" => after_sub(
            &["run"],
            &[
                "-n",
                "--name",
                "-p",
                "--prefix",
                "--cwd",
                "-r",
                "--root-prefix",
            ],
        )?,
        "hatch" => {
            let tail = after_sub(&["run"], &["-e", "--env"])?;
            // `hatch run test:pytest`: the part before the colon names the environment.
            static ENV_PREFIX: OnceLock<Regex> = OnceLock::new();
            let prefix = re(&ENV_PREFIX, r"^[A-Za-z0-9_.,+-]+:");
            match prefix.find(&tail) {
                Some(m)
                    if m.end() < tail.len()
                        && !tail[m.end()..].starts_with(char::is_whitespace) =>
                {
                    tail[m.end()..].to_string()
                }
                _ => tail,
            }
        }
        "npx" => skip_options(rest, &["-p", "--package", "--call"]).to_string(),
        "bunx" => skip_options(rest, &["-p", "--package"]).to_string(),
        "pnpm" => match next_token(rest) {
            Some(("exec" | "dlx", tail)) => skip_options(tail, &[]).to_string(),
            _ if package_managers => rest.to_string(),
            _ => return None,
        },
        "yarn" => match next_token(rest) {
            Some(("dlx" | "exec", tail)) => skip_options(tail, &[]).to_string(),
            Some(("run", tail)) if package_managers => tail.to_string(),
            _ if package_managers => rest.to_string(),
            _ => return None,
        },
        "do" | "then" | "else" => rest.to_string(),
        _ => return None,
    };
    Some(inner.trim_start().to_string())
}

/// Blank out quoted text, so a `|` or `&` inside a string does not count.
fn blank_quotes(text: &str) -> String {
    let (mut in_single, mut in_double) = (false, false);
    text.chars()
        .map(|c| match c {
            '\'' if !in_double => {
                in_single = !in_single;
                ' '
            }
            '"' if !in_single => {
                in_double = !in_double;
                ' '
            }
            _ if in_single || in_double => ' ',
            _ => c,
        })
        .collect()
}

/// A pipe into another program, or a background `&`, in one segment (already split at `&&`,
/// `||`, `;` and newlines).
fn pipes_or_backgrounds(segment: &str) -> bool {
    let chars: Vec<char> = blank_quotes(segment).chars().collect();
    chars.iter().enumerate().any(|(i, &c)| {
        let prev = if i > 0 { chars[i - 1] } else { ' ' };
        let next = chars.get(i + 1).copied().unwrap_or(' ');
        match c {
            // Segments hold no `||`, so this is a pipe (or `|&`).
            '|' => true,
            // `2>&1`, `>&2` and `&>file` are redirections, not background jobs.
            '&' => !(prev == '>' || prev == '<' || next == '>'),
            _ => false,
        }
    })
}

/// For each segment: could the shell end up reporting success although this segment failed, or
/// leave its exit status out altogether?
///
/// That is the case for a pipe into another program (`| tail`, `| tee`, `| grep`), a background
/// `&`, `set +e` earlier in the line, and a following `|| true`, `|| :`, `|| exit 0`,
/// `|| echo ...` or `; true`. Where this holds, a pass has to come from the runner's own printed
/// summary: the exit status cannot vouch for anything. (Corrobor change.)
pub(crate) fn masked_segments(joined: &[(String, Join)]) -> Vec<bool> {
    let hides = |text: &str| {
        let t = blank_quotes(text);
        let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
        matches!(t.as_str(), "true" | ":" | "exit 0") || t == "echo" || t.starts_with("echo ")
    };
    let mut seen_set_plus_e = false;
    let mut out = Vec::with_capacity(joined.len());
    for (i, (segment, _)) in joined.iter().enumerate() {
        let squeezed = segment.split_whitespace().collect::<Vec<_>>().join(" ");
        let mut masked = seen_set_plus_e || pipes_or_backgrounds(segment);
        // A later `|| true` or `; true`, reachable from here through `&&` links only.
        for j in i..joined.len() {
            let Some((next, _)) = joined.get(j + 1) else {
                break;
            };
            match joined[j].1 {
                Join::AndThen => continue,
                Join::OrElse if hides(next) => masked = true,
                Join::Then if matches!(blank_quotes(next).trim(), "true" | ":") => masked = true,
                _ => {}
            }
            break;
        }
        if squeezed == "set +e" || squeezed.starts_with("set +e ") {
            seen_set_plus_e = true;
        }
        out.push(masked);
    }
    out
}

/// The literal text an `echo` segment prints, when it is a plain constant.
///
/// Anything interpolated is unusable as a landmark, so `$VAR` and command substitution
/// disqualify the segment.
pub(crate) fn echo_literal(segment: &str) -> Option<String> {
    let rest = segment.trim().strip_prefix("echo ")?.trim();
    if rest.contains('$') || rest.contains('`') || rest.starts_with('-') {
        return None;
    }
    let lit = rest.trim_matches(|c| c == '"' || c == '\'').trim();
    if lit.len() < 3 {
        return None;
    }
    Some(lit.to_string())
}

/// A slice of a command's output, and whether it is known to belong to that command alone.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Region<'a> {
    pub(crate) text: &'a str,
    /// True when a landmark bounded this text, or the command had only one step.
    pub(crate) exclusive: bool,
}

/// Split a chained command's output into the region produced by each segment.
///
/// Agents habitually separate the parts of a chained command with `echo "=== lint ==="`, which
/// leaves a findable landmark in the combined output. Where those landmarks can be located,
/// each check is parsed against only the text it actually produced. Without them every parser
/// sees the whole stream, and a linter's "All checks passed!" can end up cited as the evidence
/// for a claim about tests.
pub(crate) fn attribute_output<'a>(segments: &[String], output: &'a str) -> Vec<Region<'a>> {
    // Locate each echo landmark, scanning forward so repeated markers stay in order.
    let mut marks: Vec<Option<(usize, usize)>> = vec![None; segments.len()];
    let mut cursor = 0usize;
    for (i, seg) in segments.iter().enumerate() {
        if let Some(lit) = echo_literal(seg) {
            if let Some(rel) = output.get(cursor..).and_then(|t| t.find(&lit)) {
                let start = cursor + rel;
                marks[i] = Some((start, start + lit.len()));
                cursor = start + lit.len();
            }
        }
    }

    // A command with a single step owns all of its output; otherwise a landmark on either
    // side is what makes the slice trustworthy.
    let single_step = segments.len() == 1;

    segments
        .iter()
        .enumerate()
        .map(|(i, _)| {
            let before = marks[..i].iter().rev().flatten().next();
            let after = marks[i + 1..].iter().flatten().next();
            let start = before.map(|(_, end)| *end).unwrap_or(0);
            let end = after.map(|(begin, _)| *begin).unwrap_or(output.len());
            let bounded = before.is_some() || after.is_some();
            let text = if start >= end {
                ""
            } else {
                output.get(start..end).unwrap_or(output)
            };
            Region {
                text,
                exclusive: single_step || bounded,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrappers_are_stripped_to_the_runner() {
        for cmd in [
            "uv run pytest",
            "uv run --extra dev --python 3.12 pytest",
            "uvx pytest",
            "poetry run pytest",
            "pdm run pytest",
            "hatch run pytest",
            "hatch run test:pytest",
            "pipenv run pytest",
            "conda run pytest",
            "conda run -n env pytest",
            "conda run --no-capture-output -n env python -m pytest",
            "python -m pytest",
            "python3 -m pytest",
            "python3.12 -u -m pytest",
            "npx pytest",
            "npx --yes pytest",
            "pnpm exec pytest",
            "yarn pytest",
            "bunx pytest",
            "timeout 30 pytest",
            "timeout 1.5m pytest",
            "timeout -k 5 30 pytest",
            "timeout --signal=KILL 30 pytest",
            "time pytest",
            "nice pytest",
            "nice -n 10 pytest",
            "nohup pytest",
            "xvfb-run pytest",
            "xvfb-run -a pytest",
            "xvfb-run -a -s '-screen 0 1x1x8' pytest",
            "env pytest",
            "env CI=1 pytest",
            "env -i CI=1 pytest",
            "CI=1 time nice -n 5 timeout 9 uv run python -m pytest",
            "/usr/bin/env FOO=1 .venv/bin/pytest",
        ] {
            assert_eq!(
                strip_invocation(cmd).split_whitespace().next(),
                Some("pytest"),
                "{cmd}"
            );
        }
    }

    #[test]
    fn runs_elsewhere_or_with_other_rights_are_not_stripped() {
        for cmd in [
            "sudo pytest",
            "docker run --rm img pytest",
            "docker exec app pytest",
            "ssh host pytest",
            "mytool pytest",
            "timeout pytest",
            "timeout soon pytest",
        ] {
            assert_ne!(
                strip_invocation(cmd).split_whitespace().next(),
                Some("pytest"),
                "{cmd}"
            );
        }
    }

    fn masks(command: &str) -> Vec<bool> {
        masked_segments(&split_with_joins(command))
    }

    #[test]
    fn things_that_hide_a_failure_are_found() {
        for cmd in [
            "pytest | tail -5",
            "pytest 2>&1 | tee run.log",
            "pytest | grep passed",
            "pytest || true",
            "pytest || :",
            "pytest || exit 0",
            "pytest || echo failed",
            "pytest; true",
            "pytest &",
            "set +e; pytest",
            "set +e\npytest",
            "pytest 2>/dev/null || true",
            "cd x && pytest || true",
        ] {
            assert!(masks(cmd).contains(&true), "{cmd}");
        }
    }

    #[test]
    fn plain_commands_and_redirections_do_not_count() {
        for cmd in [
            "pytest",
            "pytest 2>&1",
            "pytest &> out.log",
            "pytest 2>/dev/null",
            "cd x && pytest && echo done",
            "pytest -k 'a|b'",
            "pytest; echo done",
            "pytest tests/ && ruff check .",
        ] {
            assert!(!masks(cmd).contains(&true), "{cmd}");
        }
    }

    #[test]
    fn a_mask_is_scoped_to_the_segments_it_can_affect() {
        // The pipe belongs to the first statement; the linter after it keeps its status.
        let m = masks("pytest | tail -3; ruff check src/ && echo CLEAN");
        assert_eq!(m, vec![true, false, false]);
    }
}
