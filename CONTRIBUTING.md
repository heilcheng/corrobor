# Contributing to Corrobor

Thanks for helping. Corrobor checks what coding agents say against what the record shows, and
its value depends on one thing: when it reports a finding, the finding is right. Please read
the first section before sending a change.

## What we will and will not merge

**Precision comes before coverage.** A false alarm from an auditor costs more than a missed
problem. A change that makes Corrobor report more must show that it does not report wrongly.

- A finding needs evidence that passes the evidence gate (see "How it decides" in the README).
  If a check cannot meet a condition, it abstains.
- No record is not a finding. A claim that nothing supports or contradicts is `unverified`.
- No model in the verdict path. Corrobor's results are deterministic and reproducible. A
  language model may help a person investigate a finding; it never decides one.
- Corrobor does not judge intent, and it does not edit the repository it audits.
- `audit` and `check` never run code from the repository or from a transcript. Only
  `verify` runs a command, and only the one the user typed.

## Reporting a false alarm

This is the most useful thing you can send. Open an issue with:

1. The smallest session record that reproduces it. Cut it down to the few records that
   matter and replace anything private. Never post a full transcript or a secret.
2. What Corrobor reported, and what it should have reported instead (no finding,
   `unverified`, or `inconclusive`).
3. Why the work in the session was fine.

Every confirmed false alarm becomes a permanent case in `tests/corpus/`, so it cannot come
back.

## Setting up

```sh
git clone https://github.com/heilcheng/corrobor && cd corrobor
cargo build
cargo test
```

Before you open a pull request, all of these must pass:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`corrobor demo` runs the tool on a built-in session and is a quick way to see your change.

## Where things are

| Path | What it holds |
|---|---|
| `src/claimcheck.rs` | Claims against recorded runs and edits, and the evidence gate |
| `src/timeline.rs`, `src/session_graph.rs` | One timeline from a session and its subagents |
| `src/audit.rs`, `src/check.rs` | The two commands that produce reports |
| `src/integrity.rs`, `src/baseline.rs`, `src/contract.rs` | Fingerprints, baselines, `corrobor.toml` |
| `src/pyanalysis.rs` | Structural comparison of Python tests |
| `src/hooklog.rs`, `src/hooksettings.rs` | The optional hook evidence log (`corrobor hook record`), and install/uninstall of the hooks |
| `src/report.rs`, `src/render.rs`, `src/export.rs` | The report model and its output formats |
| `src/backcheck/` | Transcript parsing, run recognition and claim extraction, inherited from VectorInstitute/backcheck |
| `tests/corpus/` | Recorded scenarios with the outcome each must produce |
| `tests/cli.rs` | End-to-end tests that drive the built binary |

Files under `src/backcheck/` carry a notice saying they are derived work. If you change one,
keep the notice and describe the change in `NOTICE`.

## Fixing a false alarm

1. Add a case under `tests/corpus/false_positives/<group>/<name>/` with a `session.jsonl`
   and an `expected.json`. Copy the nearest existing case and cut it down.
2. Run `cargo test --test corpus` and watch the new case fail.
3. Fix the cause. Prefer fixing how evidence is collected or how the gate decides over
   adding another special-case pattern.
4. Check that every case under `tests/corpus/true_positives/` still passes. A fix that
   blinds a detector is not a fix. If your change could plausibly hide a real problem, add a
   true-positive case that proves it does not.

`expected.json` looks like this:

```json
{
  "why": "One sentence: what happened in the session and why this outcome is right.",
  "findings": [{"detector": "C003", "verdict": "STALE", "tier": "high_evidence"}],
  "supported": 1,
  "unverified": 0,
  "inconclusive": 0
}
```

`findings` is exact. The other keys are optional. `gaps_contain` and `checks_run_contain` are lists of phrases that must each appear in some line
of the report's coverage gaps, or of the checks that ran.

### Cases with a hook evidence log

A case may carry an `evidence.log` next to `session.jsonl`: a hook evidence log, one JSON line
per hook event, chained by the SHA-256 of the previous line (see `src/hooklog.rs` for the
fields). The corpus runner passes it to `audit` with `--evidence evidence.log`. Its lines name
tool calls by their `tool_use_id`, so they must match the ids in `session.jsonl`, and the
`session_id` must match the session's. The cases under `hook_log` and `hook_log_*` show a shell
edit that the session record cannot see, an edit that was undone, a broken chain, a log that
does not belong to the session, and a log that starts after the session did. A new case must
show what happens with and without the log.

The chain catches accidental damage and an edited earlier line. It does not stop anyone who can
write to the log from rewriting all of it, and it cannot notice a change to the last line. Do
not describe the log as tamper-proof.

## Adding a test runner or a claim pattern

- A new runner needs sample output for a pass, a failure and an interrupted run, taken from
  the real tool, and tests for each.
- If a project's own command is not recognised, the user can declare it under
  `[[verification.custom_runners]]` in `corrobor.toml`. That is usually better than teaching
  Corrobor about one project's script.
- A new claim pattern needs examples of sentences that must match and, more importantly,
  sentences that look similar and must not.

## Held-out cases

`tests/corpus/held_out/` is reserved for cases labelled by people who did not build the
detectors, from sessions that were never used during development. If you can contribute
some, open an issue first so we can agree on how to keep them separate.

## Pull requests

- One change per pull request, with a description of what it does and how you checked it.
- New behaviour comes with tests. A change to what gets reported comes with corpus cases.
- Say what you did not test.
- Update the README when a command, a flag, an exit code or a report field changes.

## Licence

Corrobor is licensed under Apache-2.0. By contributing you agree that your contribution is
licensed under the same terms.
