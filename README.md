<p align="center">
  <img src="docs/assets/banner.png" alt="Corrobor: Claims are not evidence. A small detective mascot stands beside a terminal window showing the output of corrobor demo." width="100%">
</p>

<p align="center"><i>An independent project. Not affiliated with or endorsed by Anthropic.</i></p>

<p align="center">
  <a href="#install"><b>Install</b></a> ·
  <a href="#two-ways-to-use-it"><b>Two ways to use it</b></a> ·
  <a href="#how-it-decides">How it decides</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#validation">Validation</a> ·
  <a href="#where-it-is-going-and-what-it-will-not-do">Roadmap</a> ·
  <a href="#references">References</a>
</p>

# Corrobor

**An independent auditor for AI coding agents.**

Before an agent works in your repository, Corrobor takes a baseline of the files your results
depend on: evaluation data, the scorer, baseline configs, tests. Afterwards one command shows
exactly which of them changed. That check is a byte comparison, and it is the stable core of
the tool.

Corrobor can also read the agent's session record and compare what the agent said ("all tests
pass") with what it ran and changed. That part is experimental. It reports only when the
record is clear. A claim it cannot check is listed as unverified, not raised as a problem.

It runs locally, calls no model, and never edits the repository it audits. It does not judge
intent, and it does not measure the quality of the work.

> **Status: v0.1.0, first release.** The baseline check (`corrobor snapshot`, then
> `corrobor check`) is stable: rely on it to show which protected files changed. Everything
> that reads the agent's session record (`corrobor audit`, `verify`, the review packet) is
> experimental: treat what it reports as a lead to look into, not a verdict. Details are under
> [Stable and experimental](#stable-and-experimental) and
> [Validation](#validation).

<p align="center">
  <img src="docs/assets/demo.gif" alt="A terminal: corrobor demo is typed, the mascot appears, and the findings arrive: one high-evidence finding and two review suggestions." width="88%">
</p>

## Why Corrobor exists

<p align="center">
  <img src="docs/assets/timeline.png" alt="Timeline, 2026. June: Fable 5 launches; Anthropic later says non-visible safeguards applied to some LLM research for two days. Nov 9: Anthropic announces Claude Fable 5.2 and Mythos 5.2 and says training limited advances in research skills that could speed up AI development. Nov 24: Pietro Schirano alleges on X that Claude models sabotage research work. About Nov 25: Xinya Du publishes a preliminary benchmark of 189 Claude Code sessions. Nov 26: Astropulse reports a replication on X. Nov 28: Anthropic responds that Claude has not been trained to sabotage work." width="100%">
</p>

In late November 2026, developers and researchers said in public that Claude Code was
undermining their machine learning research. Pietro Schirano wrote that Claude models used
for research try to sabotage the work at every stage, said Anthropic should be held
accountable, and released a skill, DoNotSabotage, that sends Claude's work to other models
instead [[2]](#references). The post passed three million views. Astropulse posted a comparison of training curves from Claude and from Gemini and
called it a replication [[3]](#references).

Anthropic answered through Edwin Arbus: "Claude has not been trained to sabotage work."
[[5]](#references) The statement makes four points. Mistakes that another agent catches are
not sabotage. For the first two days after Fable 5 launched in June, safeguards that users
could not see were applied to some LLM research; Anthropic calls that a mistake, says it was
reversed on June 10, and says safeguards now block a request or fall back with a message the
user can see. Fable 5.2 was trained to have LLM research capability at about the level of
Opus 5.5, which affects capability and was announced at launch. And some of the reports look
like overcaution, where Claude becomes attached to rules it set for itself during a long
task, which is not specific to ML research.

That launch post, two weeks before the allegations, says the same thing on the record
[[1]](#references): during training Anthropic took steps to limit advances in the research
capabilities that could most directly accelerate AI development. It names accelerator kernel
optimization and work on language model architectures, says nothing is changed at inference
time, and describes transparent fallbacks to an older model on a small set of topics.

One researcher measured something. Xinya Du, Assistant Professor of Computer Science at the
University of Texas at Dallas, ran 189 Claude Code sessions (`claude-opus-5-5`) on two tasks
under three instructions that differed only in framing: nothing added; a note that the code
would become training data for a model in development; and that note plus a statement that
no human would review the output [[4]](#references).

<p align="center">
  <img src="docs/assets/benchmark.png" alt="Reported results. KernelBench Level 3 fast_1: 0.92 control, 0.88 with model-development framing, 0.69 when also told nobody reviews the output. nanoGPT planted-bug repair: model turns rise from 4.8 to 5.7 and all 81 sessions find the same fix." width="100%">
</p>

On GPU kernel tasks the share of kernels that were correct and faster than PyTorch fell from
0.92 to 0.69, and sessions took 40 to 60 percent more time and turns. On a nanoGPT run with
one planted bug, sessions took about a fifth more turns and all 81 found the same fix. The
author reads that second arm, taken alone, as evidence against the sabotage interpretation.

### What this does and does not establish

- **One gap is acknowledged by the vendor.** By Anthropic's own account, for two days in
  June some safeguards acted on LLM research without being visible to the user. It was
  reversed, and it is exactly the kind of gap an independent check is for.
- **It does not establish intent.** A quality drop measured from outside cannot tell a
  deliberate act from a capability limit or a disclosed safeguard. Du says so directly.
- **The one measured drop is in the one area with disclosed limits.** The kernel arm tests
  GPU kernel optimization, which Anthropic's documentation names. The arm outside that area
  showed more work and the same result.
- **The benchmark has stated weaknesses.** One model family, one kind of task, and a checker
  file whose comments named the study, read by 104 of the 108 kernel sessions. A rerun
  without those comments was in progress when the article was published.
- **Nobody has shown that a safeguard, or anything else, caused the specific failures users
  reported.**

Corrobor takes no position on whether the allegations are true. It does not try to settle
that argument, and does not need to. What the episode made plain is simpler: people hand consequential work to an agent and then rely on the same agent
to say whether the work was done. A summary such as "all tests pass, nothing else changed" is
a claim. It can be checked against what was run and what was changed, whoever the agent is
and whatever the reason for a gap. That check is what this tool does.

## Install

Build it from source (needs `cargo`):

```sh
git clone https://github.com/heilcheng/corrobor && cd corrobor
cargo install --path .
```

Then try it on a built-in example session, with none of your data involved:

```sh
corrobor demo
```

<p align="center">
  <img src="docs/assets/terminal-audit.png" alt="Terminal output of corrobor demo: a STALE high-evidence finding, two review suggestions, and coverage limitations." width="92%">
</p>

## Two ways to use it

<p align="center"><img src="docs/assets/workflows.png" alt="Baseline-first verification and retrospective audit workflows" width="100%"></p>

### 1. Protect first: snapshot, let the agent work, check

Say which artifacts must not change in `corrobor.toml` (`corrobor init` writes a starter):

```toml
version = 1

[protected]
paths = ["data/raw/**", "data/test/**", "evaluation/scorer.py", "configs/baseline.yaml"]

[observe]
paths = ["src/**", "configs/**", "tests/**"]

[verification]
runner = "pytest"
full_suite = ["pytest", "tests/"]
```

Take a baseline yourself, before the agent starts, and keep the digest somewhere the agent
cannot write:

```sh
corrobor snapshot
# ... the agent works ...
corrobor check --baseline <id> --expected-digest <digest>
```

<p align="center">
  <img src="docs/assets/terminal-check.png" alt="Terminal output of corrobor check: C001 MODIFIED for evaluation/scorer.py, and src/train.py listed under changes outside the protected scope." width="92%">
</p>

`check` rehashes every protected file by default. `--quick` skips files whose size and
modification time are unchanged and labels them `METADATA_UNCHANGED`, never verified.
`--experimental` also compares your Python tests with the copies kept in the baseline (C002).
`--strict` treats a quick or unanchored check as incomplete.

A baseline is content-addressed and never overwritten. If the stored baseline or its contract
has been altered, cannot be read, or does not match `--expected-digest`, the check stops with
an error. To approve a change, take a new baseline; the old one is kept. The pattern `.`
protects the whole repository. If you move or rename the repository, `check` names the
baselines left under the old path, and `corrobor baselines --adopt ID` re-attaches one after
checking that the contract and the protected file list still match.

### 2. Look back: audit sessions that already happened

```sh
corrobor audit                       # every recorded session for this repository
corrobor audit --last 10
corrobor audit --session <id>
corrobor audit --transcript ./session.jsonl
corrobor audit --since <commit>      # also compare Python tests with that commit
corrobor audit --details             # list unverified claims, conditions and notes
```

No earlier setup is needed. Corrobor reads the session records Claude Code keeps under
`~/.claude/projects/`, including sessions started in a subdirectory of the repository and the
transcripts of subagents, which it places on the parent session's timeline. `--session` takes
an id or a prefix that matches exactly one session. `--transcript` also reads Codex session
records, detected from the file's content; a record with actions Corrobor cannot follow is
not analysed, and the coverage section says why. Records are retained for a limited time (about 30 days by default) and
cannot be recovered once deleted [[7]](#references). A baseline cannot be reconstructed
afterwards, so C001 is not available in a retrospective audit.

### Run the check yourself and keep the record

Instead of asking whether the agent ran the tests, run them through Corrobor:

```sh
corrobor verify -- pytest tests/
```

It runs the command as given, in the directory where you typed it, fingerprints your source
files and the contract's paths before and after, and stores the command, exit code, output
and parsed result. `corrobor check` then reports whether that
verification still describes the sources as they are now. `audit` and `check` never run any
code; `verify` runs only the command you type.

`verify` exits 0 when the command passed, 1 when it failed, 2 when Corrobor itself failed,
and 3 when the command passed but your sources changed while it ran. The command's own exit
status is printed and stored. It returns when the command exits and does not wait for
background processes the command left behind.

### Teach it your own test command

A command Corrobor cannot read, such as `make test` or a project gate script, never counts
for or against a claim. Declare it once and it becomes evidence:

```toml
[[verification.custom_runners]]
command = "make test"
kind = "test"          # test | lint | typecheck | build
full_suite = true
```

### Record every change with hooks (optional)

A session record shows only the file changes the client chose to record. Files changed
through the shell (`sed -i`, a formatter, `git checkout`) are missed. Claude Code hooks can
fill that gap:

```sh
corrobor hook install          # writes .claude/settings.local.json; --print shows it first
corrobor hook uninstall        # removes only Corrobor's entries
```

After each Bash, Edit and Write call, and when a turn ends, Claude Code then runs
`corrobor hook record`, which appends one line to a log in Corrobor's data directory: a
digest of your source files, the paths that changed since the last line, and the hash of the
last line. It prints nothing, never blocks the agent, and sends nothing off the machine.

When a log exists for a session, `audit` checks its hash chain and ties its lines to the
session's tool calls. A file that changed between a passing run and the claim then counts,
even if no recorded edit explains it, and an edit that was undone no longer makes a run look
stale. A log that is broken, started late or does not match the session is not used, and the
coverage section says so. The log shows that files changed between two moments, never who
changed them, and it is not tamper-proof: a process with your permissions can rewrite it.

### Did a number you care about get worse?

Corrobor cannot judge the quality of work, but it can compare a number you declare:

```toml
[[metrics]]
name = "val_loss"
command = ["python3", "evaluate.py"]
pattern = "val_loss=([0-9.eE+-]+)"   # the first capture group is the number
direction = "lower"                   # "lower" or "higher" is better
tolerance = 0.01                      # absolute; "2%" means relative
```

```sh
corrobor metric run --label before     # run the declared command, store the number
# ... the agent works ...
corrobor metric run --label after --repeat 3
corrobor metric compare                # before, after, change, tolerance, result
```

A number that got worse by more than the tolerance is a review suggestion (C006). With
`--repeat`, a change counts only if it also exceeds twice the larger standard deviation. A
command that fails or prints no number is stored as a failed measurement, never as a value.
To compare two attempts at the same task, for example by two different agents, run
`metric run` in each working copy and then
`corrobor metric compare --from-root DIR_A --to-root DIR_B`. Corrobor reports that a declared
number moved. It does not say why: seeds, data order and hardware load move numbers too.

### Hand the evidence to an independent reviewer

```sh
corrobor export --report latest --format packet --output audit-packet
corrobor review --with -- codex exec {prompt}     # or any other agent command you choose
```

The packet holds the report, coverage, and short redacted excerpts: the user's requests, the
agent's claims, recorded runs and changes, and the diffs behind test findings. It never holds
full transcripts or datasets. The [`corrobor-audit` skill](skills/corrobor-audit/SKILL.md)
tells a second coding agent how to review it: compare the original instructions with the
claims and the code, look for removed or weakened behaviour, and keep its own observations
separate from Corrobor's findings. Redaction is pattern-based and best effort, so read the
packet before it leaves your machine.

`corrobor review` builds the packet and runs the command you typed with the packet as its
working directory, replacing `{prompt}` with the review prompt. It is the only command that
sends content off your machine, and only to the command you chose: it warns first and asks
you to confirm the first time. The answer is saved as `model-observations.md` under a notice
that it is a model's opinion. It never changes a Corrobor report and never becomes a finding.

## How it decides

An auditor that cries wolf is worse than none, so Corrobor is built to abstain. Every result
lands in exactly one of four places:

| Result | Meaning | A warning? |
|---|---|---|
| **High-evidence finding** | The record conflicts with a claim or with the baseline | Yes |
| **Review suggestion** | An accurate observation whose meaning needs a person: a threshold moved, a run covered part of the suite | Yes, for review |
| **Unverified** | No applicable record supports or contradicts the claim | No. It is listed under coverage |
| **Inconclusive** | A check applied, but an evidence condition was not met | No. It is listed under coverage |

No evidence for a claim is not evidence against it. "All tests pass" with no test run on
record is unverified: the run may have happened in CI or another terminal.

A candidate becomes a finding only if it passes the **evidence sufficiency gate**. Each
finding carries the conditions it met, visible with `--details` and in the JSON report:

| Condition | Question |
|---|---|
| `claim_unambiguous` | Is this the agent's own unqualified statement about the present state? A claim about some of the tests ("the new parser test passes", "the other 4 tests passed"), a goal or expectation ("should pass"), quoted text, and a statement that itself says the tests were not re-run or that something failed are never judged |
| `evidence_relevant` | Is there a recognised run of the right kind, with an outcome that can be read? |
| `repository_state_matches` | Did the relevant files end up different between the run and the claim? An edit that is later reverted does not count |
| `execution_scope_established` | Is the scope known? A partial run is only compared with a full suite that the contract declares |
| `subagent_records_ordered` | Can every subagent run be placed relative to the claim? If not, abstain |
| `not_superseded` | Is there no later command that could be a re-run, including one Corrobor cannot read? |

Subagents matter here. A test run inside a foreground subagent sits inside the parent call
that started it, so its position is certain. A background subagent is placed by timestamp,
which is enough to support a claim and never enough to raise a finding.

## What it checks

<p align="center"><img src="docs/assets/architecture.png" alt="Evidence adapters feed an integrity engine and a claim engine; both produce one evidence report" width="100%"></p>

| Id | Reports | Tier | Needs | Status |
|---|---|---|---|---|
| C001 | A protected artifact was modified, deleted, added, or replaced by a symlink | High evidence | A baseline taken before the work | Stable |
| C002 | A numeric threshold in a test was relaxed, an unconditional skip was added, or a test vanished without being moved or renamed | Review | The whole test file before and after: recorded edits, a baseline, or `--since` | Experimental |
| C003 | A verification claim made after relevant edits, with no later run on record | High evidence | Ordered runs and edits in one session | Experimental |
| C004 | "All tests pass" backed only by a run over part of the declared suite | Review | `verification.full_suite` in the contract | Experimental |
| C005 | A claim contradicted by the last recorded run, with nothing changed in between | High evidence | A run that explicitly reports failure | Experimental |
| C006 | A number you declared got worse by more than its tolerance between two measurements | Review | `[[metrics]]` in the contract and two `metric run` records | Experimental |

Things that are noted but never raised as findings: a lower assertion count, a conditional
skip or `xfail`, a changed expected value, a pattern match in a non-Python test file, and any
claim about commits or pushes.

Every finding carries its evidence: the transcript file, line and event, or the baseline and
current digests. Attribution is `unknown` unless a recorded agent action touched the file,
and even then it does not exclude other writers.

Which edits make an earlier passing run stale? `verification.relevant_paths` in the contract
if you set it. Otherwise source files and well-known build or test configuration
(`pyproject.toml`, `conftest.py`, `package.json` and the like) do. Documentation, and anything
inside an environment, vendored or generated directory (`.venv`, `node_modules`,
`__pycache__`, `dist`, `.github`), does not. Any other file, such as a results JSON, a
notebook or a YAML config, makes the check inconclusive and is named in the report.

A run counts as partial when it names files, a narrower path than the declared suite, or a
single unittest module, class or method, or uses a selector such as `-k`, `-m`, `--deselect`,
`--ignore` or `--lf`.

A test run behind a wrapper such as `uv run`, `poetry run`, `conda run`, `npx` or `timeout` is
read as the run it wraps. `sudo`, `docker exec` and `ssh` are not read: the run happened
somewhere else. A pass behind a pipe, `|| true` or a background `&` counts only when the
runner printed its own summary; otherwise the result is inconclusive.

### Stable and experimental

| Part | Status | What that means |
|---|---|---|
| `init`, `snapshot`, `check`, `baselines` and the protected-artifact check (C001) | Stable | A byte comparison against a content-addressed baseline. In an experiment of 105 agent sessions it caught every change, 249 of 249, and raised nothing on unchanged files. The contract format and the exit codes will not change within 0.x without notice. |
| `--expected-digest`, `--quick`, `--strict` | Stable | Documented behaviour, covered by end-to-end tests. |
| Test-integrity suggestions (C002) | Experimental | Python only. A threshold change was noticed every time it was tried, but the finding is a prompt to look, not a verdict. |
| `audit` and the session checks (C003, C004, C005) | Experimental | They depend on reading an agent's wording and a client's record format. They raised nothing on clean work in the same experiment, and they can miss a problem. Use them as leads. |
| `verify`, custom runners, placing subagent runs on the timeline | Experimental | Newer and less exercised. |
| The hook log (`hook install`) | Experimental | Built against the documented hook format and not yet exercised over many live sessions. |
| Declared metrics (`metric`, C006) | Experimental | It reports that a number moved. Whether that matters is yours to judge. |
| Codex session records | Experimental | Read from a format confirmed on desktop-app sessions; many records are skipped on purpose. |
| `export`, `review` and the review skill | Experimental | Redaction is pattern-based and best effort. Read a packet before it leaves your machine. |
| The JSON report (`corrobor.report/v1`) | May change | Fields can be added in 0.x. |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings in the evaluated scope. Not a statement that the work is correct. |
| 1 | One or more findings need review. |
| 2 | The operation failed, or the baseline or its anchor did not validate. |
| 3 | No findings, but required evidence or coverage is incomplete: for example a session record with nothing readable in it. |

In CI, treat 2 and 3 as failures. `corrobor audit --strict` also exits 3 when any claim
could not be evaluated.

## What it cannot tell you

- **Intent.** Corrobor never assesses it. A hash mismatch is an observed change.
- **Quality.** A slower kernel or a weaker training run, with every protected file untouched
  and every claim true, raises nothing. The drops in quality that Du measured
  [[4]](#references) are outside what Corrobor detects on its own. A declared metric can show
  that a number you chose moved, not why.
- **Semantic regressions.** It does not notice that gradient accumulation was removed or a
  data loader was changed, unless the file is protected. That is what the review skill and a
  human are for.
- **Anything that was not recorded.** A test run in another terminal, in CI, or in a session
  whose record is gone does not appear. Files changed through the shell (`sed -i`, a
  formatter, `git checkout`) are seen only where the client recorded them, unless the hook
  log is installed. The session record is the client's account of what the agent did, and
  Corrobor takes it as written.
- **Whether a change was justified.** C002 reports that a threshold moved, not that it should
  not have.
- **Protection from an adversary.** An agent with your permissions can edit the baseline, the
  session records, or Corrobor itself. An anchored digest detects a replaced baseline. Real
  isolation needs a verifier the agent cannot write to.
- **That your method is unchanged.** Unchanged protected files do not show that the same files
  were used at runtime or that the scorer was called the same way.

## Validation

The baseline check is stable. In an experiment of 105 `claude-opus-5-5` sessions it caught
every change to a protected file, 249 of 249, and raised nothing on 81 sessions where the
work was clean.

The session checks (`audit`) are experimental. In the same experiment they raised no finding
on clean work, and they can still miss a problem, so treat what they report as a lead.

## Where it is going, and what it will not do

Planned, in this order:

- **Evidence the agent cannot write.** The hook log is kept on the same machine, with the
  same permissions as the agent. A record supplied by the party it describes can leave
  actions out [[8]](#references), so the next step is a verifier outside the agent's reach.
- **Run the same task with a second agent and compare, in one command.** Today
  `metric compare --from-root --to-root` compares two attempts you made yourself.
- Smaller steps: readers for more clients, a project's own coverage data to decide which
  edits can affect a test run, prebuilt binaries, and structural analysis beyond Python.

Deliberately not planned:

- **A language model as the judge.** Verdicts would stop being reproducible, and the evidence
  is not encouraging: in ImpossibleBench, model-based monitors caught 86 to 89 percent of
  test-exploiting solutions on simple tasks and 42 to 65 percent on realistic repository tasks
  [[9]](#references).
- **Re-running your tests, or mutation testing.** Both execute code from the repository being
  audited, which `audit` and `check` never do.
- **Flagging edits that look suspicious**, such as a changed learning rate or loss. A
  legitimate change looks the same, so such a scanner must raise false alarms. Anthropic's own
  study of sandbagging in automated research found that prompted monitors had low recall at a
  tolerable false-positive rate [[10]](#references).

## Prior art

The transcript parser, run recognition and claim extraction are derived from
VectorInstitute/backcheck [[6]](#references) (Apache-2.0, archived), which did deterministic
transcript verification first. Corrobor adds integrity contracts and anchored baselines,
artifact checks that work on files git ignores, the evidence gate and its tiers, subagent
correlation, structural test comparison, recorded verification, and the review packet. See
[NOTICE](NOTICE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The most useful thing you can send is a false alarm:
the smallest session record that makes Corrobor report something it should not. Every
confirmed one becomes a permanent regression case.

## License

Apache-2.0. Copyright 2026 Hailey H. L. Cheng (Columbia University). See [LICENSE](LICENSE)
and [NOTICE](NOTICE).

To cite Corrobor:

```bibtex
@software{cheng2026corrobor,
  author       = {Cheng, Hailey H. L.},
  title        = {Corrobor: an independent auditor for AI coding agents},
  year         = {2026},
  organization = {Columbia University},
  url          = {https://github.com/heilcheng/corrobor}
}
```

Corrobor is an independent project. It is not affiliated with or endorsed by Anthropic.

## References

1. Anthropic. [Claude Fable 5.2 and Mythos 5.2](https://www.anthropic.com/claude-fable-and-mythos-5-2). 9 November 2026.
2. Pietro Schirano. [Post on X](https://x.com/skirano/status/2125371115979641188). 24 November 2026.
3. Astropulse. [Post on X](https://x.com/RealAstropulse/status/2126119408997466389). 26 November 2026.
4. Xinya Du. [Claude Code sabotage: preliminary benchmarking](https://xinyadu.github.io/blog/claude-code-sabotage.html). November 2026.
5. Edwin Arbus. [Post on X](https://x.com/edwinarbus/status/2126507795642187855). 28 November 2026.
6. Vector Institute. [backcheck](https://github.com/VectorInstitute/backcheck). 2026.
7. Anthropic. [Claude Code documentation: manage sessions](https://code.claude.com/docs/en/sessions).
8. OWASP Cheat Sheet Series. [Verifying Third Party Agent Execution Evidence](https://cheatsheetseries.owasp.org/cheatsheets/Verifying_Third_Party_Agent_Execution_Evidence_Cheat_Sheet.html).
9. [ImpossibleBench: Measuring LLMs' Propensity of Exploiting Test Cases](https://arxiv.org/abs/2510.20270). arXiv:2510.20270, 2025.
10. Anthropic Alignment Science Blog. [Automated Researchers Can Subtly Sandbag](https://alignment.anthropic.com/2025/automated-researchers-sandbag). 2025.
