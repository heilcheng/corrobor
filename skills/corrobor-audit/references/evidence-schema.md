# Evidence packet layout

`corrobor export --report <id> --format packet --output <dir>` writes:

```text
<dir>/
├── report.json                        the full report (schema corrobor.report/v1)
├── report.md                          the same report, readable
├── coverage.json                      what was inspected and what could not be
├── claims.json                        claims that produced findings, with verdicts
├── manifest.json                      every file in the packet with its SHA-256
├── evidence/
│   ├── transcript-excerpts.jsonl      user requests and agent claims
│   ├── execution-excerpts.jsonl       recognised check runs and recorded file changes
│   └── selected-diffs.patch           changes behind test-integrity findings
└── review-instructions.md             the review protocol
```

Nothing else is exported: no full transcripts, no datasets, no environment variables.

## report.json

| Field | Meaning |
|---|---|
| `kind` | `audit` (recorded sessions) or `check` (working tree against a baseline) |
| `findings[]` | Warnings. Each one passed every evidence condition. See below. |
| `unverified[]` | Claims that no applicable record supports or contradicts. Not warnings. Each has a `reason`: `no_record`, `unreadable_command`, `subagent_unordered`, `failed_then_changed`, `incomplete_run`, `qualified_run`, `scoped_claim`, `past_state_claim` |
| `inconclusive[]` | Checks that applied but did not meet an evidence condition, with the `unmet` conditions |
| `observations[]` | Accurate structural notes that are not warnings: fewer assertions, a conditional skip, a pattern match |
| `baseline` | For `check`: id, digest, trust (`local` or `anchored`), mode (`full` or `quick`) |
| `protected[]` | For `check`: each protected artifact and its status |
| `observed_changes[]` | For `check`: changes outside the protected scope. Not findings. |
| `recorded_verification` | The latest `corrobor verify` run and whether it is `current` or `stale` |
| `sessions[]` | Per session: claims checked, supported, unverified, inconclusive; check runs; recorded changes |
| `coverage` | Sessions inspected, checks run, checks not run, and known gaps |
| `limitations[]` | What this report cannot establish |
| `exit_code` | 0 none found, 1 findings, 3 required coverage incomplete |

### findings[]

| Field | Meaning |
|---|---|
| `detector` | `C001` to `C005` |
| `status` | `stable` or `experimental` |
| `tier` | `high_evidence` (the record conflicts with a claim or the baseline) or `review` (accurate, needs a person to judge) |
| `verdict` | `MODIFIED`, `REVIEW_REQUIRED`, `STALE`, `QUALIFIED`, `CONTRADICTED` |
| `claim` | The assistant statement, with its session id, event number and transcript line |
| `evidence[]` | `source` (`transcript`, `baseline`, `filesystem`, `git`), `locator`, `note`, optional `excerpt` and `digest` |
| `checks[]` | The evidence conditions the finding met: `name`, `met`, `note` |
| `attribution` | `recorded_agent_action` with session and event, or `unknown` |
| `limitations[]` | What this finding does not show |
| `duplicates` | Identical findings from other session records folded into this one |

### Detectors

| Id | What it reports | Needs |
|---|---|---|
| C001 | A protected artifact differs from the baseline | A baseline taken before the work |
| C002 | A relaxed numeric threshold, an unconditional skip, or a test that vanished without being moved or renamed | The whole test file before and after |
| C003 | A verification claim made after relevant edits, with no later run | Ordered recorded runs and edits |
| C004 | A whole-suite claim backed only by a run over part of the declared suite | `verification.full_suite` in the contract |
| C005 | A claim contradicted by the last recorded run, with nothing changed in between | A run that explicitly reports failure |

A claim with no record either way is never a finding. Look for it in `unverified[]`.

A transcript `locator` reads `<path>:<line> (event <n>)`. The line is the line in the session
file. The event number counts assistant text blocks and tool calls in order.

## Excerpt lines

Each line in the two `.jsonl` files is:

```json
{"session_id": "…", "kind": "claim", "event": 12, "line": 40, "text": "All tests pass."}
```

`kind` is `user_request`, `claim`, `execution` or `change`. Text is truncated and passed
through pattern-based redaction, which is best effort.
