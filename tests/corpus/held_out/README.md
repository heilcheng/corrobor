# held_out

This folder is reserved for cases labelled by someone other than the tool's developers, on sessions never used during development. It is empty until such cases are contributed.

A held-out case uses the same layout as the other groups (`session.jsonl`, optional extra `*.jsonl`, optional `session/subagents/`, optional `corrobor.toml`, and `expected.json`). The corpus test skips this folder; it is evaluated separately so that the labels stay independent of the code under test.
