# Session Redactor

session-redactor exports chat and coding-assistant transcripts to Markdown. It removes recognized credentials and email addresses before writing the export so you can archive or share the transcript.

## Quickstart

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .
session-redactor export tests/corpus/jsonl/terminal.jsonl -o archive/terminal.md
session-redactor backfill tests/corpus/jsonl archive/batch
session-redactor scan tests/corpus/jsonl/terminal.jsonl
```

In PowerShell, activate the environment with `.\.venv\Scripts\Activate.ps1`. The `redactor` alias and `python -m session_redactor` take the same arguments.

Use `--format jsonl`, `--format json`, or `--format openai` to select a format. Use `--role-field`, `--content-field`, and `--timestamp-field` for custom keys. Export and backfill accept `--drop-tools`, `--drop-system`, and `--text-only`. The last option keeps only user and assistant turns.

Repeat `--allow VALUE` or `--allow-pattern REGEX` to preserve exact values or full regex matches. Each command prints a count report. Use `--report FILE` to save it as JSON. Backfill accepts `--dry-run` to report proposed exports without writing files and `--force` to process unchanged sources.

## Requirements and permissions

Python 3.12 and local filesystem access. The CLI uses only the standard library and needs no real tenant, cloud account, cloud permission, or network access. It needs read access to the transcripts and any existing backfill state, directory listing and traversal access for backfill, and permission to create and replace files in the output and report directories. A dry run requires only read and traversal access.

## Design

- Input adapters cover one message per JSON Lines record, JSON arrays or objects with a `messages` array, and OpenAI chat messages with tool results and function calls. Text parts are joined in order. A session uses its supplied title or `Session` and the session timestamp, first usable message timestamp, or UTC source modification date.
- Detectors run in this order. PEM private keys, bearer headers, basic authorization headers, URL passwords, connection string passwords and keys, cloud secret key assignments, cloud access key IDs, GitHub tokens, Slack tokens, JWTs, high-entropy assignments, and email addresses. An overlapping match uses the earlier detector's type. Typed placeholders show what was removed and make count reports useful without storing values.
- Markdown retains the text of each included turn, including code fences. Export files, state, and JSON reports are written to a temporary file in their destination directory and replaced atomically.
- Backfill walks `.json`, `.jsonl`, and `.ndjson` files. Its state file records source paths with recognized sensitive values removed, byte sizes, modification times, SHA-256 digests, and the export settings and output digests. Top-level output names append `.md` to the input filename. Nested inputs receive a path digest to distinguish duplicate names. A sensitive basename is replaced with a digest. Backfill reports parse failures by filename and continues.
- The corpus includes synthetic values and placeholders that tests expand into synthetic credential shapes at runtime. The checked-in Markdown snapshots correspond to the expanded inputs.

## Limitations

Regex detection misses novel formats, encoded secrets, and credentials split across messages. The generic assignment detector leaves common hash and UUID shapes intact. Binary attachments and non-text content parts are ignored. Inputs and rendered Markdown are processed in memory.
