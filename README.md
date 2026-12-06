# Session Redactor

`session-redactor` exports chat transcripts to Markdown with typed placeholders for recognized credentials and email addresses. It runs locally with Python 3.12 or later and requires only the standard library.

## Before and after

Before

```text
Contact reader@example.com. password=EXAMPLE
```

After

```text
Contact [REDACTED:email]. password=[REDACTED:assigned_secret]
```

## Quickstart

```sh
python -m pip install .
session-redactor export session.jsonl -o archive/session.md
session-redactor scan session.jsonl --report counts.json
session-redactor backfill transcripts/ archive/
```

`python -m session_redactor` takes the same arguments.

## Transcript formats

The default `--format auto` accepts one message per JSON Lines record, a JSON message array, an object with a `messages` array, or a single message object. Use `--format jsonl`, `--format json` for arrays or objects with a `messages` array, or `--format messages` to also accept a single JSON message object.

For transcripts that wrap each message in an envelope object, use `--role-field message.role --content-field message.content`. `--timestamp-field` also accepts dotted paths. An exact field name takes precedence over a nested path with the same spelling.

The archive date comes from the session timestamp, the first usable message timestamp, or the source file’s modification date in UTC. Export and backfill accept `--drop-tools`, `--drop-system`, and `--text-only`. `--text-only` keeps user and assistant turns.

## Redaction and allow-lists

Detectors cover private keys (PEM and PGP blocks), `Authorization` headers using the Bearer, Basic, SSWS, or token schemes, `Cookie` and `Set-Cookie` headers, passwords, connection strings and URLs with embedded passwords, AWS access key IDs and secret keys, GitHub, GitLab, Slack, npm and Stripe live tokens, `sk-` API keys, Google API keys, JWTs, and email addresses. The keys `password`, `passwd`, `pwd`, and `passphrase` match values of four or more characters. Generic names such as `api_token` require a high-entropy value and leave common hash and UUID shapes intact.

Repeat `--allow VALUE` for exact values or `--allow-pattern REGEX` for full regex matches. An allowed span suppresses every detection fully inside it, whatever the detector type.

## Reports and backfill

Each command prints JSON with redaction counts and `dropped_non_text_parts`. The latter counts entries such as images, tool calls, and tool results in content arrays. Textual tool turns follow the role filters. Use `--report FILE` to save the JSON.

Backfill covers `.json`, `.jsonl`, and `.ndjson` files recursively. The `sessions` section gives the dropped-part count by archive filename for each export or proposed export. `--dry-run` reports proposed exports without writing archive files; `--report` is still written. `--force` includes unchanged sources.

The backfill state lets later runs skip unchanged sources with intact archives. Changes to export settings or the detector version trigger a new export. Top-level filenames get a `.md` suffix, nested files get a path digest, and basenames containing recognized sensitive values are replaced with a digest.

## Limitations

Detection is regex-based and checks each message on its own. These cases are not covered:

- Azure shared access signature `sig=` query parameters.
- Environment variables whose names have no separator before the secret word, such as `PGPASSWORD`.
- Encoded, obfuscated, or split secrets, including a credential spread over several messages.
- Token formats other than the ones listed under redaction, and generic names whose value has low entropy.

Output from a new transcript source should be reviewed before it is shared. The test corpus uses synthetic transcripts, so real exports from specific tools are untested. Use `--allow` and `--allow-pattern` only for values known to be safe.
