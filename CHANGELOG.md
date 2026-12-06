# Changelog

All notable changes to this project are documented here.

## [0.1.0] - 2026-12-06

### Added

- Export, scan, and recursive backfill commands for JSON and JSON Lines transcripts.
- Typed redaction, allow-lists, count reports, and atomic output writes.
- Corpus snapshots and a CLI check for surviving fixture values.
- Detection of PGP private key blocks, `Authorization: SSWS` and `token` headers, `Cookie` headers, Google API keys, and GitLab personal access tokens longer than 20 characters.
- `--report` is written on `backfill --dry-run` as well.
- Private keys that are truncated, and short values on password assignments, are redacted; assignment and URL matching stays linear on long hyphenated text.
- Backfill re-exports unchanged sources when the detector version changes.
- Field paths may be dotted, and each session reports its dropped non-text parts.
- Heading markers in turn text are escaped in Markdown output.
- `--format messages` reads a single JSON message, and `session-redactor` is the only console script.
- The README documents allow-list containment, shows a before-and-after example, and lists limitations.
