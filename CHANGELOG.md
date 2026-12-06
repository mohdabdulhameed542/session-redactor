# Changelog

All notable changes to this project are documented here.

## Unreleased

- Redact truncated private keys, short values on password assignments, and additional API token formats.
- Keep assignment and URL matching linear on long hyphenated text.
- Re-export unchanged sources when the detector version changes.
- Accept dotted field paths and report dropped non-text content parts per session.
- Escape heading markers in Markdown turn text.
- Use `--format messages` for explicit single-message JSON input and `session-redactor` as the sole console script.
- Document allow-list containment and add a before-and-after example.

## [0.1.0] - 2026-12-06

### Added

- Export, scan, and recursive backfill commands for JSON and JSON Lines transcripts.
- Typed redaction, allow-lists, count reports, and atomic output writes.
- Corpus snapshots and a CLI check for surviving fixture values.
