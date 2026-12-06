# Good first issues

## Add a JSON Lines line-count test

Labels: `good first issue`, `tests`

A malformed record after blank lines should be reported with the physical line number. Write a fixture with blank lines before the bad record, then assert the file name, the line number, and a nonzero exit status.

## Document role filtering with tool calls

Labels: `good first issue`, `documentation`

The README does not show which turns `--text-only` keeps when a transcript contains tool calls. Add a command that uses a path from the test corpus and list the turns it keeps.

## Test repeated source basenames

Labels: `good first issue`, `tests`

- Run backfill on two transcripts with the same file name in different directories.
- Check that each export holds its own transcript text.
- Check that a second run skips both.

## Document date fallback with an example

Labels: `good first issue`, `documentation`

The README says the archive date falls back to the source file's modification time in UTC, but shows no example. Add a command that exports a corpus transcript without timestamps and the archive filename it produces.
