# Draft issues

## Add a JSON Lines line-count test

Labels `good first issue`, `tests`

Verify that blank lines preceding a bad record count toward the reported line number.

Acceptance criteria

- Create a fixture with blank lines before a malformed record.
- Assert the filename, line number, and nonzero exit status.

## Document role filtering with tool calls

Labels `good first issue`, `documentation`

Show how to export user and assistant text from a transcript containing tool calls.

Acceptance criteria

- Add a command using an existing corpus path.
- Describe the turns kept by `--text-only`.

## Test repeated source basenames

Labels `good first issue`, `tests`

Exercise backfill with two transcripts named alike in different directories.

Acceptance criteria

- Verify both exports exist and contain their own transcript text.
- Verify a second run skips both inputs.

## Document date fallback with an example

Labels `good first issue`, `documentation`

Explain which date the CLI picks when a transcript has no usable timestamp.

Acceptance criteria

- Describe the fallback to the source modification date in UTC.
- Include a command that still works with an input without a timestamp.
