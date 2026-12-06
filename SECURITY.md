# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for a security problem.

Include what you found, how to reproduce it, and the impact you expect. You should get an acknowledgement within seven days.

## Scope

This policy covers the `session_redactor` package and its command-line tool: transcript parsing, redaction, Markdown export, and backfill state and output handling. Examples of in-scope reports are a credential shape that the documented detectors should catch but do not, output that reproduces a redacted value, and writes outside the requested output paths.

## Supported versions

Only the latest release, 0.1.0, receives fixes. Unreleased changes on the default branch are not a supported release.
