import argparse
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import cast

from .adapters import Fields, InputFormat, ParseError
from .backfill import backfill, describe
from .export import Options, atomic_write, json_bytes, read_source, render, safe_path
from .redaction import Redactor


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=("auto", "jsonl", "json", "messages"), default="auto")
    parser.add_argument("--role-field", default="role", help="field path for the message role")
    parser.add_argument(
        "--content-field", default="content", help="field path for the message text"
    )
    parser.add_argument(
        "--timestamp-field", default="timestamp", help="field path for the date or time"
    )
    parser.add_argument(
        "--allow", action="append", default=[], help="allow an exact value (repeatable)"
    )
    parser.add_argument(
        "--allow-pattern", action="append", default=[], help="allow a full-match regex (repeatable)"
    )
    parser.add_argument(
        "--report", "--report-json", type=Path, help="write the count report as JSON"
    )


def _filters(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--drop-tools", "--drop-tool-output", action="store_true")
    parser.add_argument("--drop-system", action="store_true")
    parser.add_argument("--text-only", "--user-assistant-only", action="store_true")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Export redacted session transcripts.")
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("export", help="export one transcript")
    export.add_argument("source", type=Path, metavar="FILE")
    export.add_argument("-o", "--output", required=True, type=Path, metavar="OUT.md")
    _common(export)
    _filters(export)

    batch = commands.add_parser("backfill", help="export a directory of transcripts")
    batch.add_argument("source", type=Path, metavar="SRC")
    batch.add_argument("destination", type=Path, metavar="DEST")
    batch.add_argument("--dry-run", action="store_true", help="report without writing files")
    batch.add_argument("--force", action="store_true", help="process unchanged transcripts")
    _common(batch)
    _filters(batch)

    scan = commands.add_parser("scan", help="report detections in one transcript")
    scan.add_argument("source", type=Path, metavar="FILE")
    _common(scan)
    return parser


def _options(args: argparse.Namespace) -> Options:
    try:
        patterns = tuple(re.compile(pattern) for pattern in args.allow_pattern)
    except re.error:
        raise ParseError("invalid allow-list regex") from None
    return Options(
        cast(InputFormat, args.format),
        Fields(args.role_field, args.content_field, args.timestamp_field),
        Redactor(frozenset(args.allow), patterns),
        getattr(args, "drop_tools", False),
        getattr(args, "drop_system", False),
        getattr(args, "text_only", False),
    )


def _error(path: Path, reason: str) -> None:
    print(f"{safe_path(path)}: {reason}", file=sys.stderr)


def _report(data: object, path: Path | None) -> None:
    content = json_bytes(data)
    print(content.decode("utf-8"), end="")
    if path is not None:
        atomic_write(path, content)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    source = cast(Path, args.source)
    report_path = cast(Path | None, args.report)
    error_path = source
    try:
        options = _options(args)
        if args.command == "backfill":
            destination = cast(Path, args.destination).resolve()
            result = backfill(
                source.resolve(),
                destination,
                options,
                dry_run=args.dry_run,
                force=args.force,
                report_path=(
                    report_path.parent.resolve() / report_path.name
                    if report_path is not None
                    else None
                ),
                on_error=_error,
            )
            if report_path is not None:
                error_path = report_path
            _report(result.report(), None if args.dry_run else report_path)
            return int(result.failed > 0)

        output = cast(Path, args.output) if args.command == "export" else None
        paths = [path.resolve() for path in (source, output, report_path) if path is not None]
        if len(set(paths)) != len(paths):
            raise ParseError("input, Markdown output and report must use different paths")
        markdown, counts, dropped = render(read_source(source), options)
        if output is not None:
            error_path = output
            atomic_write(output, markdown)
        if report_path is not None:
            error_path = report_path
        _report({"counts": dict(counts), "dropped_non_text_parts": dropped}, report_path)
        return 0
    except (OSError, ParseError) as error:
        _error(error_path, describe(error))
        return 1
