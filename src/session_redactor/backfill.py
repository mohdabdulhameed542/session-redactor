import json
import re
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import cast

from .adapters import ParseError
from .export import (
    Options,
    Source,
    atomic_write,
    digest,
    json_bytes,
    read_source,
    render,
    safe_path,
)

STATE_NAME = ".session-redactor-state.json"
_STATE_VERSION = 1
_INPUT_SUFFIXES = {".json", ".jsonl", ".ndjson"}
_OUTPUT_PREFIX = "session-"
_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class Entry:
    source_path: str
    size: int
    mtime_ns: int
    sha256: str
    options_sha256: str
    output_sha256: str

    def matches(self, source: Source, signature: str, output: Path) -> bool:
        if (source.size, source.mtime_ns, source.sha256, signature) != (
            self.size,
            self.mtime_ns,
            self.sha256,
            self.options_sha256,
        ):
            return False
        try:
            return (
                not output.is_symlink()
                and output.is_file()
                and digest(output.read_bytes()) == self.output_sha256
            )
        except OSError:
            return False


@dataclass
class Result:
    counts: Counter[str] = field(default_factory=Counter)
    exported: int = 0
    skipped: int = 0
    failed: int = 0
    would_export: int = 0
    dropped_by_session: dict[str, int] = field(default_factory=dict)

    def report(self) -> dict[str, object]:
        return {
            "counts": dict(self.counts),
            "dropped_non_text_parts": sum(self.dropped_by_session.values()),
            "sessions": {
                name: {"dropped_non_text_parts": dropped}
                for name, dropped in self.dropped_by_session.items()
            },
            "exported": self.exported,
            "skipped": self.skipped,
            "failed": self.failed,
            "would_export": self.would_export,
        }


def _load_state(path: Path) -> dict[str, Entry]:
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return {}
    try:
        data: object = json.loads(raw)
        if not isinstance(data, dict) or data.get("version") != _STATE_VERSION:
            raise ValueError
        records = data.get("entries")
        if not isinstance(records, dict):
            raise ValueError
        entries: dict[str, Entry] = {}
        for identifier, record in cast(dict[str, object], records).items():
            if not _DIGEST.fullmatch(identifier) or not isinstance(record, dict):
                raise ValueError
            source_path = record.get("source_path")
            size = record.get("size")
            mtime_ns = record.get("mtime_ns")
            source_sha = record.get("sha256")
            options_sha = record.get("options_sha256")
            output_sha = record.get("output_sha256")
            if (
                not isinstance(source_path, str)
                or type(size) is not int
                or type(mtime_ns) is not int
                or not isinstance(source_sha, str)
                or not _DIGEST.fullmatch(source_sha)
                or not isinstance(options_sha, str)
                or not _DIGEST.fullmatch(options_sha)
                or not isinstance(output_sha, str)
                or not _DIGEST.fullmatch(output_sha)
            ):
                raise ValueError
            entries[identifier] = Entry(
                safe_path(source_path), size, mtime_ns, source_sha, options_sha, output_sha
            )
        return entries
    except (ValueError, UnicodeError, RecursionError):
        raise ParseError(f"{STATE_NAME}: invalid backfill state") from None


def _sources(root: Path, destination: Path, on_error: Callable[[OSError], None]) -> Iterator[Path]:
    for directory, folders, names in root.walk(on_error=on_error):
        folders[:] = sorted(
            name
            for name in folders
            if directory / name != destination and not (directory / name).is_junction()
        )
        for name in sorted(names):
            path = directory / name
            if path.suffix.lower() in _INPUT_SUFFIXES and not path.is_symlink() and path.is_file():
                yield path


def _output_name(relative: Path, identifier: str) -> str:
    name = relative.name
    safe_name = safe_path(name)
    if name != safe_name or len(name.encode("utf-8", errors="surrogateescape")) > 165:
        return f"{_OUTPUT_PREFIX}{identifier}.md"
    if relative.parent == Path(".") and not name.lower().startswith(_OUTPUT_PREFIX):
        return f"{name}.md"
    return f"{_OUTPUT_PREFIX}{identifier}-{name}.md"


def describe(error: OSError | ParseError) -> str:
    if isinstance(error, ParseError):
        return str(error)
    if error.errno is not None:
        return f"{type(error).__name__} (error {error.errno})"
    return type(error).__name__


def backfill(
    root: Path,
    destination: Path,
    options: Options,
    *,
    dry_run: bool,
    force: bool,
    report_path: Path | None,
    on_error: Callable[[Path, str], None],
) -> Result:
    state_path = destination / STATE_NAME
    if not root.is_dir():
        raise ParseError("source must be a directory")
    if root == destination:
        raise ParseError("source and destination must be different directories")
    if report_path == state_path or (
        report_path is not None
        and report_path.is_relative_to(root)
        and not (destination.is_relative_to(root) and report_path.is_relative_to(destination))
    ):
        raise ParseError("report path overlaps the source directory or state file")
    state = _load_state(state_path)
    signature = options.signature()
    result = Result()

    def walk_error(error: OSError) -> None:
        result.failed += 1
        on_error(Path(error.filename) if error.filename else root, describe(error))

    for path in _sources(root, destination, walk_error):
        relative = path.relative_to(root)
        identifier = digest(relative.as_posix().encode("utf-8", errors="surrogateescape"))
        output = destination / _output_name(relative, identifier)
        if report_path is not None and (
            report_path == output or report_path.is_relative_to(output)
        ):
            raise ParseError("report path overlaps a Markdown output")
        try:
            source = read_source(path)
            previous = state.get(identifier)
            if not force and previous is not None and previous.matches(source, signature, output):
                result.skipped += 1
                continue
            markdown, counts, dropped = render(source, options)
            if dry_run:
                result.would_export += 1
            else:
                atomic_write(output, markdown)
                state[identifier] = Entry(
                    safe_path(relative.as_posix()),
                    source.size,
                    source.mtime_ns,
                    source.sha256,
                    signature,
                    digest(markdown),
                )
                result.exported += 1
            result.counts.update(counts)
            result.dropped_by_session[output.name] = dropped
        except (OSError, ParseError) as error:
            result.failed += 1
            on_error(path, describe(error))

    if result.exported:
        try:
            content = {
                "version": _STATE_VERSION,
                "entries": {k: asdict(v) for k, v in state.items()},
            }
            atomic_write(state_path, json_bytes(content))
        except OSError as error:
            result.failed += 1
            on_error(state_path, describe(error))
    return result
