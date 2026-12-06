import json
import os
import re
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from . import redaction
from .adapters import Fields, InputFormat, ParseError, parse
from .redaction import Redactor

_HEADINGS = {
    "user": "User",
    "assistant": "Assistant",
    "tool": "Tool",
    "system": "System",
    "other": "Other",
}
_TURN_HEADING = re.compile(r"(?<![^\r\n])( {0,3})(?=#)")


@dataclass(frozen=True)
class Options:
    input_format: InputFormat = "auto"
    fields: Fields = field(default_factory=Fields)
    redactor: Redactor = field(default_factory=Redactor)
    drop_tools: bool = False
    drop_system: bool = False
    text_only: bool = False

    def signature(self) -> str:
        values = (
            redaction.DETECTOR_VERSION,
            self.input_format,
            (self.fields.role, self.fields.content, self.fields.timestamp),
            sorted(self.redactor.allow_values),
            [(pattern.pattern, pattern.flags) for pattern in self.redactor.allow_patterns],
            self.drop_tools,
            self.drop_system,
            self.text_only,
        )
        return digest(json.dumps(values).encode("utf-8"))

    def includes(self, role: str) -> bool:
        if self.text_only:
            return role in {"user", "assistant"}
        return not (role == "tool" and self.drop_tools or role == "system" and self.drop_system)


@dataclass(frozen=True)
class Source:
    data: bytes
    size: int
    mtime_ns: int
    sha256: str


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def read_source(path: Path) -> Source:
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        data = stream.read()
        after = os.fstat(stream.fileno())
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise ParseError("file changed while it was being read")
    return Source(data, after.st_size, after.st_mtime_ns, digest(data))


def render(source: Source, options: Options) -> tuple[bytes, Counter[str], int]:
    session = parse(source.data, options.input_format, options.fields)
    counts: Counter[str] = Counter()
    title = " ".join(options.redactor.redact(session.title, counts).split()) or "Session"
    session_date = session.date or datetime.fromtimestamp(source.mtime_ns // 10**9, UTC).date()
    blocks = [f"# {title}", f"Date: {session_date.isoformat()}"]
    for turn in session.turns:
        if options.includes(turn.role):
            body = options.redactor.redact(turn.text, counts).rstrip("\r\n")
            body = _TURN_HEADING.sub(r"\1\\", body)
            blocks.append(f"## {_HEADINGS[turn.role]}\n\n{body}")
    try:
        markdown = ("\n\n".join(blocks).rstrip("\n") + "\n").encode("utf-8")
    except UnicodeEncodeError:
        raise ParseError("text contains an invalid Unicode character") from None
    return markdown, counts, session.dropped_non_text_parts


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def json_bytes(data: object) -> bytes:
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")


def safe_path(path: Path | str) -> str:
    scrubbed = Redactor().redact(str(path), Counter())
    return "".join(character if character.isprintable() else "?" for character in scrubbed)
