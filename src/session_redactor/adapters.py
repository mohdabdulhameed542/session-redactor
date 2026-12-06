import json
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Literal, cast

type InputFormat = Literal["auto", "jsonl", "json", "messages"]

_MISSING = object()


class ParseError(ValueError):
    """A structural error safe to report without including input text."""


@dataclass(frozen=True)
class Fields:
    role: str = "role"
    content: str = "content"
    timestamp: str = "timestamp"


@dataclass(frozen=True)
class Turn:
    role: str
    text: str


@dataclass(frozen=True)
class Session:
    title: str
    date: date | None
    turns: tuple[Turn, ...]
    dropped_non_text_parts: int = 0


def _object(value: object, location: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ParseError(f"{location}: expected an object")
    return cast(dict[str, object], value)


def _loads(text: str, location: str) -> object:
    try:
        return json.loads(text)
    except json.JSONDecodeError as error:
        raise ParseError(
            f"{location}: invalid JSON at line {error.lineno}, column {error.colno}"
        ) from None
    except (ValueError, RecursionError):
        raise ParseError(f"{location}: JSON exceeds the parser limits") from None


def _jsonl(text: str) -> list[object]:
    return [
        _object(_loads(line, f"line {number}"), f"line {number}")
        for number, line in enumerate(text.split("\n"), 1)
        if line.strip()
    ]


def _field(record: dict[str, object], path: str) -> object:
    if path in record:
        return record[path]
    value: object = record
    for part in path.split("."):
        if not isinstance(value, dict):
            return _MISSING
        value = cast(dict[str, object], value).get(part, _MISSING)
    return value


def _messages(
    data: object, fields: Fields, *, single: bool
) -> tuple[list[object], dict[str, object]]:
    if isinstance(data, list):
        return cast(list[object], data), {}
    envelope = _object(data, "session")
    messages = envelope.get("messages")
    if isinstance(messages, list):
        return cast(list[object], messages), envelope
    if single and _field(envelope, fields.role) is not _MISSING:
        return [envelope], {}
    raise ParseError("session: expected a message list or a messages array")


def _text(value: object, location: str) -> tuple[str, int]:
    if isinstance(value, str):
        return value, 0
    if value is None or value is _MISSING:
        return "", 0
    if not isinstance(value, list):
        raise ParseError(f"{location}: expected text, text parts or null")
    parts: list[str] = []
    dropped = 0
    for item in cast(list[object], value):
        part = _object(item, location)
        if part.get("type") not in (None, "text", "input_text", "output_text"):
            dropped += 1
            continue
        text = part.get("text")
        if not isinstance(text, str):
            raise ParseError(f"{location}: expected a string in the text part")
        parts.append(text)
    return "".join(parts), dropped


def _tool_call(value: object, location: str, *, argument_field: str = "arguments") -> Turn:
    function = _object(value, location)
    name = function.get("name")
    arguments = function.get(argument_field)
    if not isinstance(name, str) or not isinstance(arguments, str):
        raise ParseError(f"{location}: expected a tool name and arguments")
    return Turn("tool", f"{name}\n{arguments}")


def _tool_calls(message: dict[str, object], location: str) -> list[Turn]:
    calls = message.get("tool_calls")
    turns: list[Turn] = []
    if calls is not None:
        if not isinstance(calls, list):
            raise ParseError(f"{location}: expected a tool call list")
        for value in cast(list[object], calls):
            call = _object(value, location)
            if call.get("type") == "custom":
                turns.append(_tool_call(call.get("custom"), location, argument_field="input"))
            else:
                turns.append(_tool_call(call.get("function"), location))
    if message.get("function_call") is not None:
        turns.append(_tool_call(message["function_call"], location))
    return turns


def _date(value: object) -> date | None:
    try:
        if isinstance(value, str):
            return datetime.fromisoformat(value).date()
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return datetime.fromtimestamp(value, UTC).date()
    except (ValueError, OverflowError, OSError):
        pass
    return None


def parse(data: bytes, input_format: InputFormat, fields: Fields) -> Session:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ParseError("expected UTF-8 text") from None
    metadata: dict[str, object] = {}
    if input_format == "jsonl":
        messages = _jsonl(text)
    elif input_format == "auto":
        try:
            decoded = _loads(text, "session")
        except ParseError as error:
            if not text.strip():
                raise error from None
            messages = _jsonl(text)
        else:
            messages, metadata = _messages(decoded, fields, single=True)
    else:
        decoded = _loads(text, "session")
        messages, metadata = _messages(decoded, fields, single=input_format == "messages")

    raw_title = metadata.get("title")
    title = raw_title if isinstance(raw_title, str) else "Session"
    session_date = _date(_field(metadata, fields.timestamp)) or _date(metadata.get("created"))
    turns: list[Turn] = []
    dropped_non_text_parts = 0
    for index, value in enumerate(messages, 1):
        location = f"message {index}"
        message = _object(value, location)
        role = _field(message, fields.role)
        if not isinstance(role, str) or not role.strip():
            raise ParseError(f"{location}: expected a role")
        raw_content = _field(message, fields.content)
        if raw_content is _MISSING and not (
            message.get("tool_calls") or message.get("function_call")
        ):
            raise ParseError(f"{location}: missing content")
        role = role.strip().lower()
        if role == "function":
            role = "tool"
        elif role == "developer":
            role = "system"
        elif role not in {"user", "assistant", "system", "tool"}:
            role = "other"
        content, dropped = _text(raw_content, location)
        dropped_non_text_parts += dropped
        tool_turns = _tool_calls(message, location)
        if content or role != "assistant" or not tool_turns:
            turns.append(Turn(role, content))
        turns.extend(tool_turns)
        if session_date is None:
            session_date = _date(_field(message, fields.timestamp))
    return Session(title, session_date, tuple(turns), dropped_non_text_parts)
