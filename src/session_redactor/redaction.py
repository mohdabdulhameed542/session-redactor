import math
import re
from collections import Counter
from dataclasses import dataclass
from re import Match, Pattern

DETECTOR_VERSION = 3

_PEM = (
    r"-----BEGIN (?P<label>(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----"
    r"(?:[\s\S]*?-----END (?P=label)-----|[\s\S]*?(?=\r?\n[ \t]*\r?\n|\Z))"
)
_ASSIGN = r"""["']?[ \t]*[:=][ \t]*"""
_QUOTED_VALUE = r"""(?:"(?P<double>(?:\\.|[^"\\\r\n])+)"|'(?P<single>[^'\r\n]+)'|"""
_VALUE = re.compile(_QUOTED_VALUE + r"(?P<bare>[A-Za-z0-9_./~+%@$!^?&*=-]+))")
_PASSWORD_VALUE = re.compile(_QUOTED_VALUE + r"""(?P<bare>[^\s"'`,;{}\[\]<>]+))""")
_PASSWORD_NAMES = {"password", "passwd", "pwd", "passphrase"}
# Check each full name once, including hyphenated names that have no assignment.
_ASSIGNMENT = re.compile(r"(?i)(?<![\w-])([a-z0-9_-]++)" + _ASSIGN)
_SECRET_NAME = re.compile(
    r"(?i)(?:^|[_-])(?:api|access|auth|client|db|private|session|refresh)?"
    r"(?:password|passwd|pwd|passphrase|secret|token|key)(?=[_-]|$)"
)
_CLOUD_SECRET = (
    r"(?i:\b(?:(?:aws[_-]?)?secret[_-]?access[_-]?key|aws[_-]secret[_-]key)"
    + _ASSIGN
    + r"""["']?)(?P<value>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"""
)
_AUTH = r"""(?i:\bauthorization""" + _ASSIGN + r"""["']?"""
_URL = (
    r"""(?i:(?<![a-z0-9+.-])(?>[a-z0-9+.-]*?\b[a-z])[a-z0-9+.-]*+://)[^:@/\s<>"']*:"""
    r"""(?P<value>[^@/?#\s<>"']+)@(?=[a-zA-Z0-9\[])"""
)
_CONNECTION = re.compile(
    r"""(?i)(?:^|[;"'])[ \t]*(?:password|pwd|accountkey|sharedaccesskey)"""
    r"""[ \t]*=[ \t]*(?:"(?P<double>[^"\r\n]+)"|'(?P<single>[^'\r\n]+)'|"""
    r"""\{(?P<braced>(?:}}|[^}\r\n])+)\}|(?P<bare>[^;"'\r\n\x60]+))""",
    re.MULTILINE,
)
_CONNECTION_FIELD = re.compile(
    r"""(?i)(?:^|[;"'\s])(?:server|host|address|data source|database|initial catalog|"""
    r"""user id|uid|user|driver|accountname|endpoint|endpoint suffix|"""
    r"""endpointsuffix|defaultendpointsprotocol)[ \t]*=""",
)
_UUID = re.compile(r"(?i)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_HEX = re.compile(r"(?i)[0-9a-f]+")


@dataclass(frozen=True)
class Detector:
    kind: str
    pattern: Pattern[str]
    group: str | int = 0


_DETECTORS = (
    Detector("private_key", re.compile(_PEM)),
    Detector(
        "bearer",
        re.compile(_AUTH + r"bearer[ \t]+)(?P<value>[A-Za-z0-9._~+/-]+=*)"),
        "value",
    ),
    Detector(
        "basic",
        re.compile(_AUTH + r"basic[ \t]+)(?P<value>[A-Za-z0-9+/]{4,}={0,2})(?![\w+/=-])"),
        "value",
    ),
    Detector(
        "auth_token",
        re.compile(_AUTH + r"(?:ssws|token)[ \t]+)(?P<value>[A-Za-z0-9._~+/-]{8,}=*)"),
        "value",
    ),
    Detector(
        "cookie",
        re.compile(
            r"""(?im)^[ \t]*["']?(?:set-)?cookie["']?[ \t]*:[ \t]*["']?"""
            r"""(?P<value>[^\s=;,"']+=[^\r\n"']+)"""
        ),
        "value",
    ),
    Detector("url_password", re.compile(_URL), "value"),
    Detector("connection_string", _CONNECTION),
    Detector("cloud_secret_key", re.compile(_CLOUD_SECRET), "value"),
    Detector("cloud_access_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    Detector(
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b"),
    ),
    Detector(
        "slack_token",
        re.compile(r"\bxox[baprs](?=[-A-Za-z0-9]{12,}\b)(?:-[A-Za-z0-9]+){2,}\b"),
    ),
    Detector("api_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}")),
    Detector("google_api_key", re.compile(r"\bAIza[A-Za-z0-9_-]{35}(?![\w-])")),
    Detector(
        "gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+)*(?![\w-])")
    ),
    Detector("stripe_key", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{24,}\b")),
    Detector("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    Detector("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]+\b")),
    Detector("assigned_secret", _ASSIGNMENT),
    Detector(
        "email",
        re.compile(
            r"(?<![\w.+%-])[A-Za-z0-9_+%-]+(?:\.[A-Za-z0-9_+%-]+)*@"
            r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}"
            r"(?![\w-]|\.[A-Za-z0-9])"
        ),
    ),
)


@dataclass(frozen=True, order=True)
class Span:
    start: int
    end: int
    priority: int


def _high_entropy(value: str) -> bool:
    if len(value) < 12 or _UUID.fullmatch(value):
        return False
    if len(value) in {32, 40, 56, 64, 96, 128} and _HEX.fullmatch(value):
        return False
    frequencies = (count / len(value) for count in Counter(value).values())
    return -sum(frequency * math.log2(frequency) for frequency in frequencies) >= 3.0


def _value_group(match: Match[str]) -> str:
    return next(name for name, value in match.groupdict().items() if value is not None)


def _connection_value(text: str, match: Match[str]) -> tuple[int, int] | None:
    start_of_line = text.rfind("\n", 0, match.start()) + 1
    end_of_line = text.find("\n", match.end())
    line = text[start_of_line:] if end_of_line == -1 else text[start_of_line:end_of_line]
    if ";" not in line or not _CONNECTION_FIELD.search(line):
        return None
    group = _value_group(match)
    start, end = match.span(group)
    if group == "bare":
        end = start + len(text[start:end].rstrip())
    return (start, end) if start < end else None


def _spans(text: str, detector: Detector, priority: int) -> list[Span]:
    spans: list[Span] = []
    value_end = 0
    for match in detector.pattern.finditer(text):
        if detector.kind == "connection_string":
            bounds = _connection_value(text, match)
            if bounds is None:
                continue
            start, end = bounds
        elif detector.kind == "assigned_secret":
            if match.start() < value_end:
                continue
            name = match[1]
            is_password = name.lower() in _PASSWORD_NAMES
            if not is_password and not _SECRET_NAME.search(name):
                continue
            value_pattern = _PASSWORD_VALUE if is_password else _VALUE
            value = value_pattern.match(text, match.end())
            if value is None:
                continue
            value_end = value.end()
            start, end = value.span(_value_group(value))
            if is_password and end - start < 4:
                continue
            if not is_password and not _high_entropy(text[start:end]):
                continue
        else:
            start, end = match.span(detector.group)
        spans.append(Span(start, end, priority))
    return spans


def _contains(container: Span, item: Span) -> bool:
    return container.start <= item.start and item.end <= container.end


def _overlaps(first: Span, second: Span) -> bool:
    return first.start < second.end and second.start < first.end


def _merge(spans: list[Span]) -> list[Span]:
    merged: list[Span] = []
    for span in sorted(spans):
        if merged and _overlaps(merged[-1], span):
            previous = merged.pop()
            span = Span(
                previous.start, max(previous.end, span.end), min(previous.priority, span.priority)
            )
        merged.append(span)
    return merged


@dataclass(frozen=True)
class Redactor:
    allow_values: frozenset[str] = frozenset()
    allow_patterns: tuple[Pattern[str], ...] = ()

    def redact(self, text: str, counts: Counter[str]) -> str:
        spans: list[Span] = []
        allowed: list[Span] = []
        url_passwords: list[Span] = []
        for priority, detector in enumerate(_DETECTORS):
            for span in _spans(text, detector, priority):
                if detector.kind == "url_password":
                    url_passwords.append(span)
                if detector.kind == "email" and any(
                    password.end == text.find("@", span.start, span.end)
                    and _overlaps(password, span)
                    for password in url_passwords
                ):
                    continue
                value = text[span.start : span.end]
                if value in self.allow_values or any(
                    pattern.fullmatch(value) for pattern in self.allow_patterns
                ):
                    allowed.append(span)
                else:
                    spans.append(span)

        pieces: list[str] = []
        cursor = 0
        for span in _merge(
            [item for item in spans if not any(_contains(a, item) for a in allowed)]
        ):
            kind = _DETECTORS[span.priority].kind
            pieces.extend((text[cursor : span.start], f"[REDACTED:{kind}]"))
            counts[kind] += 1
            cursor = span.end
        pieces.append(text[cursor:])
        return "".join(pieces)
