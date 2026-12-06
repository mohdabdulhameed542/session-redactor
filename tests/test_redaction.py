import re
from collections import Counter

import pytest

from session_redactor.redaction import Redactor

from .fixture_values import VALUES

_HASH = "0123456789abcdef" * 4
_GUID = "00000000-0000-0000-0000-000000000000"


def _check(text: str, expected: str, kind: str) -> None:
    counts: Counter[str] = Counter()
    assert Redactor().redact(text, counts) == expected.replace("{}", f"[REDACTED:{kind}]")
    assert counts == {kind: 1}


@pytest.mark.parametrize(
    ("kind", "text", "expected", "near_miss"),
    [
        (
            "private_key",
            VALUES["PEM"],
            "{}",
            VALUES["PEM"].replace("PRIVATE", "PUBLIC"),
        ),
        (
            "cloud_access_key",
            VALUES["CLOUD_ACCESS"],
            "{}",
            VALUES["CLOUD_ACCESS"][:-1],
        ),
        (
            "cloud_secret_key",
            f'AWS_SECRET_ACCESS_KEY="{VALUES["CLOUD_SECRET"]}"',
            'AWS_SECRET_ACCESS_KEY="{}"',
            f"AWS_SECRET_ACCESS_KEY={'0' * 39}",
        ),
        (
            "github_token",
            VALUES["GITHUB"],
            "{}",
            VALUES["GITHUB"] + "0",
        ),
        (
            "slack_token",
            VALUES["SLACK"],
            "{}",
            VALUES["SLACK"].replace("xb", "xo"),
        ),
        (
            "jwt",
            VALUES["JWT"],
            "{}",
            VALUES["JWT"].rsplit(".", 1)[0],
        ),
        (
            "bearer",
            "authorization: bEaReR EXAMPLE0123456789",
            "authorization: bEaReR {}",
            "Authorization: Bearer",
        ),
        (
            "basic",
            f'"Authorization": "Basic {VALUES["BASIC"]}"',
            '"Authorization": "Basic {}"',
            "Authorization: Basic <value>",
        ),
        (
            "url_password",
            "postgres://example:EXAMPLE%40123@example.com/db",
            "postgres://example:{}@example.com/db",
            "postgres://example.com:5432/db",
        ),
        (
            "connection_string",
            "Pwd={EXAMPLE;VALUE}}};Driver=Example",
            "Pwd={{}};Driver=Example",
            "Pwd=example;Mode=ReadOnly",
        ),
        (
            "assigned_secret",
            'settings.apiKey = "EXAMPLE 0123456789 EXAMPLE"',
            'settings.apiKey = "{}"',
            "secret = EXAMPLEEXAMPLEEXAMPLE",
        ),
        (
            "email",
            "Write to reader+archive@example.com.",
            "Write to {}.",
            "Write to reader@@example.com.",
        ),
    ],
)
def test_detector(kind: str, text: str, expected: str, near_miss: str) -> None:
    _check(text, expected, kind)
    counts: Counter[str] = Counter()
    assert Redactor().redact(near_miss, counts) == near_miss
    assert not counts


@pytest.mark.parametrize(
    "text",
    [
        f'revision = "{_HASH}"',
        f'key = "{_HASH}"',
        f'token = "{_GUID}"',
        'secret = "short"',
        "A name such as password should remain readable.",
        "https://example.com/path",
        "Use [REDACTED:jwt] for the value.",
    ],
)
def test_ordinary_text(text: str) -> None:
    counts: Counter[str] = Counter()
    assert Redactor().redact(text, counts) == text
    assert not counts


def test_precedence_and_repeated_matches() -> None:
    jwt = VALUES["JWT"]
    github = VALUES["GITHUB"]
    text = f"Authorization: Bearer {jwt}\napi_token={github}\n{jwt}"
    counts: Counter[str] = Counter()
    assert Redactor().redact(text, counts) == (
        "Authorization: Bearer [REDACTED:bearer]\napi_token=[REDACTED:github_token]\n[REDACTED:jwt]"
    )
    assert counts == {"bearer": 1, "github_token": 1, "jwt": 1}


def test_allow_list_full_matches() -> None:
    jwt = VALUES["JWT"]
    private_key = VALUES["PEM"].replace("EXAMPLE" * 5, "reader@example.com")
    counts: Counter[str] = Counter()
    redactor = Redactor(
        frozenset({jwt, private_key}),
        (re.compile(r"reader(?:\+archive)?@example\.com"), re.compile("other")),
    )
    safe = f"Authorization: Bearer {jwt}\n{private_key}\nreader+archive@example.com"
    assert redactor.redact(safe + "\nother@example.com", counts) == safe + "\n[REDACTED:email]"
    assert counts == {"email": 1}
