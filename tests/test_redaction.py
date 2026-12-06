import re
from collections import Counter
from time import perf_counter

import pytest

from session_redactor.redaction import Redactor

from .fixture_values import VALUES

_HASH = "0123456789abcdef" * 4
_GUID = "00000000-0000-0000-0000-000000000000"
_PGP = "\n".join(
    ("-----BEGIN PGP PRIVATE KEY BLOCK-----", "EXAMPLE" * 5, "-----END PGP PRIVATE KEY BLOCK-----")
)
_AIZA = "".join(("AI", "za", "EXAMPLE" * 5))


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
        ("api_key", f"Use ({VALUES['API_KEY']}).", "Use ({}).", VALUES["API_KEY"][:-1]),
        (
            "api_key",
            f"Use {VALUES['API_PROJECT']} here.",
            "Use {} here.",
            VALUES["API_PROJECT"][:-6],
        ),
        ("gitlab_token", VALUES["GITLAB"], "{}", VALUES["GITLAB"][:-2]),
        ("stripe_key", VALUES["STRIPE_SECRET"], "{}", VALUES["STRIPE_SECRET"][:-1]),
        (
            "stripe_key",
            VALUES["STRIPE_RESTRICTED"],
            "{}",
            VALUES["STRIPE_RESTRICTED"].replace("live", "test"),
        ),
        ("npm_token", VALUES["NPM"], "{}", VALUES["NPM"] + "0"),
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
            "auth_token",
            "Authorization: SSWS EXAMPLE0123456789EXAMPLE",
            "Authorization: SSWS {}",
            "Authorization: SSWS",
        ),
        (
            "auth_token",
            '"authorization": "token EXAMPLE0123456789"',
            '"authorization": "token {}"',
            "Authorization: token short",
        ),
        (
            "private_key",
            _PGP,
            "{}",
            _PGP.replace("PRIVATE", "PUBLIC"),
        ),
        (
            "google_api_key",
            f"key={_AIZA}.",
            "key={}.",
            _AIZA[:-1],
        ),
        (
            "cookie",
            "Cookie: sid=EXAMPLE0123; theme=dark",
            "Cookie: {}",
            "Cookie: none",
        ),
        (
            "gitlab_token",
            "".join(("gl", "pat-", "EXAMPLE" * 5, ".01.EXAMPLE01")),
            "{}",
            "glpat-short",
        ),
        (
            "url_password",
            "-postgres://example:EXAMPLE%40123@example.com/db",
            "-postgres://example:{}@example.com/db",
            "postgres://example.com:5432/db",
        ),
        (
            "connection_string",
            "Pwd={EXAMPLE;VALUE}}};Driver=Example",
            "Pwd={{}};Driver=Example",
            "Pwd=abc;Mode=ReadOnly",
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


@pytest.mark.parametrize("suffix", ["", "\n\nPublic note", "\r\n \t\r\nPublic note"])
def test_truncated_private_key(suffix: str) -> None:
    truncated = VALUES["PEM"].rsplit("\n", 1)[0]
    _check(f"Key:\n{truncated}{suffix}", f"Key:\n{{}}{suffix}", "private_key")


def test_private_key_with_blank_line_before_footer() -> None:
    key = VALUES["PEM"].replace("\n", "\n\n", 1)
    _check(f"{key}\nPublic note", "{}\nPublic note", "private_key")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("password=fern", "password={}"),
        ("PASSWD: 'moss'", "PASSWD: '{}'"),
        ('"pwd": "reed"', '"pwd": "{}"'),
        ("passphrase = 'oak tree'", "passphrase = '{}'"),
    ],
)
def test_password_without_entropy(text: str, expected: str) -> None:
    _check(text, expected, "assigned_secret")


def test_long_hyphen_run() -> None:
    prefix = "a-" * 25_000
    start = perf_counter()
    _check(f"{prefix} password=fern", f"{prefix} password={{}}", "assigned_secret")
    assert perf_counter() - start < 1


@pytest.mark.parametrize(
    "text",
    [
        f'revision = "{_HASH}"',
        f'key = "{_HASH}"',
        f'token = "{_GUID}"',
        'secret = "short"',
        'password = "abc"',
        "api-token: fern",
        "db_password=fern",
        "x" + VALUES["API_KEY"],
        VALUES["GITLAB"][:-1],
        VALUES["NPM"][:-1],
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
