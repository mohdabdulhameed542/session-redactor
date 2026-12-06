import json
import subprocess
import sys
import sysconfig
from collections import Counter
from pathlib import Path
from typing import cast

import pytest

from session_redactor.adapters import InputFormat
from session_redactor.export import Options, read_source, render

from .fixture_values import CORPUS, CORPUS_SECRETS, materialize

FIXTURES = sorted(path for path in CORPUS.glob("*/*") if path.suffix != ".md")
KINDS = {
    "private_key",
    "cloud_access_key",
    "cloud_secret_key",
    "github_token",
    "slack_token",
    "api_key",
    "gitlab_token",
    "stripe_key",
    "npm_token",
    "jwt",
    "bearer",
    "basic",
    "url_password",
    "connection_string",
    "assigned_secret",
    "email",
}


def _expected(path: Path) -> bytes:
    return path.with_suffix(path.suffix + ".md").read_text(encoding="utf-8").encode("utf-8")


@pytest.mark.parametrize("fixture", FIXTURES, ids=lambda path: path.relative_to(CORPUS).as_posix())
def test_corpus_snapshot(fixture: Path, tmp_path: Path) -> None:
    path = tmp_path / fixture.name
    path.write_bytes(materialize(fixture))
    source = read_source(path)
    explicit = cast(InputFormat, fixture.parent.name)
    result, counts, dropped = render(source, Options(input_format=explicit))
    assert result == _expected(fixture)
    assert render(source, Options()) == (result, counts, dropped)


def _fixture_free(content: str) -> None:
    if any(value in content or value.replace("\n", r"\n") in content for value in CORPUS_SECRETS):
        pytest.fail("a fixture value survived redaction", pytrace=False)


def test_corpus_cli_never_writes_fixture_values(tmp_path: Path) -> None:
    source = tmp_path / "input"
    dest = tmp_path / "output"
    report = dest / "counts.json"
    for fixture in FIXTURES:
        path = source / fixture.relative_to(CORPUS)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(materialize(fixture))

    entry_point = Path(sysconfig.get_path("scripts")) / (
        "session-redactor.exe" if sys.platform == "win32" else "session-redactor"
    )
    process = subprocess.run(
        [str(entry_point), "backfill", str(source), str(dest), "--report", str(report)],
        capture_output=True,
        check=False,
        text=True,
    )
    _fixture_free(process.stdout)
    _fixture_free(process.stderr)
    assert process.returncode == 0, process.stderr

    contents = Counter(path.read_bytes() for path in dest.glob("*.md"))
    assert contents == Counter(_expected(fixture) for fixture in FIXTURES)
    for path in dest.rglob("*"):
        if path.is_file():
            _fixture_free(path.read_text(encoding="utf-8"))
    data = json.loads(report.read_bytes())
    assert data == json.loads(process.stdout)
    assert set(data["counts"]) == KINDS
    assert data["exported"] == len(FIXTURES)
    assert data["dropped_non_text_parts"] == 2
