import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from session_redactor import redaction
from session_redactor.adapters import Fields, ParseError, parse
from session_redactor.backfill import STATE_NAME
from session_redactor.cli import main
from session_redactor.export import digest

from .fixture_values import VALUES

_EMAIL = "reader@example.com"


def _transcript(path: Path, text: str = _EMAIL) -> None:
    path.write_text(
        json.dumps({"role": "user", "timestamp": "2026-12-06", "content": text}) + "\n",
        encoding="utf-8",
    )


def test_custom_jsonl_fields_and_filters(tmp_path: Path) -> None:
    source = tmp_path / "custom.jsonl"
    output = tmp_path / "result.md"
    rows = [
        {"speaker": "system", "body": "System text"},
        {"speaker": "user", "body": "User text", "time": "2026-12-06T18:00:00+01:00"},
        {"speaker": "assistant", "body": [{"type": "text", "text": "Assistant text"}]},
        {"speaker": "tool", "body": "Tool text"},
        {"speaker": "note", "body": "Other text"},
    ]
    source.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
    args = [
        "export",
        str(source),
        "-o",
        str(output),
        "--format",
        "jsonl",
        "--role-field",
        "speaker",
        "--content-field",
        "body",
        "--timestamp-field",
        "time",
    ]

    assert main([*args, "--drop-tools"]) == 0
    result = output.read_text(encoding="utf-8")
    assert "## System" in result and "## Tool" not in result
    assert main([*args, "--drop-system"]) == 0
    result = output.read_text(encoding="utf-8")
    assert "## Tool" in result and "## System" not in result
    assert main([*args, "--text-only"]) == 0
    assert output.read_text(encoding="utf-8") == (
        "# Session\n\nDate: 2026-12-06\n\n## User\n\nUser text\n\n## Assistant\n\nAssistant text\n"
    )


def test_nested_fields_in_envelope(tmp_path: Path) -> None:
    source = tmp_path / "envelope.jsonl"
    output = tmp_path / "result.md"
    record = {"message": {"role": "user", "content": _EMAIL, "timestamp": "2026-12-06"}}
    data = json.dumps(record).encode("utf-8")
    source.write_bytes(data + b"\n" + data + b"\n")
    fields = Fields("message.role", "message.content", "message.timestamp")
    args = [
        "export",
        str(source),
        "-o",
        str(output),
        "--format",
        "jsonl",
        "--role-field",
        fields.role,
        "--content-field",
        fields.content,
        "--timestamp-field",
        fields.timestamp,
    ]
    assert main(args) == 0
    text = output.read_text(encoding="utf-8")
    assert text.count("## User\n\n[REDACTED:email]") == 2
    assert "Date: 2026-12-06" in text
    assert parse(data, "auto", fields).turns[0].text == _EMAIL
    assert parse(b'{"message":{"role":"user","content":null}}', "auto", fields).turns[0].text == ""
    with pytest.raises(ParseError, match="missing content"):
        parse(b'{"message":{"role":"user"}}', "auto", fields)


def test_scan_through_module(tmp_path: Path) -> None:
    source = tmp_path / "session.jsonl"
    report = tmp_path / "report.json"
    _transcript(source, f"{_EMAIL}\n{VALUES['GITHUB']}")
    process = subprocess.run(
        [
            sys.executable,
            "-m",
            "session_redactor",
            "scan",
            str(source),
            "--report",
            str(report),
        ],
        capture_output=True,
        check=False,
        text=True,
    )
    assert process.returncode == 0
    assert process.stderr == ""
    assert process.stdout == report.read_text(encoding="utf-8")
    assert json.loads(process.stdout) == {
        "counts": {"email": 1, "github_token": 1},
        "dropped_non_text_parts": 0,
    }
    assert all(value not in process.stdout for value in (_EMAIL, *VALUES.values()))
    assert sorted(path.name for path in tmp_path.iterdir()) == [report.name, source.name]


def test_cli_allow_options(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    source = tmp_path / "session.jsonl"
    output = tmp_path / "out.md"
    _transcript(source, f"{_EMAIL}\nsecond@example.com\n{VALUES['JWT']}")
    status = main(
        [
            "export",
            str(source),
            "-o",
            str(output),
            "--allow",
            _EMAIL,
            "--allow-pattern",
            r"second@example\.com",
        ]
    )
    assert status == 0
    assert json.loads(capsys.readouterr().out) == {
        "counts": {"jwt": 1},
        "dropped_non_text_parts": 0,
    }
    assert f"{_EMAIL}\nsecond@example.com\n[REDACTED:jwt]" in output.read_text(encoding="utf-8")


def test_backfill_skip_change_force_and_recover(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "input"
    dest = source / "output"
    source.mkdir()
    transcript = source / "session.jsonl"
    _transcript(transcript)
    output = dest / "session.jsonl.md"
    args = ["backfill", str(source), str(dest)]

    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["exported"] == 1
    state = json.loads((dest / STATE_NAME).read_bytes())
    (entry,) = state["entries"].values()
    info = transcript.stat()
    assert entry["source_path"] == "session.jsonl"
    assert entry["mtime_ns"] == info.st_mtime_ns
    assert entry["size"] == info.st_size
    assert entry["sha256"] == digest(transcript.read_bytes())

    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["skipped"] == 1

    _transcript(transcript, "public sample text")
    assert transcript.stat().st_size == info.st_size
    os.utime(transcript, ns=(info.st_atime_ns, info.st_mtime_ns))
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["exported"] == 1
    assert "public sample text" in output.read_text(encoding="utf-8")

    assert main([*args, "--force"]) == 0
    assert json.loads(capsys.readouterr().out)["exported"] == 1
    output.write_text("stale", encoding="utf-8")
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["exported"] == 1
    assert "public sample text" in output.read_text(encoding="utf-8")

    assert main([*args, "--text-only"]) == 0
    assert json.loads(capsys.readouterr().out)["exported"] == 1


def test_backfill_reexports_after_detector_version_change(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "input"
    source.mkdir()
    _transcript(source / "session.jsonl")
    destination = tmp_path / "archive"
    args = ["backfill", str(source), str(destination)]

    with monkeypatch.context() as previous:
        previous.setattr(redaction, "DETECTOR_VERSION", redaction.DETECTOR_VERSION - 1)
        assert main(args) == 0
        assert json.loads(capsys.readouterr().out)["exported"] == 1
        assert main(args) == 0
        assert json.loads(capsys.readouterr().out)["skipped"] == 1

    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["exported"] == 1
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["skipped"] == 1


def test_backfill_dry_run_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "input"
    source.mkdir()
    _transcript(source / "session.jsonl")
    dest = tmp_path / "dest"
    report = tmp_path / "reports" / "counts.json"
    assert main(["backfill", str(source), str(dest), "--dry-run", "--report", str(report)]) == 0
    assert not dest.exists()
    printed = json.loads(capsys.readouterr().out)
    assert json.loads(report.read_text(encoding="utf-8")) == printed
    assert printed == {
        "counts": {"email": 1},
        "dropped_non_text_parts": 0,
        "sessions": {"session.jsonl.md": {"dropped_non_text_parts": 0}},
        "exported": 0,
        "failed": 0,
        "skipped": 0,
        "would_export": 1,
    }


def test_errors_name_the_file_and_backfill_continues(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "input"
    source.mkdir()
    dest = tmp_path / "archive"
    bad = source / "broken.jsonl"
    bad.write_text(f'{{"role":"user","content":"{_EMAIL}"', encoding="utf-8")
    good = source / "valid.jsonl"
    _transcript(good)
    output = tmp_path / "broken.md"
    assert main(["export", str(bad), "-o", str(output)]) == 1
    error = capsys.readouterr().err
    assert bad.name in error and _EMAIL not in error
    assert not output.exists()

    assert main(["backfill", str(source), str(dest)]) == 1
    captured = capsys.readouterr()
    assert bad.name in captured.err and _EMAIL not in captured.err
    result = json.loads(captured.out)
    assert result["exported"] == 1 and result["failed"] == 1
    assert (dest / f"{good.name}.md").is_file()
    assert not (dest / f"{bad.name}.md").exists()


@pytest.mark.parametrize("replace_fails", [False, True])
def test_atomic_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace_fails: bool
) -> None:
    source = tmp_path / "session.jsonl"
    dest = tmp_path / "output"
    dest.mkdir()
    output = dest / "session.md"
    output.write_bytes(b"previous")
    _transcript(source)
    original_replace = Path.replace
    replaced: list[Path] = []

    def replace(temporary: Path, target: Path) -> Path:
        assert temporary.parent == dest
        assert temporary != output and target == output
        assert output.read_bytes() == b"previous"
        written = temporary.read_text(encoding="utf-8")
        assert _EMAIL not in written and "[REDACTED:email]" in written
        replaced.append(temporary)
        if replace_fails:
            raise OSError("replacement failed")
        return original_replace(temporary, target)

    monkeypatch.setattr(Path, "replace", replace)
    assert main(["export", str(source), "-o", str(output)]) == int(replace_fails)
    assert len(replaced) == 1
    assert list(dest.iterdir()) == [output]
    assert (output.read_bytes() == b"previous") is replace_fails


def test_backfill_report_cannot_replace_output(tmp_path: Path) -> None:
    source = tmp_path / "input"
    dest = tmp_path / "dest"
    source.mkdir()
    _transcript(source / "one.jsonl")
    assert main(["backfill", str(source), str(dest)]) == 0
    report = dest / "one.jsonl.md"
    markdown = report.read_bytes()
    assert main(["backfill", str(source), str(dest), "--report", str(report)]) == 1
    assert report.read_bytes() == markdown


def test_backfill_scrubs_source_name(tmp_path: Path) -> None:
    source = tmp_path / "input"
    dest = tmp_path / "dest"
    source.mkdir()
    _transcript(source / f"{_EMAIL}.jsonl")
    assert main(["backfill", str(source), str(dest)]) == 0
    (output,) = dest.glob("*.md")
    assert _EMAIL not in output.name
    state = (dest / STATE_NAME).read_text(encoding="utf-8")
    assert _EMAIL not in state


def test_text_part_boundary_is_redacted(tmp_path: Path) -> None:
    source = tmp_path / "parts.json"
    output = tmp_path / "result.md"
    data = [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "reader@"},
                {"type": "text", "text": "example.com"},
            ],
        }
    ]
    source.write_text(json.dumps(data), encoding="utf-8")
    assert main(["export", str(source), "-o", str(output)]) == 0
    assert "[REDACTED:email]" in output.read_text(encoding="utf-8")


def test_reports_dropped_non_text_parts_per_session(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "input"
    source.mkdir()
    mixed = source / "mixed.jsonl"
    content = [
        {"type": "text", "text": "Public note"},
        {"type": "tool_call", "arguments": _EMAIL},
        {"type": "tool_result", "output": _EMAIL},
        {"type": "image", "data": _EMAIL},
    ]
    mixed.write_text(json.dumps({"role": "user", "content": content}), encoding="utf-8")
    _transcript(source / "plain.jsonl", "Public note")
    output = tmp_path / "mixed.md"
    report = tmp_path / "report.json"
    expected = {"counts": {}, "dropped_non_text_parts": 3}
    assert main(["scan", str(mixed)]) == 0
    assert json.loads(capsys.readouterr().out) == expected
    assert main(["export", str(mixed), "-o", str(output), "--report", str(report)]) == 0
    assert json.loads(capsys.readouterr().out) == json.loads(report.read_bytes()) == expected
    assert "## User\n\nPublic note\n" in output.read_text(encoding="utf-8")

    assert main(["backfill", str(source), str(tmp_path / "archive")]) == 0
    batch = json.loads(capsys.readouterr().out)
    assert batch["dropped_non_text_parts"] == 3
    assert batch["sessions"] == {
        "mixed.jsonl.md": {"dropped_non_text_parts": 3},
        "plain.jsonl.md": {"dropped_non_text_parts": 0},
    }


def test_export_escapes_turn_headings(tmp_path: Path) -> None:
    source = tmp_path / "session.jsonl"
    output = tmp_path / "archive.md"
    _transcript(source, "# Fake session\n   ## Fake turn\r\n### Fake section\r# Fake heading")
    assert main(["export", str(source), "-o", str(output)]) == 0
    assert output.read_bytes().decode("utf-8") == (
        "# Session\n\nDate: 2026-12-06\n\n## User\n\n"
        "\\# Fake session\n   \\## Fake turn\r\n\\### Fake section\r\\# Fake heading\n"
    )
