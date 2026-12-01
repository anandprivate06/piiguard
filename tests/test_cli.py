from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from pii_scrub.cli import main


def run(
    args: list[str], stdin: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> tuple[int, str, str]:
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    code = main(args)
    out, err = capsys.readouterr()
    return code, out, err


def test_cli_plain(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run([], "write to a@example.com\n", monkeypatch, capsys)
    assert code == 0
    assert out == "write to [EMAIL_1]\n"
    assert err == ""


def test_cli_report_never_prints_values(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = run(
        ["--report", "--report-format", "json"],
        "a@example.com 4111111111111111",
        monkeypatch,
        capsys,
    )
    assert code == 0
    report = json.loads(err)
    assert report["total"] == 2
    assert report["counts"] == {"CREDIT_CARD": 1, "EMAIL": 1}
    assert "a@example.com" not in err and "4111111111111111" not in err


def test_cli_text_report(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, _, err = run(["--report"], "a@example.com", monkeypatch, capsys)
    assert "1 finding(s)" in err and "EMAIL" in err


def test_cli_jsonl_fields(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = "\n".join(
        [
            json.dumps({"id": 1, "text": "hi a@example.com", "meta": {"note": "b@example.com"}}),
            "",
            json.dumps({"id": 2, "other": "c@example.com"}),
        ]
    )
    code, out, _ = run(
        ["--jsonl", "--field", "text", "--field", "meta.note"], lines, monkeypatch, capsys
    )
    assert code == 0
    rows = [json.loads(x) for x in out.splitlines()]
    assert rows[0]["text"] == "hi [EMAIL_1]"
    assert rows[0]["meta"]["note"] == "[EMAIL_1]"
    assert rows[1]["other"] == "c@example.com"  # field not selected


def test_cli_jsonl_all_strings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    line = json.dumps({"a": ["x a@example.com"], "b": {"c": "+44 20 7946 0958"}, "n": 5})
    _, out, _ = run(["--jsonl", "--all-strings"], line, monkeypatch, capsys)
    row = json.loads(out)
    assert row == {"a": ["x [EMAIL_1]"], "b": {"c": "[PHONE_1]"}, "n": 5}


def test_cli_jsonl_invalid(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = run(["--jsonl"], "{not json\n", monkeypatch, capsys)
    assert code == 2
    assert "line 1" in err


def test_cli_tokenize_and_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    vault = str(tmp_path / "v.json")
    _, out, _ = run(
        ["--mode", "tokenize", "--vault", vault], "ping a@example.com", monkeypatch, capsys
    )
    assert out == "ping [EMAIL_1]"
    _, restored, _ = run(["--restore", "--vault", vault], "Reply to [EMAIL_1]", monkeypatch, capsys)
    assert restored == "Reply to a@example.com"


def test_cli_restore_needs_vault(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = run(["--restore"], "x", monkeypatch, capsys)
    assert code == 2 and "--vault" in err


def test_cli_hash_key_env(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, err = run(["--mode", "hash"], "a@example.com", monkeypatch, capsys)
    assert code == 2 and "key" in err
    monkeypatch.setenv("MY_KEY", "secret")
    code, out, _ = run(
        ["--mode", "hash", "--key-env", "MY_KEY"], "a@example.com", monkeypatch, capsys
    )
    assert code == 0 and out.startswith("[EMAIL:")


def test_cli_files_names_and_fail_on_find(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    src = tmp_path / "in.txt"
    dst = tmp_path / "out.txt"
    names = tmp_path / "names.txt"
    report = tmp_path / "report.json"
    src.write_text("Riya wrote from a@example.com", encoding="utf-8")
    names.write_text("Riya\n", encoding="utf-8")
    code = main(
        [
            str(src),
            "-o",
            str(dst),
            "--names-file",
            str(names),
            "--fail-on-find",
            "--report",
            "--report-format",
            "json",
            "--report-file",
            str(report),
        ]
    )
    assert code == 1
    assert dst.read_text(encoding="utf-8") == "[PERSON_1] wrote from [EMAIL_1]"
    assert json.loads(report.read_text())["total"] == 2


def test_cli_packs_and_list(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, out, _ = run(["--list-packs"], "", monkeypatch, capsys)
    assert "core" in out and "in" in out
    _, out, _ = run(["--packs", "us", "--types", "PAN"], "PAN ABCPE1234F", monkeypatch, capsys)
    assert out == "PAN ABCPE1234F"
    code, _, err = run(["--packs", "mars"], "x", monkeypatch, capsys)
    assert code == 2 and "unknown pack" in err


def test_cli_module_entrypoint() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "pii_scrub"],
        input="a@example.com",
        capture_output=True,
        text=True,
        check=True,
    )
    assert proc.stdout == "[EMAIL_1]"
