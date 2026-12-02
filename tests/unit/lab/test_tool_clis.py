"""Argument handling of tools/lab/generate.py and tools/lab/verify.py (no root, no generation)."""

import os
import sys
from pathlib import Path

import pytest

import generate
import verify
from ptplab.scenarios import SCENARIOS
from tests.paths import LAB_DIR


def test_generate_rejects_unknown_scenario_and_bad_attempts(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as stop:
        generate.parse_args(["--out", "x", "--scenario", "nope"])
    assert stop.value.code == 2
    assert "unknown scenario 'nope'" in capsys.readouterr().err
    for value in ("0", "x"):
        with pytest.raises(SystemExit):
            generate.parse_args(["--out", "x", "--attempts", value])


def test_generate_defaults() -> None:
    args = generate.parse_args(["--out", "out"])
    assert (args.out, args.scenario, args.attempts, args.seed, args.no_verify) == (
        Path("out"),
        None,
        3,
        20261202,
        False,
    )


def test_generate_help_lists_every_scenario(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        generate.parse_args(["--help"])
    out = capsys.readouterr().out
    assert "[--scenario NAME]" in out
    for name in SCENARIOS:
        assert f"  {name} " in out


def test_with_bases_inserts_missing_base_once(tmp_path: Path) -> None:
    assert generate.with_bases(["udp6_e2e"], tmp_path) == ["udp_e2e", "udp6_e2e"]
    assert generate.with_bases(["healthy", "healthy"], tmp_path) == ["healthy"]
    (tmp_path / "udp_e2e.pcap").write_bytes(b"")
    assert generate.with_bases(["udp6_e2e"], tmp_path) == ["udp6_e2e"]


def test_generate_refuses_without_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    assert generate.main(["--out", str(tmp_path / "never")]) == 2
    assert not (tmp_path / "never").exists()


def test_generate_refuses_on_other_platforms(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    assert generate.main(["--out", str(tmp_path / "never")]) == 2


def test_verify_selected_scenarios(capsys: pytest.CaptureFixture[str]) -> None:
    assert verify.main([str(LAB_DIR), "--scenario", "healthy", "--scenario", "healthy"]) == 0
    assert "1/1 scenarios passed" in capsys.readouterr().out


def test_verify_usage_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert verify.main([str(tmp_path)]) == 2
    assert "no ground-truth files" in capsys.readouterr().err
    assert verify.main([str(LAB_DIR), "--scenario", "nope"]) == 2
    assert "unknown scenario(s): nope" in capsys.readouterr().err


def test_verify_reports_failures(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for suffix in (".pcap", ".json"):
        (tmp_path / f"healthy{suffix}").write_bytes((LAB_DIR / f"healthy{suffix}").read_bytes())
    gt = (
        (tmp_path / "healthy.json")
        .read_text(encoding="utf-8")
        .replace('"domains": [\n    24\n  ]', '"domains": [\n    25\n  ]')
    )
    (tmp_path / "healthy.json").write_text(gt, encoding="utf-8")
    assert verify.main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "FAIL  healthy" in out
    assert "BAD decode.domains" in out
