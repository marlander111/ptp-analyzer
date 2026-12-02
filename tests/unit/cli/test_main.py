import runpy
import sys

import pytest

from ptp_analyzer import __version__
from ptp_analyzer.cli import ExitCode, build_parser, main


def test_exit_codes_are_stable_api() -> None:
    assert [int(code) for code in ExitCode] == [0, 1, 2, 3]


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == ExitCode.OK
    assert capsys.readouterr().out.strip() == f"ptp-analyzer {__version__}"


def test_help_is_success(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == ExitCode.OK
    assert "usage: ptp-analyzer" in capsys.readouterr().out


def test_no_arguments_prints_help_and_signals_usage(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == ExitCode.USAGE
    assert "usage: ptp-analyzer" in capsys.readouterr().out


@pytest.mark.parametrize("argv", [["--bogus"], ["capture.pcap"]])
def test_unknown_arguments_are_usage_errors(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert main(argv) == ExitCode.USAGE
    assert "error: unrecognized arguments" in capsys.readouterr().err


def test_main_reads_sys_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["ptp-analyzer", "--version"])
    assert main() == ExitCode.OK


def test_parser_prog_name() -> None:
    assert build_parser().prog == "ptp-analyzer"


def test_module_entry_point(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sys, "argv", ["python -m ptp_analyzer", "--version"])
    with pytest.raises(SystemExit) as stop:
        runpy.run_module("ptp_analyzer", run_name="__main__")
    assert stop.value.code == ExitCode.OK
    assert __version__ in capsys.readouterr().out
