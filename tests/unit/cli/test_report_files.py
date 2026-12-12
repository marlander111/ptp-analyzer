"""``ptp-analyzer`` report files: default location, formats, --output, reuse of a run and output errors."""

import importlib
import io
import json
import os
from pathlib import Path

import pytest

from ptp_analyzer.cli import ExitCode, main
from ptp_analyzer.report.output import FINGERPRINT_NAME, JSON_NAME, TEXT_NAME, OutputError
from tests.builders import cases
from tests.helpers import schema_errors, write

cli_module = importlib.import_module("ptp_analyzer.cli.main")


@pytest.fixture
def capture(tmp_path: Path) -> Path:
    case = cases.two_masters_three_slaves()
    return write(tmp_path, case.content, "healthy.pcap")


def runs(base: Path, name: str = "healthy.pcap") -> list[Path]:
    directory = base / name
    return sorted(directory.iterdir()) if directory.is_dir() else []


def saved_to(err: str) -> Path:
    line = next(line for line in err.splitlines() if line.startswith("Report saved to "))
    return Path(line.removeprefix("Report saved to "))


def test_default_location_and_files(capture: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(capture), "-q"]) == ExitCode.OK
    captured = capsys.readouterr()
    run_dir = saved_to(captured.err)
    assert run_dir.parent == Path("ptp-reports", "healthy.pcap")
    assert sorted(path.name for path in run_dir.iterdir()) == [FINGERPRINT_NAME, JSON_NAME, TEXT_NAME]
    assert "Report saved" not in captured.out


def test_text_file_is_always_verbose(capture: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(capture), "-q"]) == ExitCode.OK
    quiet = capsys.readouterr()
    text = (saved_to(quiet.err) / TEXT_NAME).read_text(encoding="utf-8")
    assert main([str(capture), "-v"]) == ExitCode.OK
    verbose = capsys.readouterr()
    assert text == verbose.out
    assert len(quiet.out) < len(text)


def test_json_file_matches_the_schema_and_the_exit_code(capture: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main([str(capture), "-q", "--capture-point", "slave"])
    document = json.loads((saved_to(capsys.readouterr().err) / JSON_NAME).read_text(encoding="utf-8"))
    assert schema_errors(document) == []
    assert document["result"]["exit_code"] == code
    assert document["options"]["capture_point"] == "slave"
    assert document["input"]["path"] == str(capture)


def test_repeated_run_rewrites_its_own_directory(capture: Path, capsys: pytest.CaptureFixture[str]) -> None:
    main([str(capture), "-q"])
    first = saved_to(capsys.readouterr().err)
    main([str(capture), "-v"])
    assert saved_to(capsys.readouterr().err) == first
    main([str(capture), "-q", "--capture-point", "mirror"])
    second = saved_to(capsys.readouterr().err)
    assert second != first
    assert runs(Path("ptp-reports")) == sorted([first, second])


def test_changed_capture_gets_a_new_directory(capture: Path, capsys: pytest.CaptureFixture[str]) -> None:
    main([str(capture), "-q"])
    first = saved_to(capsys.readouterr().err)
    stat = capture.stat()
    os.utime(capture, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000_000))
    main([str(capture), "-q"])
    assert saved_to(capsys.readouterr().err) != first


@pytest.mark.parametrize(
    ("formats", "files"),
    [
        ("json", [FINGERPRINT_NAME, JSON_NAME]),
        ("text", [FINGERPRINT_NAME, TEXT_NAME]),
        ("JSON, text", [FINGERPRINT_NAME, JSON_NAME, TEXT_NAME]),
    ],
)
def test_format(capture: Path, capsys: pytest.CaptureFixture[str], formats: str, files: list[str]) -> None:
    assert main([str(capture), "-q", "--format", formats]) == ExitCode.OK
    run_dir = saved_to(capsys.readouterr().err)
    assert sorted(path.name for path in run_dir.iterdir()) == files


@pytest.mark.parametrize("formats", ["xml", "", ",", "text,pdf"])
def test_invalid_format(capture: Path, capsys: pytest.CaptureFixture[str], formats: str) -> None:
    assert main([str(capture), "--format", formats]) == ExitCode.USAGE
    assert "invalid format list" in capsys.readouterr().err
    assert not Path("ptp-reports").exists()


def test_output_directory(capture: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base = tmp_path / "a" / "b"
    assert main([str(capture), "-q", "--output", str(base)]) == ExitCode.OK
    assert saved_to(capsys.readouterr().err).parent == base / "healthy.pcap"
    assert not Path("ptp-reports").exists()


def test_output_is_checked_before_the_analysis(
    capture: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")

    def never(*_args: object) -> None:
        raise AssertionError("analysis must not start")

    monkeypatch.setattr(cli_module, "run_analysis", never)
    assert main([str(capture), "--output", str(blocker)]) == ExitCode.USAGE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "is not a directory" in captured.err


def test_unreadable_capture_leaves_no_directories(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    junk = write(tmp_path, b"\x00" * 64, "junk.pcap")
    assert main([str(junk)]) == ExitCode.USAGE
    assert "is not a pcap or pcapng file" in capsys.readouterr().err
    assert not Path("ptp-reports").exists()


def test_save_failure_is_a_usage_error_after_the_console_report(
    capture: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_args: object) -> Path:
        raise OutputError("cannot write report: disk full")

    monkeypatch.setattr(cli_module, "save", broken)
    assert main([str(capture), "-q"]) == ExitCode.USAGE
    captured = capsys.readouterr()
    assert captured.out.startswith("Result    OK")
    assert captured.err == "ptp-analyzer: error: cannot write report: disk full\n"


def test_capture_vanishing_after_the_analysis(
    capture: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def gone(_path: Path) -> None:
        raise FileNotFoundError(2, "No such file or directory")

    monkeypatch.setattr(cli_module.InputFile, "stat", gone)
    assert main([str(capture)]) == ExitCode.USAGE
    assert capsys.readouterr().err == f"ptp-analyzer: error: cannot read {capture}: No such file or directory\n"


def test_profile_file_content_is_part_of_the_identity(
    capture: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    profile = tmp_path / "op.toml"
    profile.write_text('base = "g8275.1"\nname = "op"\n', encoding="utf-8")
    main([str(capture), "-q", "--profile-file", str(profile)])
    first = saved_to(capsys.readouterr().err)
    options = json.loads((first / JSON_NAME).read_text(encoding="utf-8"))["options"]
    assert options["profile_file"] == str(profile)
    assert len(options["profile_file_sha256"]) == 64
    profile.write_text('base = "g8275.1"\nname = "op2"\n', encoding="utf-8")
    main([str(capture), "-q", "--profile-file", str(profile)])
    assert saved_to(capsys.readouterr().err) != first


def test_forced_builtin_profile_is_recorded(capture: Path, capsys: pytest.CaptureFixture[str]) -> None:
    main([str(capture), "-q", "--profile", "g8275.1", "--format", "json"])
    document = json.loads((saved_to(capsys.readouterr().err) / JSON_NAME).read_text(encoding="utf-8"))
    assert document["options"]["profile"] == "g8275.1"
    assert all(item["forced"] for item in document["profiles"])


def test_help_describes_report_files(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == ExitCode.OK
    out = capsys.readouterr().out
    assert "--format FORMATS" in out
    assert "--output DIR" in out
    assert "ptp-reports/<capture>/<YYYYMMDD-HHMMSS>/report.txt and report.json" in out


def test_run_with_explicit_streams(capture: Path) -> None:
    out, err = io.StringIO(), io.StringIO()
    assert cli_module.run([str(capture), "-q", "--format", "json"], out, err) == ExitCode.OK
    assert (saved_to(err.getvalue()) / JSON_NAME).is_file()
