"""End-to-end: the installed command and ``python -m`` behave the same on Linux and Windows."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from ptp_analyzer import __version__
from tests.helpers import schema_errors
from tests.paths import LAB_DIR, LAB_TOOL_DIR, REPO_ROOT


def repo(relative: str) -> str:
    """Absolute path of a repository file: the command runs in a temporary directory."""
    return str(REPO_ROOT / relative)


def run(*argv: str, cwd: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run in ``cwd`` (a test's temporary directory), where ``./ptp-reports`` is created."""
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        env=env,
        cwd=cwd,
    )


@pytest.mark.parametrize(
    ("argv", "code", "needle"),
    [
        (["--version"], 0, f"ptp-analyzer {__version__}"),
        ([], 2, "usage: ptp-analyzer"),
        (["x.pcap", "--bogus"], 2, "unrecognized arguments: --bogus"),
        (["missing.pcap"], 2, "ptp-analyzer: error: cannot open 'missing.pcap': no such file"),
        ([repo("README.md")], 2, "is not a pcap or pcapng file"),
        ([repo("tests/data/lab/healthy.pcap"), "-q"], 0, "Result    OK"),
        ([repo("tests/data/lab/udp_e2e.pcap"), "--udp-ports", "3319", "-q"], 1, "NO_PTP_TRAFFIC"),
        ([repo("tests/data/lab/gm_degraded.pcap"), "-q"], 1, "ANNOUNCE_CLOCK_CLASS_DEGRADED"),
        ([repo("tests/data/lab/udp_e2e.pcap"), "--profile", "g8275.1"], 0, "Profile   g8275.1 (forced for domain 0)"),
        ([repo("tests/data/lab/healthy.pcap"), "--profile", "nope"], 2, "unknown profile 'nope'"),
        ([repo("tests/data/lab/healthy.pcap"), "--profile-file", "missing.toml"], 2, "cannot read profile file"),
        ([repo("tests/data/lab/slave_freeze.pcap"), "-q", "--fail-on", "warning"], 1, "DREQ_GAP"),
        ([repo("tests/data/lab/path_reverse.pcap"), "-q"], 0, "Result    OK"),
        (
            [repo("tests/data/lab/path_reverse.pcap"), "-q", "--fail-on", "warning"],
            1,
            "1 incident at or above 'warning'",
        ),
        ([repo("tests/data/lab/path_reverse.pcap")], 0, "delta_rev"),
        ([repo("tests/data/lab/healthy.pcap")], 0, "Quality   resolution 1 ns"),
        (
            [repo("tests/data/lab/path_reverse.pcap"), "--capture-point", "slave", "-q"],
            0,
            "Hypothesis path_reverse strong",
        ),
        ([repo("tests/data/lab/slave_freeze.pcap"), "--capture-point", "slave"], 0, "1. slave_ptp_app    strong"),
        ([repo("tests/data/lab/healthy.pcap")], 0, "Taken at  unknown"),
        ([repo("tests/data/lab/healthy.pcap"), "--capture-point", "switch"], 2, "invalid choice: 'switch'"),
    ],
)
def test_python_m(argv: list[str], code: int, needle: str, tmp_path: Path) -> None:
    result = run(sys.executable, "-m", "ptp_analyzer", *argv, cwd=tmp_path)
    assert result.returncode == code
    assert needle in result.stdout + result.stderr


def test_console_script_is_installed(tmp_path: Path) -> None:
    script = shutil.which("ptp-analyzer")
    if script is None:
        pytest.skip("package not installed with its console script (pip install -e .)")
    result = run(script, "--version", cwd=tmp_path)
    assert result.returncode == 0
    assert __version__ in result.stdout


def test_lab_verify_survives_legacy_code_page(tmp_path: Path) -> None:
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    result = run(
        sys.executable,
        str(LAB_TOOL_DIR / "verify.py"),
        str(LAB_DIR),
        "--scenario",
        "healthy",
        "-v",
        cwd=tmp_path,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    assert "1/1 scenarios passed" in result.stdout


def test_report_survives_legacy_code_page(tmp_path: Path) -> None:
    env = {**os.environ, "PYTHONIOENCODING": "cp437", "PYTHONUTF8": "0"}
    result = run(
        sys.executable, "-m", "ptp_analyzer", repo("tests/data/public/tcpdump/ptp.pcap"), "-v", cwd=tmp_path, env=env
    )
    assert result.returncode == 0, result.stderr
    assert "resolution 1 " in result.stdout
    assert "Traceback" not in result.stderr


def test_report_files_by_default(tmp_path: Path) -> None:
    capture = repo("tests/data/lab/gm_degraded.pcap")
    first = run(sys.executable, "-m", "ptp_analyzer", capture, "-q", cwd=tmp_path)
    assert first.returncode == 1
    runs = list((tmp_path / "ptp-reports" / "gm_degraded.pcap").iterdir())
    assert len(runs) == 1
    assert {path.name for path in runs[0].iterdir()} == {"report.txt", "report.json", ".fingerprint"}
    document = json.loads((runs[0] / "report.json").read_text(encoding="utf-8"))
    assert schema_errors(document) == []
    assert document["result"]["exit_code"] == 1
    assert (runs[0] / "report.txt").read_bytes().count(b"\r\n") == 0
    again = run(sys.executable, "-m", "ptp_analyzer", capture, "-v", cwd=tmp_path)
    assert again.returncode == 1
    assert list((tmp_path / "ptp-reports" / "gm_degraded.pcap").iterdir()) == runs
    other = run(sys.executable, "-m", "ptp_analyzer", capture, "-q", "--capture-point", "slave", cwd=tmp_path)
    assert other.returncode == 1
    assert len(list((tmp_path / "ptp-reports" / "gm_degraded.pcap").iterdir())) == 2


def test_report_files_errors(tmp_path: Path) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    result = run(
        sys.executable, "-m", "ptp_analyzer", repo("tests/data/lab/healthy.pcap"), "--output", "blocker", cwd=tmp_path
    )
    assert result.returncode == 2
    assert result.stdout == ""
    assert "is not a directory" in result.stderr
    missing = run(sys.executable, "-m", "ptp_analyzer", "missing.pcap", cwd=tmp_path)
    assert missing.returncode == 2
    assert not (tmp_path / "ptp-reports").exists()


def test_json_only_into_another_directory(tmp_path: Path) -> None:
    result = run(
        sys.executable,
        "-m",
        "ptp_analyzer",
        repo("tests/data/lab/healthy.pcap"),
        "-q",
        "--format",
        "json",
        "--output",
        str(tmp_path / "out"),
        cwd=tmp_path,
    )
    assert result.returncode == 0, result.stderr
    (run_dir,) = (tmp_path / "out" / "healthy.pcap").iterdir()
    assert {path.name for path in run_dir.iterdir()} == {"report.json", ".fingerprint"}
    assert f"Report saved to {run_dir}" in result.stderr
