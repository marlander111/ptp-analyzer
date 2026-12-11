"""End-to-end: the installed command and ``python -m`` behave the same on Linux and Windows."""

import os
import shutil
import subprocess
import sys

import pytest

from ptp_analyzer import __version__
from tests.paths import LAB_DIR, LAB_TOOL_DIR, REPO_ROOT


def run(*argv: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        env=env,
        cwd=REPO_ROOT,
    )


@pytest.mark.parametrize(
    ("argv", "code", "needle"),
    [
        (["--version"], 0, f"ptp-analyzer {__version__}"),
        ([], 2, "usage: ptp-analyzer"),
        (["x.pcap", "--bogus"], 2, "unrecognized arguments: --bogus"),
        (["missing.pcap"], 2, "ptp-analyzer: error: cannot open 'missing.pcap': no such file"),
        (["README.md"], 2, "is not a pcap or pcapng file"),
        (["tests/data/lab/healthy.pcap", "-q"], 0, "Result    OK"),
        (["tests/data/lab/udp_e2e.pcap", "--udp-ports", "3319", "-q"], 1, "NO_PTP_TRAFFIC"),
        (["tests/data/lab/gm_degraded.pcap", "-q"], 1, "ANNOUNCE_CLOCK_CLASS_DEGRADED"),
        (["tests/data/lab/udp_e2e.pcap", "--profile", "g8275.1"], 0, "Profile   g8275.1 (forced for domain 0)"),
        (["tests/data/lab/healthy.pcap", "--profile", "nope"], 2, "unknown profile 'nope'"),
        (["tests/data/lab/healthy.pcap", "--profile-file", "missing.toml"], 2, "cannot read profile file"),
        (["tests/data/lab/slave_freeze.pcap", "-q", "--fail-on", "warning"], 1, "DREQ_GAP"),
        (["tests/data/lab/path_reverse.pcap", "-q"], 0, "Result    OK"),
        (["tests/data/lab/path_reverse.pcap", "-q", "--fail-on", "warning"], 1, "1 incident at or above 'warning'"),
        (["tests/data/lab/path_reverse.pcap"], 0, "delta_rev"),
        (["tests/data/lab/healthy.pcap"], 0, "Quality   resolution 1 ns"),
        (["tests/data/lab/path_reverse.pcap", "--capture-point", "slave", "-q"], 0, "Hypothesis path_reverse strong"),
        (["tests/data/lab/slave_freeze.pcap", "--capture-point", "slave"], 0, "1. slave_ptp_app    strong"),
        (["tests/data/lab/healthy.pcap"], 0, "Taken at  unknown"),
        (["tests/data/lab/healthy.pcap", "--capture-point", "switch"], 2, "invalid choice: 'switch'"),
    ],
)
def test_python_m(argv: list[str], code: int, needle: str) -> None:
    result = run(sys.executable, "-m", "ptp_analyzer", *argv)
    assert result.returncode == code
    assert needle in result.stdout + result.stderr


def test_console_script_is_installed() -> None:
    script = shutil.which("ptp-analyzer")
    if script is None:
        pytest.skip("package not installed with its console script (pip install -e .)")
    result = run(script, "--version")
    assert result.returncode == 0
    assert __version__ in result.stdout


def test_lab_verify_survives_legacy_code_page() -> None:
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    result = run(sys.executable, str(LAB_TOOL_DIR / "verify.py"), str(LAB_DIR), "--scenario", "healthy", "-v", env=env)
    assert result.returncode == 0, result.stderr
    assert "1/1 scenarios passed" in result.stdout


def test_report_survives_legacy_code_page() -> None:
    env = {**os.environ, "PYTHONIOENCODING": "cp437", "PYTHONUTF8": "0"}
    result = run(sys.executable, "-m", "ptp_analyzer", "tests/data/public/tcpdump/ptp.pcap", "-v", env=env)
    assert result.returncode == 0, result.stderr
    assert "resolution 1 " in result.stdout
    assert "Traceback" not in result.stderr
