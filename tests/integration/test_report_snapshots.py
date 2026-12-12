"""Text report snapshots of corpus scenarios (design §7.8) at the default and verbose levels.

Regenerate after an intended change with ``PTP_UPDATE_SNAPSHOTS=1 pytest tests/integration/test_report_snapshots.py``
and review the diff.
"""

import os
from pathlib import Path

import pytest

from ptp_analyzer import __version__
from ptp_analyzer.analysis import AnalysisOptions, run_analysis
from ptp_analyzer.diagnosis import CapturePoint, diagnose
from ptp_analyzer.episodes import find_episodes
from ptp_analyzer.model.findings import Severity
from ptp_analyzer.report import TextReport, Verbosity
from tests.paths import DATA_DIR, LAB_DIR, REPO_ROOT

SNAPSHOTS = DATA_DIR / "snapshots"
SCREEN_LINES = 50
SCENARIOS = {
    "healthy": LAB_DIR / "healthy.pcap",
    "gm_degraded": LAB_DIR / "gm_degraded.pcap",
    "slave_host_rx_jitter": LAB_DIR / "slave_host_rx_jitter.pcap",
    "path_reverse": LAB_DIR / "path_reverse.pcap",
    "ptp_example": REPO_ROOT / "example" / "ptp_example.pcap",
}
LEVELS = {"normal": Verbosity.NORMAL, "verbose": Verbosity.VERBOSE}


def render(path: Path, verbosity: Verbosity) -> str:
    run = run_analysis(path, AnalysisOptions())
    episodes = find_episodes(run)
    report = TextReport(
        run,
        display_path=path.name,
        verbosity=verbosity,
        fail_on=Severity.ERROR,
        episodes=episodes,
        diagnosis=diagnose(run, episodes, CapturePoint.UNKNOWN),
    )
    return report.render().replace(f"PTP Analyzer {__version__}", "PTP Analyzer VERSION")


@pytest.mark.parametrize("level", LEVELS)
@pytest.mark.parametrize("scenario", SCENARIOS)
def test_snapshot(scenario: str, level: str) -> None:
    text = render(SCENARIOS[scenario], LEVELS[level])
    snapshot = SNAPSHOTS / f"{scenario}.{level}.txt"
    if os.environ.get("PTP_UPDATE_SNAPSHOTS") == "1":
        snapshot.write_text(text, encoding="utf-8", newline="\n")
    expected = snapshot.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert text == expected


def test_healthy_report_fits_one_screen() -> None:
    assert len(render(SCENARIOS["healthy"], Verbosity.NORMAL).splitlines()) <= SCREEN_LINES
