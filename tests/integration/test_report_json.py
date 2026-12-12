"""Every corpus capture yields a schema-valid JSON report that agrees with the text report and the exit code."""

import json
from pathlib import Path

import pytest

from ptp_analyzer.analysis import AnalysisOptions, AnalysisRun, run_analysis
from ptp_analyzer.diagnosis import CapturePoint, diagnose
from ptp_analyzer.episodes import find_episodes
from ptp_analyzer.model.findings import Severity
from ptp_analyzer.report import TextReport, Verbosity
from ptp_analyzer.report.document import JsonReport
from ptp_analyzer.report.outcome import Outcome
from ptp_analyzer.report.settings import Format, InputFile, ReportSettings, fingerprint
from tests.helpers import schema_errors
from tests.paths import LAB_DIR, LAB_VALIDATION_DIR, REPO_ROOT

CAPTURES = [
    *sorted(LAB_DIR.glob("*.pcap")),
    *sorted(LAB_VALIDATION_DIR.glob("*.pcap")),
    REPO_ROOT / "example" / "ptp_example.pcap",
    *sorted((REPO_ROOT / "tests" / "data" / "public").rglob("*.pcap*")),
]


@pytest.fixture(scope="module", params=CAPTURES, ids=lambda path: f"{path.parent.name}/{path.name}")
def analysed(request: pytest.FixtureRequest) -> tuple[Path, AnalysisRun]:
    path: Path = request.param
    return path, run_analysis(path, AnalysisOptions())


@pytest.mark.parametrize("point", [CapturePoint.UNKNOWN, CapturePoint.SLAVE, CapturePoint.MIRROR])
def test_json_report(analysed: tuple[Path, AnalysisRun], point: CapturePoint) -> None:
    path, run = analysed
    episodes = find_episodes(run)
    diagnosis = diagnose(run, episodes, point)
    outcome = Outcome.evaluate(run, episodes, Severity.ERROR)
    source = InputFile.stat(path)
    settings = ReportSettings((), (), None, None, None, point.value, "error", (319, 320), 262144, Format.ALL)
    document = JsonReport(
        run,
        source=source,
        settings=settings,
        fingerprint=fingerprint(source, settings),
        generated_ns=0,
        episodes=episodes,
        diagnosis=diagnosis,
        outcome=outcome,
    ).document()
    assert schema_errors(document) == []
    parsed = json.loads(json.dumps(document, allow_nan=False))
    text = TextReport(
        run,
        display_path=path.name,
        verbosity=Verbosity.VERBOSE,
        fail_on=Severity.ERROR,
        episodes=episodes,
        diagnosis=diagnosis,
    )
    rendered = text.render()
    capture = parsed["capture"]
    assert f"Frames    {capture['frames']} total, {capture['ptp_messages']} PTP" in rendered
    assert parsed["result"]["exit_code"] == (1 if text.failed else 0)
    assert rendered.rstrip().endswith(f"(exit {parsed['result']['exit_code']})")
    incidents = parsed["episodes"]["incidents"]
    for incident in incidents:
        assert f"  #{incident['id']} {incident['severity'].upper():<8}" in rendered
    hypotheses = {item["hypothesis"] for item in parsed["diagnosis"]["summary"]}
    for name in hypotheses:
        assert name in rendered
