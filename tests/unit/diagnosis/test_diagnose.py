"""diagnose() on whole analysis runs built from synthetic captures, at every capture point."""

from pathlib import Path

import pytest

from ptp_analyzer.analysis import AnalysisRun
from ptp_analyzer.codec import clock_identity_text
from ptp_analyzer.diagnosis import CapturePoint, Diagnosis, Hypothesis, Strength, diagnose
from ptp_analyzer.diagnosis.signals import build_context
from ptp_analyzer.episodes import find_episodes
from tests.builders.scenarios import GM, master, slave
from tests.helpers import analyze_records

H, S = Hypothesis, Strength
MS = 1_000_000
BURST = range(100, 112)


def run_diagnosis(run: AnalysisRun, point: CapturePoint) -> Diagnosis:
    return diagnose(run, find_episodes(run), point)


def first(diagnosis: Diagnosis) -> tuple[Hypothesis, Strength]:
    top = diagnosis.summary[0]
    return top.hypothesis, top.strength


def queueing(tmp_path: Path) -> AnalysisRun:
    return analyze_records(tmp_path, master(240, delay=lambda index: 3 * MS if index in BURST else 0) + slave(230))


def test_context_knows_streams_grandmasters_and_nominal_intervals(tmp_path: Path) -> None:
    run = queueing(tmp_path)
    context = build_context(run)
    grandmaster = clock_identity_text(GM.clock_identity)
    assert context.origins == {(24, f"{grandmaster}-1"): grandmaster}
    assert context.observable_origins == {grandmaster}
    assert sorted(context.message_types.values()) == [0x0, 0x1, 0x8, 0x9, 0xB]
    assert 62_500_000 in context.nominal.values()
    assert context.file_findings == ()


def test_healthy_capture_has_no_hypotheses(tmp_path: Path) -> None:
    diagnosis = run_diagnosis(analyze_records(tmp_path, master(200) + slave(190)), CapturePoint.UNKNOWN)
    assert (diagnosis.capture_point, diagnosis.incidents, diagnosis.summary) == (CapturePoint.UNKNOWN, (), ())


@pytest.mark.parametrize(
    ("point", "expected"),
    [
        (CapturePoint.SLAVE, [(H.PATH_FORWARD, S.MODERATE), (H.SLAVE_HOST, S.MODERATE)]),
        (CapturePoint.MIRROR, [(H.PATH_FORWARD, S.STRONG)]),
        (CapturePoint.MASTER, [(H.MASTER_OVERLOAD, S.STRONG)]),
    ],
)
def test_queueing_on_the_only_master(
    tmp_path: Path, point: CapturePoint, expected: list[tuple[Hypothesis, Strength]]
) -> None:
    diagnosis = run_diagnosis(queueing(tmp_path), point)
    firm = [(item.hypothesis, item.strength) for item in diagnosis.summary if item.strength >= S.MODERATE]
    assert firm == expected
    (incident,) = diagnosis.incidents
    assert diagnosis.summary[0].incidents == (incident.incident,)
    assert any(item.name == "delta_fwd" for item in diagnosis.summary[0].evidence)


def test_paused_delay_requests_blame_the_slave_application(tmp_path: Path) -> None:
    run = analyze_records(tmp_path, master(240) + slave(200, pauses=set(range(100, 108))))
    assert first(run_diagnosis(run, CapturePoint.SLAVE)) == (H.SLAVE_PTP_APP, S.STRONG)
    at_master = run_diagnosis(run, CapturePoint.MASTER)
    assert {(item.hypothesis, item.strength) for item in at_master.summary} >= {
        (H.SLAVE_PTP_APP, S.MODERATE),
        (H.SLAVE_HOST, S.MODERATE),
        (H.PATH_REVERSE, S.MODERATE),
    }


def test_reverse_delay_blames_the_reverse_path(tmp_path: Path) -> None:
    def receipt(index: int, sent: int) -> int:
        return sent + (4 * MS if index in BURST else 0)

    run = analyze_records(tmp_path, master(240) + slave(230, receipt=receipt))
    assert first(run_diagnosis(run, CapturePoint.SLAVE)) == (H.PATH_REVERSE, S.STRONG)
    unknown = run_diagnosis(run, CapturePoint.UNKNOWN).summary[0]
    assert (unknown.hypothesis, unknown.capture_points) == (H.PATH_REVERSE, (CapturePoint.SLAVE, CapturePoint.MIRROR))


def test_outage_of_master_messages(tmp_path: Path) -> None:
    run = analyze_records(tmp_path, master(240, skip=set(range(100, 110))) + slave(230))
    assert first(run_diagnosis(run, CapturePoint.SLAVE)) == (H.PATH_FORWARD, S.MODERATE)
    assert first(run_diagnosis(run, CapturePoint.MASTER)) == (H.SOURCE, S.MODERATE)


def test_degraded_grandmaster_blames_the_source(tmp_path: Path) -> None:
    run = analyze_records(tmp_path, master(240, clock_class=lambda index: 7 if index >= 120 else 6) + slave(230))
    for point in CapturePoint:
        assert first(run_diagnosis(run, point)) == (H.SOURCE, S.STRONG)
