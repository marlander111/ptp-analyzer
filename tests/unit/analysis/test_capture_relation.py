"""A9 capture_relation: forward/reverse delay against the capture clock, trend, steps and clock relation."""

from pathlib import Path

import pytest

from ptp_analyzer.analysis import AnalysisRun, CheckStatus
from ptp_analyzer.analysis.capture_relation import _timescale
from ptp_analyzer.model import Severity
from ptp_analyzer.model.series import Metric
from tests.builders.capture_files import Record
from tests.builders.scenarios import SYNC_INTERVAL, T0, master, slave
from tests.helpers import analyze_records, codes, finding

SECOND = 1_000_000_000
LONG = 1_100
"""Sync slots in about 69 s: enough for 30 s on both sides of a step."""


def relation(tmp_path: Path, records: list[Record]) -> AnalysisRun:
    return analyze_records(tmp_path, records, only=("capture_relation",))


def series(run: AnalysisRun, metric: Metric) -> list[int]:
    (item,) = [item for item in run.results["capture_relation"].series if item.metric is metric]
    return list(item.value)


def test_healthy_master_and_slave(tmp_path: Path) -> None:
    run = relation(tmp_path, master(100) + slave(90))
    assert codes(run, Severity.WARNING) == set()
    assert {check.status for check in run.checks} == {CheckStatus.PASS}
    summaries = sorted(check.summary for check in run.checks)
    assert summaries[0].startswith("delta_fwd Sync: MAD 0 ns, p99 0 ns, drift +0.000 ppm")
    assert summaries[1].startswith("delta_rev slave: MAD 0 ns, p99 0 ns")
    assert series(run, Metric.DELTA_FWD) == [0] * 100
    assert series(run, Metric.DELTA_REV) == [0] * 90
    info = finding(run, "RELATION_CAPTURE_CLOCK")
    assert "capture clock on the PTP timescale" in info.message


def test_queueing_shows_as_forward_residuals(tmp_path: Path) -> None:
    delays = {40: 3_000_000, 41: 1_500_000}
    run = relation(tmp_path, master(100, delay=lambda index: delays.get(index, 0)))
    values = series(run, Metric.DELTA_FWD)
    assert values[40] == 3_000_000
    assert values[41] == 1_500_000
    assert sum(1 for value in values if value) == 2


def test_corrections_are_subtracted(tmp_path: Path) -> None:
    correction = 250_000 << 16
    two_step = master(
        100,
        origin=lambda index, sent: sent - (0 if index % 2 else 250_000),
        follow_up_correction=lambda index: 0 if index % 2 else correction,
    )
    assert set(series(relation(tmp_path, two_step), Metric.DELTA_FWD)) == {0}
    reverse = slave(
        60,
        receipt=lambda index, sent: sent + (500_000 if index % 3 == 0 else 0),
        response_correction=lambda index: (500_000 << 16) if index % 3 == 0 else 0,
    )
    assert set(series(relation(tmp_path, master(60) + reverse), Metric.DELTA_REV)) == {0}


def test_one_step_uses_the_sync_origin(tmp_path: Path) -> None:
    records = master(
        100,
        sync_flags=lambda _index: 0,
        skip_follow_up=set(range(100)),
        delay=lambda index: 2_000_000 if index == 50 else 0,
    )
    values = series(relation(tmp_path, records), Metric.DELTA_FWD)
    assert values[50] == 2_000_000
    assert sum(1 for value in values if value) == 1


def test_two_step_without_follow_up_has_no_t1(tmp_path: Path) -> None:
    run = relation(tmp_path, master(100, skip_follow_up=set(range(100))))
    item = finding(run, "RELATION_NO_T1")
    assert item.severity is Severity.INFO
    assert (
        item.message
        == "Sync from 001b19.fffe.000001-1 d24: two-step Sync without Follow_Up, no t1 to compare with the capture time"
    )
    (check,) = run.checks
    assert check.status is CheckStatus.PASS
    assert check.summary == "no t1 for any Sync (Follow_Up missing)"
    assert run.results["capture_relation"].series == ()


def test_too_few_samples_is_not_applicable(tmp_path: Path) -> None:
    run = relation(tmp_path, master(10))
    (check,) = run.checks
    assert check.status is CheckStatus.NOT_APPLICABLE
    assert check.not_applicable == "too few samples (10 Sync with t1)"


def test_drift_of_the_capture_clock_is_removed(tmp_path: Path) -> None:
    ppm = 20
    records = master(LONG, origin=lambda _index, sent: sent - (sent - T0) * ppm // 1_000_000)
    run = relation(tmp_path, records)
    assert max(map(abs, series(run, Metric.DELTA_FWD))) <= 2
    info = finding(run, "RELATION_CAPTURE_CLOCK")
    assert info.data["drift_ppm"] == pytest.approx(ppm, rel=1e-3)
    assert "not aligned with this PTP time" not in info.message


def test_slewing_capture_clock_is_followed_piecewise(tmp_path: Path) -> None:
    def origin(_index: int, sent: int) -> int:
        elapsed = (sent - T0) / SECOND
        return sent - round(elapsed**2 * 2_000)

    run = relation(tmp_path, master(LONG, origin=origin))
    assert codes(run, Severity.WARNING) == set()
    assert max(map(abs, series(run, Metric.DELTA_FWD))) < 2_000_000


def test_path_step_forward_only(tmp_path: Path) -> None:
    records = master(LONG, delay=lambda index: 400_000 if index >= LONG // 2 else 0) + slave(LONG - 20)
    run = relation(tmp_path, records)
    item = finding(run, "RELATION_PATH_STEP")
    assert item.severity is Severity.WARNING
    assert item.data["step_ns"] == 400_000
    assert "forward delay changed +400 µs and stayed" in item.message
    assert "RELATION_CAPTURE_CLOCK_STEP" not in codes(run)
    assert max(map(abs, series(run, Metric.DELTA_FWD))) == 0


def test_capture_clock_step_moves_both_directions(tmp_path: Path) -> None:
    step = 2_000_000
    jump = T0 + LONG // 2 * SYNC_INTERVAL
    sync = master(LONG, delay=lambda index: step if index >= LONG // 2 else 0)
    requests = slave(LONG - 20, sent_at=lambda _index, sent: sent + (step if sent >= jump else 0))
    run = relation(tmp_path, sync + requests)
    item = finding(run, "RELATION_CAPTURE_CLOCK_STEP")
    assert item.data["step_ns"] == step
    assert "capture clock stepped by 2 ms" in item.message
    assert "RELATION_PATH_STEP" not in codes(run)
    statuses = {check.status for check in run.checks}
    assert statuses == {CheckStatus.WARN}


@pytest.mark.parametrize(
    ("offset", "utc", "expected"),
    [
        (2_000, 37, "on the PTP timescale"),
        (-37 * SECOND + 50_000, 37, "on UTC derived from PTP (PTP - 37 s)"),
        (-37 * SECOND, None, "not aligned with this PTP time (offset -37.000 s)"),
        (5 * SECOND, 37, "not aligned with this PTP time (offset 5.000 s)"),
    ],
)
def test_timescale_relation(offset: int, utc: int | None, expected: str) -> None:
    assert _timescale(offset, utc) == expected


def test_reverse_uses_every_master_of_the_domain(tmp_path: Path) -> None:
    records = master(60) + slave(60, receipt=lambda index, sent: sent + (1_000_000 if index == 30 else 0))
    values = series(relation(tmp_path, records), Metric.DELTA_REV)
    assert values[30] == 1_000_000
