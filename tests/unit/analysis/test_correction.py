"""A10 correction: correctionField presence, sign, plausibility and level changes."""

from pathlib import Path

from ptp_analyzer.analysis import AnalysisRun, CheckStatus
from ptp_analyzer.model import Severity
from ptp_analyzer.model.series import Metric
from tests.builders.capture_files import Record
from tests.builders.scenarios import master, peer_delay, slave
from tests.helpers import analyze_records, codes, finding

SCALE = 1 << 16
LONG = 1_100


def correction(tmp_path: Path, records: list[Record]) -> AnalysisRun:
    return analyze_records(tmp_path, records, only=("correction",))


def test_all_zero(tmp_path: Path) -> None:
    run = correction(tmp_path, master(40) + slave(30))
    assert run.findings == []
    assert [check.summary for check in run.checks] == ["Sync/Follow_Up/Delay_Resp: always 0"]
    assert run.checks[0].status is CheckStatus.PASS
    assert run.results["correction"].series == ()


def test_transparent_clock_residence(tmp_path: Path) -> None:
    run = correction(tmp_path, master(40, follow_up_correction=lambda index: (1_000 + index) * SCALE))
    item = finding(run, "CORRECTION_PRESENT")
    assert item.severity is Severity.INFO
    assert item.message.startswith("Follow_Up from 001b19.fffe.000001-1: correctionField non-zero in 40 of 40")
    assert "min 1 µs, median 1.019 µs, max 1.039 µs" in item.message
    assert "Follow_Up: non-zero 40/40, median 1.019 µs" in run.checks[0].summary
    (series,) = run.results["correction"].series
    assert series.metric is Metric.CORRECTION
    assert list(series.value)[:3] == [1_000, 1_001, 1_002]


def test_negative_and_absurd_values(tmp_path: Path) -> None:
    values = {5: -300 * SCALE, 9: 3_000_000_000 * SCALE}
    run = correction(tmp_path, master(40, follow_up_correction=lambda index: values.get(index, 0)))
    assert codes(run) == {"CORRECTION_PRESENT", "CORRECTION_NEGATIVE", "CORRECTION_INVALID"}
    assert finding(run, "CORRECTION_NEGATIVE").severity is Severity.INFO
    invalid = finding(run, "CORRECTION_INVALID")
    assert invalid.severity is Severity.WARNING
    assert invalid.data["count"] == 1
    assert run.checks[0].status is CheckStatus.WARN


def test_level_change_is_a_step(tmp_path: Path) -> None:
    run = correction(
        tmp_path, master(LONG, follow_up_correction=lambda index: (2_000 if index < LONG // 2 else 9_000) * SCALE)
    )
    step = finding(run, "CORRECTION_STEP")
    assert step.severity is Severity.WARNING
    assert step.data == {"before_ns": 2_000, "after_ns": 9_000}
    assert "2 µs -> 9 µs" in step.message


def test_one_step_pdelay_response_is_not_a_path_correction(tmp_path: Path) -> None:
    run = correction(tmp_path, peer_delay(5, two_step=False, correction_scaled=50_000 * SCALE))
    assert "CORRECTION_PRESENT" not in codes(run)
    two_step = correction(tmp_path, peer_delay(5, correction_scaled=50_000 * SCALE))
    assert "CORRECTION_PRESENT" in codes(two_step)
