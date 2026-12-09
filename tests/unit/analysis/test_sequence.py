"""A4 sequence: classification of sequenceId steps and the per-port check."""

from collections.abc import Callable
from pathlib import Path

import pytest

from ptp_analyzer.analysis import AnalysisOptions, CheckStatus, run_analysis
from ptp_analyzer.analysis.sequence import scan_sequence
from ptp_analyzer.model import Severity
from tests.builders import cases
from tests.builders.scenarios import master, slave
from tests.helpers import analyze_records, codes, write

STEP = 62_500_000


def times(count: int) -> list[int]:
    return [index * STEP for index in range(count)]


def test_consecutive_and_wrapping_ids_are_clean() -> None:
    assert scan_sequence([65533, 65534, 65535, 0, 1], times(5)).clean
    assert scan_sequence([], []).clean
    assert scan_sequence([7], [0]).clean


def test_gap_counts_lost_messages() -> None:
    scan = scan_sequence([1, 2, 5, 6, 9], times(5))
    assert [(gap.before, gap.after, gap.lost) for gap in scan.gaps] == [(1, 2, 2), (3, 4, 2)]
    assert scan.lost == 4
    wrapped = scan_sequence([65534, 1], [0, 3 * STEP])
    assert wrapped.lost == 2


def test_duplicate_right_after_the_original() -> None:
    scan = scan_sequence([1, 2, 2, 3], times(4))
    assert scan.duplicates == [2]
    late_copy = scan_sequence([1, 2, 3, 2, 4], times(5))
    assert late_copy.duplicates == [3]
    assert not late_copy.resets


def test_reordering_fills_the_gap() -> None:
    scan = scan_sequence([1, 2, 4, 3, 5], times(5))
    assert scan.reordered == [3]
    assert scan.gaps == []


def test_restart_backwards_and_forwards() -> None:
    backward = scan_sequence([*range(100, 140), *range(5, 20)], times(55))
    assert backward.resets == [40]
    assert backward.duplicates == []
    recent = scan_sequence([*range(40), *range(7, 30)], times(63))
    assert recent.resets == [40]
    assert recent.duplicates == []
    forward = scan_sequence([*range(40), *range(30_040, 30_060)], times(60))
    assert forward.resets == [40]
    assert forward.gaps == []


def test_large_gap_after_a_long_silence_is_a_gap() -> None:
    sequence = [*range(10), 110, 111]
    capture = [*times(10), 9 * STEP + 101 * STEP, 9 * STEP + 102 * STEP]
    scan = scan_sequence(sequence, capture)
    assert scan.lost == 100
    assert not scan.resets


def test_healthy_check_summary(tmp_path: Path) -> None:
    run = analyze_records(tmp_path, master(40) + slave(40), only=("sequence",))
    assert run.findings == []
    summaries = sorted(check.summary for check in run.checks)
    assert summaries == ["Delay_Req 40: continuous", "Sync 40, Follow_Up 40, Announce 20: continuous"]
    assert {check.status for check in run.checks} == {CheckStatus.PASS}


def test_gap_finding_and_warn(tmp_path: Path) -> None:
    run = analyze_records(tmp_path, master(80, skip={30, 31, 32}) + slave(80), only=("sequence",))
    assert codes(run) == {"SEQ_GAP"}
    sync = next(item for item in run.findings if item.message.startswith("Sync"))
    assert sync.data["lost"] == 3
    assert sync.data["gaps"] == 1
    assert "3 messages lost in 1 gap (largest 3" in sync.message
    assert sync.severity is Severity.WARNING
    master_check = next(check for check in run.checks if check.summary.startswith("Sync"))
    assert master_check.status is CheckStatus.WARN
    assert master_check.summary.startswith("Sync 3 lost in 1 gap; Follow_Up 3 lost in 1 gap")


@pytest.mark.parametrize(
    ("sequence", "code", "text"),
    [
        (lambda index: index if index != 40 else 39, "SEQ_DUPLICATE", "1 message with a repeated sequenceId"),
        (lambda index: {40: 41, 41: 40}.get(index, index), "SEQ_REORDERED", "1 message arrived out of order"),
        (lambda index: index if index < 40 else index - 33, "SEQ_RESET", "sequenceId restarted 1 time (first 39 -> 7)"),
    ],
)
def test_stream_faults(tmp_path: Path, sequence: Callable[[int], int], code: str, text: str) -> None:
    records = master(80, sequence=sequence, skip_follow_up={40}) + slave(80)
    run = analyze_records(tmp_path, records, only=("sequence",))
    sync = [item for item in run.findings if item.code == code and item.message.startswith("Sync")]
    assert len(sync) == 1
    assert text in sync[0].message


def test_single_messages_are_not_applicable(tmp_path: Path) -> None:
    run = analyze_records(tmp_path, master(1), only=("sequence",))
    (check,) = run.checks
    assert check.status is CheckStatus.NOT_APPLICABLE
    assert check.not_applicable == "fewer than 2 messages per stream"


def test_sequence_wrap_case_is_clean(tmp_path: Path) -> None:
    case = cases.seq_wrap()
    run = run_analysis(write(tmp_path, case.content, case.name + case.suffix), AnalysisOptions(only=("sequence",)))
    assert run.findings == []
    assert {check.status for check in run.checks} == {CheckStatus.PASS}


def test_many_gaps_keep_a_bounded_window() -> None:
    sequence = [index * 3 for index in range(200)]
    scan = scan_sequence(sequence, times(200))
    assert len(scan.gaps) == 199
    assert scan.lost == 398
    late = scan_sequence([*sequence, 1], [*times(200), 200 * STEP])
    assert late.resets == [200]
