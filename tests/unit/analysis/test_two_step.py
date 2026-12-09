"""A6 two_step: Sync ↔ Follow_Up pairing, capture edges and flag consistency."""

from pathlib import Path

from ptp_analyzer.analysis import AnalysisRun, CheckStatus
from ptp_analyzer.model import Severity
from tests.builders import ptp
from tests.builders.capture_files import Record
from tests.builders.scenarios import GM, SYNC_INTERVAL, T0, frame, master
from tests.helpers import analyze_records, codes, finding


def two_step(tmp_path: Path, records: list[Record]) -> AnalysisRun:
    return analyze_records(tmp_path, records, only=("two_step",))


def test_healthy_pairs(tmp_path: Path) -> None:
    run = two_step(tmp_path, master(40))
    assert run.findings == []
    (check,) = run.checks
    assert check.status is CheckStatus.PASS
    assert check.summary == "two-step, 40/40 Follow_Up, delay p50 20 µs p99 20 µs"


def test_missing_follow_up(tmp_path: Path) -> None:
    run = two_step(tmp_path, master(40, skip_follow_up={10, 11}))
    item = finding(run, "TWO_STEP_FUP_MISSING")
    assert item.message == (
        "Sync from 001b19.fffe.000001-1: 2 two-step Sync without Follow_Up (the receiver cannot use them)"
    )
    assert item.data["count"] == 2
    assert run.checks[0].summary.startswith("two-step, 38/40 Follow_Up")


def test_follow_up_without_its_sync(tmp_path: Path) -> None:
    run = two_step(tmp_path, master(40, drop_sync={20}))
    item = finding(run, "TWO_STEP_FUP_ORPHAN")
    assert item.message.endswith("1 Follow_Up without their Sync (Sync lost or not captured)")
    assert run.checks[0].summary.startswith("two-step, 39/39 Follow_Up, 1 without Sync")


def test_late_follow_up(tmp_path: Path) -> None:
    run = two_step(tmp_path, master(40, late_follow_up={20}))
    assert codes(run) == {"TWO_STEP_FUP_LATE"}
    assert "1 late" in run.checks[0].summary


def test_flag_inconsistency(tmp_path: Path) -> None:
    mixed = two_step(tmp_path, master(40, sync_flags=lambda index: 0 if index == 30 else ptp.Flag.TWO_STEP))
    messages = sorted(item.message for item in mixed.findings)
    assert messages == [
        "Sync from 001b19.fffe.000001-1: 1 Sync without the TWO_STEP flag followed by a Follow_Up",
        "Sync from 001b19.fffe.000001-1: TWO_STEP flag set on 39 and clear on 1 messages",
    ]
    assert all(item.severity is Severity.WARNING for item in mixed.findings)


def test_one_step_stream(tmp_path: Path) -> None:
    records = master(20, sync_flags=lambda _index: 0, skip_follow_up=set(range(20)))
    run = two_step(tmp_path, records)
    assert run.findings == []
    assert run.checks[0].summary == "one-step"


def test_follow_up_stream_without_sync_stream(tmp_path: Path) -> None:
    records = [
        frame(T0 + index * SYNC_INTERVAL, ptp.MessageType.FOLLOW_UP, GM, index, ptp.follow_up_body(T0))
        for index in range(5)
    ]
    run = two_step(tmp_path, records)
    item = finding(run, "TWO_STEP_FUP_ORPHAN")
    assert item.message.endswith("5 Follow_Up and no Sync from this port")
    assert run.checks[0].summary == "5 Follow_Up without Sync stream"


def test_capture_edges_are_not_judged(tmp_path: Path) -> None:
    records = master(40, skip_follow_up={39})
    first_follow_up = next(record for record in records if record.ts_ns == T0 + 20_000)
    run = two_step(tmp_path, [record for record in records if record.ts_ns != T0] + [first_follow_up])
    assert run.findings == []


def test_several_unicast_sync_streams_are_summarised(tmp_path: Path) -> None:
    records = []
    for offset, (destination, count) in enumerate(
        (("02:00:00:00:00:11", 5), ("02:00:00:00:00:12", 6), ("02:00:00:00:00:13", 7))
    ):
        for index in range(count):
            sent = T0 + index * SYNC_INTERVAL + offset * 1_000
            records.append(
                frame(
                    sent,
                    ptp.MessageType.SYNC,
                    GM,
                    index,
                    ptp.sync_body(),
                    destination=destination,
                    flags=ptp.Flag.TWO_STEP | ptp.Flag.UNICAST,
                )
            )
            records.append(
                frame(
                    sent + 20_000,
                    ptp.MessageType.FOLLOW_UP,
                    GM,
                    index,
                    ptp.follow_up_body(sent),
                    destination=destination,
                    flags=ptp.Flag.UNICAST,
                )
            )
    (check,) = two_step(tmp_path, records).checks
    assert check.summary.startswith("3 Sync streams: two-step, 5/5 Follow_Up")
    assert check.summary.endswith("; ...")
