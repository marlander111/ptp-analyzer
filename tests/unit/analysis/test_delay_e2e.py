"""A7 delay_e2e: Delay_Req ↔ Delay_Resp per slave, response times and slave transmission timing."""

from pathlib import Path

from ptp_analyzer.analysis import AnalysisRun, CheckStatus
from ptp_analyzer.analysis.exchanges import IntervalSource, request_interval
from ptp_analyzer.analysis.matching import Event
from ptp_analyzer.model import Severity
from ptp_analyzer.profiles import RateRange
from tests.builders.capture_files import Record
from tests.builders.scenarios import (
    DEFAULT_RESPONDER,
    GM2,
    GM2_MAC,
    SLAVE2,
    SLAVE2_MAC,
    SYNC_INTERVAL,
    Responder,
    master,
    slave,
)
from tests.helpers import analyze_records, codes, finding


def exchanges(tmp_path: Path, records: list[Record]) -> AnalysisRun:
    return analyze_records(tmp_path, records, only=("delay_e2e",))


def slave_check(run: AnalysisRun) -> str:
    return next(check.summary for check in run.checks if check.summary.startswith("Delay_Req"))


def test_healthy_exchanges(tmp_path: Path) -> None:
    run = exchanges(tmp_path, master(80) + slave(80))
    assert run.findings == []
    summaries = sorted(check.summary for check in run.checks)
    assert summaries == [
        "Delay_Req 80 (log -4 granted), 80/80 answered, response p50 200 µs p99 200 µs, longest pause 62.5 ms",
        "Delay_Resp 80 to 1 port",
    ]
    assert {check.status for check in run.checks} == {CheckStatus.PASS}


def test_missing_responses(tmp_path: Path) -> None:
    def responders(index: int) -> tuple[Responder, ...]:
        return () if index in (20, 21) else (DEFAULT_RESPONDER,)

    run = exchanges(tmp_path, master(80) + slave(80, responders=responders))
    item = finding(run, "DRESP_MISSING")
    # the last request lies within one interval of the capture end and is not judged
    assert item.message == "slave 020000.fffe.000011-1: 2 of 79 Delay_Req without Delay_Resp"
    assert item.data["count"] == 2


def test_no_response_at_all_fails(tmp_path: Path) -> None:
    run = exchanges(tmp_path, master(80) + slave(64, responders=lambda _i: ()))
    item = finding(run, "DRESP_NONE")
    assert item.severity is Severity.ERROR
    assert item.message.startswith("slave 020000.fffe.000011-1: none of 64 Delay_Req answered")
    assert item.data["count"] == 64
    slave_status = next(check.status for check in run.checks if check.summary.startswith("Delay_Req"))
    assert slave_status is CheckStatus.FAIL
    assert slave_check(run).startswith("Delay_Req 64 (log -4 profile default), 0/64 answered")


def test_duplicates_multiple_masters_and_late_answers(tmp_path: Path) -> None:
    second = Responder(GM2, GM2_MAC, 300_000)
    late = Responder(DEFAULT_RESPONDER.port, DEFAULT_RESPONDER.mac, 80_000_000)

    def responders(index: int) -> tuple[Responder, ...]:
        return {
            30: (DEFAULT_RESPONDER, DEFAULT_RESPONDER),
            40: (DEFAULT_RESPONDER, second),
            50: (late,),
        }.get(index, (DEFAULT_RESPONDER,))

    run = exchanges(tmp_path, master(80) + slave(80, responders=responders))
    assert codes(run, Severity.WARNING) == {"DRESP_DUPLICATE", "DRESP_MULTIPLE_MASTERS", "DRESP_LATE"}
    assert finding(run, "DRESP_LATE").message.endswith(
        "1 Delay_Resp later than the request interval 62.5 ms (worst 80 ms)"
    )


def test_orphan_responses(tmp_path: Path) -> None:
    unknown = slave(20, responders=lambda _i: (), port=SLAVE2, mac=SLAVE2_MAC)
    answers = [record for record in slave(20, port=SLAVE2, mac=SLAVE2_MAC) if record not in unknown]
    run = exchanges(tmp_path, master(80) + slave(80) + answers)
    master_orphans = finding(run, "DRESP_ORPHAN")
    assert run.findings == [master_orphans]
    assert master_orphans.severity is Severity.INFO
    assert master_orphans.message == (
        "master 001b19.fffe.000001-1: 20 Delay_Resp to 020000.fffe.000012-1 whose Delay_Req is not in the capture"
    )


def test_slave_pauses_and_rates(tmp_path: Path) -> None:
    gap = exchanges(tmp_path, master(80) + slave(80, pauses={40}))
    item = finding(gap, "DREQ_GAP")
    assert item.message == (
        "slave 020000.fffe.000011-1: 1 pause between Delay_Req longer than 143.8 ms (2.3 x 62.5 ms), longest 250 ms"
    )
    slow = exchanges(tmp_path, master(160) + slave(80, period=2 * SYNC_INTERVAL))
    assert "DREQ_RATE_LOW" in codes(slow)
    assert finding(slow, "DREQ_RATE_LOW").message.endswith("mean Delay_Req interval 125 ms where 62.5 ms is granted")
    fast = exchanges(tmp_path, master(80) + slave(160, period=SYNC_INTERVAL // 2))
    assert codes(fast, Severity.WARNING) == {"DREQ_RATE_HIGH"}


def test_request_interval_sources() -> None:
    events = [Event(index * 1_000, index, index + 1) for index in range(5)]
    granted = request_interval(events, granted=-4, declared=0, rate=RateRange(0, 5, 0))
    assert granted is not None
    assert (granted.source, granted.nominal) == (IntervalSource.GRANTED, 62_500_000)
    declared = request_interval(events, granted=0x7F, declared=0, rate=None)
    assert declared is not None
    assert declared.source is IntervalSource.DECLARED
    default = request_interval(events, granted=None, declared=None, rate=RateRange(0, 5, 2))
    assert default is not None
    assert (default.source, default.log_interval) == (IntervalSource.PROFILE, 2)
    measured = request_interval(events, granted=None, declared=None, rate=RateRange(-7, 0))
    assert measured is not None
    assert (measured.source, measured.nominal) == (IntervalSource.MEASURED, 1_000)
    assert request_interval(events[:1], granted=None, declared=None, rate=None) is None


def test_responses_to_requests_missing_from_the_capture(tmp_path: Path) -> None:
    records = slave(80)
    hidden = {record.ts_ns for record in records[60:70:2]}
    run = exchanges(tmp_path, master(80) + [record for record in records if record.ts_ns not in hidden])
    item = finding(run, "DRESP_ORPHAN")
    assert item.message == "slave 020000.fffe.000011-1: 5 Delay_Resp for Delay_Req not in the capture"
    assert item.severity is Severity.INFO
