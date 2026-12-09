"""A5 intervals: PTP-timestamp (L1) and capture (L3) timing of Announce and Sync, outages and declared rates."""

from pathlib import Path

from ptp_analyzer.analysis import AnalysisOptions, AnalysisRun, CheckStatus, load_capture
from ptp_analyzer.analysis.intervals import Segment, log_segments, measure_stream, origin_times
from ptp_analyzer.codec.enums import MessageType
from ptp_analyzer.model import Severity
from ptp_analyzer.profiles import G8275_1, parse_profile
from tests.builders import cases, net, ptp
from tests.builders.capture_files import Record, pcap_bytes
from tests.builders.scenarios import (
    GM,
    GM2,
    GM2_MAC,
    SLAVE_MAC,
    SYNC_INTERVAL,
    T0,
    frame,
    jittered_master,
    master,
    slave,
)
from tests.helpers import analyze_records, codes, finding, write


def intervals(tmp_path: Path, records: list[Record]) -> AnalysisRun:
    return analyze_records(tmp_path, records, only=("intervals",))


def syncs(
    count: int,
    *,
    period: int = SYNC_INTERVAL,
    log: int = -4,
    flags: int = 0,
    destination: str = net.MAC_PTP_PRIMARY,
    first: int = 0,
    start_ns: int = T0,
) -> list[Record]:
    """One-step Sync from the grandmaster every ``period``."""
    return [
        frame(
            start_ns + index * period,
            ptp.MessageType.SYNC,
            GM,
            first + index,
            ptp.sync_body(start_ns + index * period),
            log_interval=log,
            flags=flags,
            destination=destination,
        )
        for index in range(count)
    ]


def test_log_segments() -> None:
    assert log_segments([-4, -4, 0x7F, -3, -3]) == [Segment(0, 2, -4), Segment(3, 4, -3)]
    assert log_segments([0x7F, 0x7F]) == [Segment(0, 1, None)]
    assert log_segments([-128, -4]) == [Segment(0, 1, -4)]


def test_healthy_summary(tmp_path: Path) -> None:
    run = intervals(tmp_path, master(80) + slave(40))
    assert run.findings == []
    (check,) = run.checks
    assert check.status is CheckStatus.PASS
    assert check.summary == "Sync 62.5 ms: capture ±0 ns, PTP ±0 ns p99; Announce 125 ms: capture ±0 ns p99"


def test_source_violating_the_90_percent_rule_fails(tmp_path: Path) -> None:
    run = intervals(tmp_path, jittered_master(200, share=0.15, amount=0.4))
    item = finding(run, "INTERVAL_PTP_NONCOMPLIANT")
    assert item.severity is Severity.ERROR
    assert "PTP timestamp intervals outside 62.5 ms ±30%" in item.message
    assert "(fails the 90 % rule)" in item.message
    assert run.checks[0].status is CheckStatus.FAIL
    assert "INTERVAL_CAPTURE_OUTLIERS" not in codes(run)


def test_occasional_source_outliers_warn(tmp_path: Path) -> None:
    run = intervals(tmp_path, jittered_master(400, share=0.01, amount=0.4))
    assert codes(run) == {"INTERVAL_PTP_OUTLIERS"}


def test_reception_jitter_is_a_capture_symptom(tmp_path: Path) -> None:
    run = intervals(tmp_path, master(80, delay=lambda index: 30_000_000 if index == 40 else 0))
    item = finding(run, "INTERVAL_CAPTURE_OUTLIERS")
    assert item.message.startswith("Sync from 001b19.fffe.000001-1: 2 of 79 capture intervals outside 62.5 ms ±30%")
    assert item.data["worst_ns"] == 30_000_000
    assert "INTERVAL_PTP_OUTLIERS" not in codes(run)


def test_lost_messages_are_not_jitter(tmp_path: Path) -> None:
    run = intervals(tmp_path, master(80, skip={40, 41}))
    assert codes(run) == set()


def test_outage_beyond_the_receipt_timeout(tmp_path: Path) -> None:
    run = intervals(tmp_path, master(160, skip=set(range(60, 70))))
    timeouts = [item for item in run.findings if item.code == "INTERVAL_GAP_TIMEOUT"]
    assert {item.message.split(":")[0] for item in timeouts} == {
        "Sync from 001b19.fffe.000001-1",
        "Announce from 001b19.fffe.000001-1",
    }
    assert all(item.severity is Severity.ERROR for item in timeouts)
    assert "receivers time out after 3 missing messages" in timeouts[0].message
    assert codes(run) == {"INTERVAL_GAP_TIMEOUT"}
    assert run.checks[0].summary.endswith("1 long pause")


def test_pause_while_another_master_sends_is_a_hand_over(tmp_path: Path) -> None:
    other = [
        frame(T0 + index * SYNC_INTERVAL + 1_000, ptp.MessageType.SYNC, GM2, index, ptp.sync_body(), mac=GM2_MAC)
        for index in range(60, 70)
    ]
    run = intervals(tmp_path, master(160, skip=set(range(60, 70))) + other)
    sync = [item for item in run.findings if item.message.startswith("Sync from 001b19.fffe.000001-1")]
    assert [item.code for item in sync] == ["INTERVAL_PAUSE_OTHER_MASTER"]
    assert sync[0].severity is Severity.INFO
    assert "while another port of domain 24 sent Sync (master role handed over)" in sync[0].message


def test_declared_rates(tmp_path: Path) -> None:
    fast = intervals(tmp_path, syncs(200, period=SYNC_INTERVAL // 4, log=-6))
    assert codes(fast) == {"INTERVAL_RATE_OUTSIDE_PROFILE"}
    assert finding(fast, "INTERVAL_RATE_OUTSIDE_PROFILE").message.endswith(
        "logMessageInterval -6 outside -4 allowed by g8275.1"
    )
    mismatch = intervals(tmp_path, syncs(40, log=-5))
    assert "INTERVAL_LOG_MISMATCH" in codes(mismatch)
    assert "declares logMessageInterval -5 (31.25 ms) but the mean interval is 62.5 ms" in (
        finding(mismatch, "INTERVAL_LOG_MISMATCH").message
    )
    slower = syncs(40, period=2 * SYNC_INTERVAL, log=-3, first=40, start_ns=T0 + 40 * SYNC_INTERVAL)
    changed = intervals(tmp_path, syncs(40) + slower)
    log_changed = finding(changed, "INTERVAL_LOG_CHANGED")
    assert log_changed.message.endswith("logMessageInterval changed -4 -> -3")
    assert "INTERVAL_RATE_OUTSIDE_PROFILE" in codes(changed)


def test_unspecified_interval(tmp_path: Path) -> None:
    multicast = intervals(tmp_path, syncs(20, log=ptp.LOG_INTERVAL_UNSPECIFIED))
    item = finding(multicast, "INTERVAL_LOG_UNSPECIFIED")
    assert item.severity is Severity.INFO
    assert multicast.checks[0].summary.startswith("Sync 62.5 ms:")
    unicast = intervals(
        tmp_path, syncs(20, log=ptp.LOG_INTERVAL_UNSPECIFIED, flags=ptp.Flag.UNICAST, destination=SLAVE_MAC)
    )
    assert unicast.findings == []


def test_too_few_messages(tmp_path: Path) -> None:
    run = intervals(tmp_path, syncs(1))
    assert run.checks[0].not_applicable == "fewer than 2 consecutive messages"


def test_long_intervals_from_the_default_profile(tmp_path: Path) -> None:
    for case in (cases.announce_1s(), cases.announce_2s()):
        context = load_capture(write(tmp_path, case.content, case.name + case.suffix), AnalysisOptions())
        announce = next(stream for stream in context.streams.by_type(MessageType.ANNOUNCE))
        log = announce.dominant_log_interval()
        assert log in (0, 1)
        timing = measure_stream(announce, None, G8275_1, Segment(0, announce.count - 1, log))
        assert timing.nominal == 2**log * 1_000_000_000
        assert timing.capture.count == announce.count - 1


def test_non_monotonic_capture_times_are_counted(tmp_path: Path) -> None:
    records = syncs(10)
    swapped = [*records[:5], Record(records[4].ts_ns - 500, records[5].data), *records[6:]]
    context = load_capture(write(tmp_path, pcap_bytes(swapped)), AnalysisOptions())
    (stream,) = context.streams.by_type(MessageType.SYNC)
    timing = measure_stream(stream, origin_times(stream, context.streams), G8275_1, Segment(0, stream.count - 1, -4))
    assert timing.non_monotonic == 1
    assert timing.capture.count == stream.count - 2


def test_profile_without_a_rate_for_the_message(tmp_path: Path) -> None:
    profile = parse_profile({"base": "g8275.1", "rates": {"sync": False}}, source="no-sync-rate.toml")
    run = analyze_records(tmp_path, syncs(40, log=-6, period=SYNC_INTERVAL // 4), only=("intervals",), profile=profile)
    assert run.findings == []
