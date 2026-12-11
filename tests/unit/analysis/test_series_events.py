"""Metric series and point events of the protocol checks (A2, A4-A8): what episode detection receives.

Findings and statuses are covered by each analyzer's own tests; these tests pin the additional output only.
"""

from pathlib import Path

from ptp_analyzer.analysis import AnalysisRun
from ptp_analyzer.model import Severity
from ptp_analyzer.model.series import Metric, MetricSeries, PointEvent
from tests.builders import ptp
from tests.builders.capture_files import Record
from tests.builders.scenarios import (
    ANNOUNCE_INTERVAL,
    DEFAULT_RESPONDER,
    GM,
    GM_MAC,
    SYNC_INTERVAL,
    T0,
    TRACEABLE,
    AnnounceContent,
    Responder,
    announces,
    master,
    peer_delay,
    slave,
)
from tests.helpers import analyze_records


def run(tmp_path: Path, records: list[Record], analyzer: str) -> AnalysisRun:
    return analyze_records(tmp_path, records, only=(analyzer,))


def series(result: AnalysisRun, analyzer: str) -> dict[Metric, MetricSeries]:
    return {item.metric: item for item in result.results[analyzer].series}


def events(result: AnalysisRun, analyzer: str) -> list[PointEvent]:
    return list(result.results[analyzer].events)


def test_sequence_gap_event_spans_the_gap(tmp_path: Path) -> None:
    result = run(tmp_path, master(40, skip={10, 11, 12}), "sequence")
    gaps = [event for event in events(result, "sequence") if event.code == "SEQ_GAP"]
    sync_gap = next(event for event in gaps if event.subject.label.startswith("Sync"))
    assert sync_gap.value == 3
    assert sync_gap.severity is Severity.WARNING
    assert sync_gap.time_ns == T0 + 13 * SYNC_INTERVAL
    assert sync_gap.begin_ns == T0 + 9 * SYNC_INTERVAL
    assert sync_gap.subject.label == "Sync from 001b19.fffe.000001-1 d24"
    assert not sync_gap.lasting
    assert events(run(tmp_path, master(40), "sequence"), "sequence") == []


def test_interval_series_and_outage_events(tmp_path: Path) -> None:
    delays = {20: 4_000_000}
    result = run(
        tmp_path, master(200, skip=set(range(100, 110)), delay=lambda index: delays.get(index, 0)), "intervals"
    )
    found = series(result, "intervals")
    assert set(found) == {Metric.TX_TIMING, Metric.RX_TIMING}
    tx = found[Metric.TX_TIMING]
    assert tx.subject.label.startswith("Sync")
    assert set(tx.value) == {0}
    rx = found[Metric.RX_TIMING]
    assert rx.subject.label.startswith("Announce")
    assert max(rx.value) == 4_000_000
    outage = [event for event in events(result, "intervals") if event.code == "INTERVAL_GAP_TIMEOUT"]
    assert {event.subject.label.split(" ")[0] for event in outage} == {"Sync", "Announce"}
    sync_outage = next(event for event in outage if event.subject.label.startswith("Sync"))
    assert sync_outage.value == 11 * SYNC_INTERVAL
    assert sync_outage.begin_ns == T0 + 99 * SYNC_INTERVAL


def test_sync_without_t1_gets_a_reception_series(tmp_path: Path) -> None:
    result = run(
        tmp_path,
        master(60, skip_follow_up=set(range(60)), delay=lambda index: 3_000_000 if index == 30 else 0),
        "intervals",
    )
    sync = [item for item in result.results["intervals"].series if item.subject.label.startswith("Sync")]
    assert [item.metric for item in sync] == [Metric.RX_TIMING]
    assert max(sync[0].value) == 3_000_000


def test_interval_outlier_events(tmp_path: Path) -> None:
    result = run(tmp_path, master(80, delay=lambda index: 25_000_000 if index == 40 else 0), "intervals")
    outliers = [event for event in events(result, "intervals") if event.code == "INTERVAL_CAPTURE_OUTLIERS"]
    assert outliers
    assert all(event.severity is Severity.WARNING for event in outliers)


def test_follow_up_delay_series_and_events(tmp_path: Path) -> None:
    result = run(tmp_path, master(40, skip_follow_up={5}, late_follow_up={9}), "two_step")
    (delay,) = result.results["two_step"].series
    assert delay.metric is Metric.FUP_DELAY
    assert delay.nominal_ns == SYNC_INTERVAL
    assert delay.count == 39
    assert sorted(set(delay.value)) == [20_000, SYNC_INTERVAL + 5_000_000]
    assert sorted(event.code for event in events(result, "two_step")) == ["TWO_STEP_FUP_LATE", "TWO_STEP_FUP_MISSING"]


def test_delay_request_series_and_events(tmp_path: Path) -> None:
    responders = {7: (), 12: (Responder(GM, GM_MAC, 80_000_000),)}
    records = master(120) + slave(60, pauses={20}, responders=lambda index: responders.get(index, (DEFAULT_RESPONDER,)))
    result = run(tmp_path, records, "delay_e2e")
    found = series(result, "delay_e2e")
    gaps = found[Metric.DREQ_GAP]
    assert gaps.subject.label == "slave 020000.fffe.000011-1 d24"
    assert max(gaps.value) == 4 * SYNC_INTERVAL
    assert found[Metric.DRESP_TURNAROUND].count == 59
    assert max(found[Metric.DRESP_TURNAROUND].value) == 80_000_000
    assert sorted(event.code for event in events(result, "delay_e2e")) == ["DREQ_GAP", "DRESP_LATE", "DRESP_MISSING"]
    gap_event = next(event for event in events(result, "delay_e2e") if event.code == "DREQ_GAP")
    assert gap_event.value == 4 * SYNC_INTERVAL
    assert gap_event.begin_ns == gap_event.time_ns - 4 * SYNC_INTERVAL


def test_peer_delay_series_and_events(tmp_path: Path) -> None:
    result = run(tmp_path, peer_delay(12, skip_follow_up={3}, late={6}), "delay_p2p")
    found = series(result, "delay_p2p")
    assert set(found) == {Metric.PDELAY_TURNAROUND, Metric.PDELAY_RESPONDER}
    assert set(found[Metric.PDELAY_RESPONDER].value) == {50_000}
    assert sorted({event.code for event in events(result, "delay_p2p")}) == ["PDELAY_FUP_MISSING", "PDELAY_RESP_LATE"]


def test_lasting_announce_conditions_are_periods(tmp_path: Path) -> None:
    contents = (
        [AnnounceContent()] * 10
        + [AnnounceContent(7)] * 10
        + [AnnounceContent(140, TRACEABLE & ~ptp.Flag.TIME_TRACEABLE)] * 10
        + [AnnounceContent()] * 10
    )
    result = run(tmp_path, announces(contents), "announce")
    spans = {event.code: event for event in events(result, "announce")}
    assert set(spans) == {
        "ANNOUNCE_CLOCK_CLASS_HOLDOVER",
        "ANNOUNCE_CLOCK_CLASS_DEGRADED",
        "ANNOUNCE_TRACEABILITY_LOST",
    }
    assert all(event.lasting for event in spans.values())
    holdover = spans["ANNOUNCE_CLOCK_CLASS_HOLDOVER"]
    assert (holdover.begin_ns, holdover.time_ns) == (T0 + 10 * ANNOUNCE_INTERVAL, T0 + 20 * ANNOUNCE_INTERVAL)
    assert holdover.value == 10 * ANNOUNCE_INTERVAL
    degraded = spans["ANNOUNCE_CLOCK_CLASS_DEGRADED"]
    assert degraded.severity is Severity.ERROR
    assert (degraded.begin_ns, degraded.time_ns) == (T0 + 20 * ANNOUNCE_INTERVAL, T0 + 30 * ANNOUNCE_INTERVAL)


def test_condition_open_until_the_last_announce(tmp_path: Path) -> None:
    result = run(tmp_path, announces([AnnounceContent()] * 5 + [AnnounceContent(7)] * 5), "announce")
    (holdover,) = events(result, "announce")
    assert (holdover.begin_ns, holdover.time_ns) == (T0 + 5 * ANNOUNCE_INTERVAL, T0 + 9 * ANNOUNCE_INTERVAL)


def test_grandmaster_change_is_an_occurrence(tmp_path: Path) -> None:
    other = AnnounceContent(grandmaster=ptp.PortIdentity.from_mac("00:1b:19:00:00:02").encode()[:8])
    result = run(tmp_path, announces([AnnounceContent()] * 5 + [other] * 5), "announce")
    changes = [event for event in events(result, "announce") if event.code == "ANNOUNCE_GM_CHANGED"]
    assert len(changes) == 1
    assert not changes[0].lasting
    assert changes[0].time_ns == T0 + 5 * ANNOUNCE_INTERVAL
