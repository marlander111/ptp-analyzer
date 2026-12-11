"""A11 capture_quality: resolution, time order, silence, drops and the Sync interval jitter."""

from pathlib import Path

from ptp_analyzer.analysis import AnalysisOptions, AnalysisRun, run_analysis
from ptp_analyzer.model import Severity
from tests.builders.capture_files import PcapngBuilder, Record, pcap_bytes
from tests.builders.scenarios import SYNC_INTERVAL, T0, master, slave
from tests.helpers import analyze_records, codes, finding, write


def quality(tmp_path: Path, records: list[Record]) -> AnalysisRun:
    return analyze_records(tmp_path, records, only=("capture_quality",))


def test_clean_capture(tmp_path: Path) -> None:
    run = quality(tmp_path, master(80) + slave(70))
    assert run.findings == []
    assert not run.checks
    assert run.results["capture_quality"].summary == (
        "resolution 1 ns; time order OK; no silence; Sync interval jitter 0 ns (MAD)"
    )


def test_microsecond_resolution(tmp_path: Path) -> None:
    path = write(tmp_path, pcap_bytes(sorted(master(40), key=lambda record: record.ts_ns), nanosecond=False))
    run = run_analysis(path, AnalysisOptions(only=("capture_quality",)))
    item = finding(run, "CAPTURE_RESOLUTION_COARSE")
    assert item.severity is Severity.INFO
    assert "1 µs resolution" in item.message
    assert run.results["capture_quality"].summary.startswith("resolution 1 µs;")


def test_timestamps_running_backwards(tmp_path: Path) -> None:
    records = sorted(master(40), key=lambda record: record.ts_ns)
    records[10] = Record(records[9].ts_ns - 800, records[10].data)
    path = write(tmp_path, pcap_bytes(records))
    run = run_analysis(path, AnalysisOptions(only=("capture_quality",)))
    item = finding(run, "CAPTURE_NON_MONOTONIC")
    assert item.data == {"count": 1, "largest_ns": 800}
    assert "1 timestamp out of order (max 800 ns)" in run.results["capture_quality"].summary


def test_silence_of_every_stream(tmp_path: Path) -> None:
    run = quality(tmp_path, master(200, skip=set(range(60, 90))))
    item = finding(run, "CAPTURE_SILENCE")
    assert item.severity is Severity.WARNING
    assert item.data["count"] == 1
    assert item.data["longest_ns"] == 31 * SYNC_INTERVAL - 30_000 - 20_000 + 30_000
    (event,) = run.results["capture_quality"].events
    assert event.code == "CAPTURE_SILENCE"
    assert event.subject.label == "capture"
    assert event.begin_ns < event.time_ns


def test_no_heartbeat_no_silence_check(tmp_path: Path) -> None:
    run = quality(tmp_path, slave(20))
    assert "silence" not in run.results["capture_quality"].summary
    assert codes(run) == set()


def test_drops_reported_by_the_capture_tool(tmp_path: Path) -> None:
    builder = PcapngBuilder().section()
    builder.interface()
    for record in sorted(master(20), key=lambda item: item.ts_ns):
        builder.packet(0, record.ts_ns, record.data)
    builder.statistics(0, T0 + 2_000_000_000, received=60, if_drop=3, os_drop=2)
    path = write(tmp_path, builder.to_bytes(), "capture.pcapng")
    run = run_analysis(path, AnalysisOptions(only=("capture_quality",)))
    item = finding(run, "CAPTURE_DROPS")
    assert item.data == {"count": 5}
    assert item.message.startswith("the capture tool reports 5 dropped packets on interface 0")


def test_sync_interval_jitter(tmp_path: Path) -> None:
    cycle = (0, 1_000, 3_000, 6_000)
    run = quality(tmp_path, master(80, delay=lambda index: cycle[index % 4]))
    assert run.results["capture_quality"].summary.endswith("Sync interval jitter 1 µs (MAD)")
