"""A1 inventory findings, the analyzer registry and the analysis pipeline."""

from pathlib import Path

import pytest

from ptp_analyzer.analysis import (
    ANALYZERS,
    AnalysisOptions,
    FindingCode,
    analyzer_names,
    load_capture,
    run_analysis,
    select_analyzers,
)
from ptp_analyzer.analysis.inventory import InventoryAnalyzer
from ptp_analyzer.capture import CaptureError
from ptp_analyzer.model import Severity
from tests.builders import cases, net, ptp
from tests.builders.capture_files import Record, pcap_bytes
from tests.helpers import write


def codes(tmp_path: Path, content: bytes) -> dict[str, tuple[Severity, tuple[int, ...]]]:
    run = run_analysis(write(tmp_path, content), AnalysisOptions(only=("inventory",)))
    return {finding.code: (finding.severity, finding.frame_nos) for finding in run.findings}


def test_healthy_capture_has_no_findings(tmp_path: Path) -> None:
    assert codes(tmp_path, cases.two_masters_three_slaves().content) == {}


def test_no_ptp_traffic_is_an_error(tmp_path: Path) -> None:
    arp = net.ethernet("ff:ff:ff:ff:ff:ff", "02:00:00:00:00:01", 0x0806, bytes(28))
    found = codes(tmp_path, pcap_bytes([Record(1, arp), Record(2, arp)]))
    assert found == {"NO_PTP_TRAFFIC": (Severity.ERROR, ())}


def test_unsupported_linktype(tmp_path: Path) -> None:
    found = codes(tmp_path, pcap_bytes([Record(1, bytes(60))], linktype=127))
    assert found["LINKTYPE_UNSUPPORTED"] == (Severity.WARNING, (1,))
    assert found["NO_PTP_TRAFFIC"][0] is Severity.ERROR


def test_truncated_file_and_snaplen(tmp_path: Path) -> None:
    found = codes(tmp_path, cases.truncated_file().content)
    assert set(found) == {"CAPTURE_TRUNCATED"}
    found = codes(tmp_path, cases.snaplen_truncated().content)
    assert found["PTP_MESSAGE_TRUNCATED"][1][:3] == (1, 2, 3)


def test_corrupt_file(tmp_path: Path) -> None:
    content = bytearray(cases.seq_wrap().content)
    content[24 + 8 : 24 + 12] = (10_000_000).to_bytes(4, "little")
    run = run_analysis(write(tmp_path, bytes(content)), AnalysisOptions())
    (finding,) = run.findings[:1]
    assert finding.code == "CAPTURE_CORRUPT"
    assert finding.data["last_frame_no"] == 0
    assert finding.data["offset"] == 24
    assert finding.message.endswith("analysis covers no frame")


def test_unusual_values(tmp_path: Path) -> None:
    found = codes(tmp_path, cases.unusual_values().content)
    assert found == {
        "PTP_MESSAGE_TYPE_RESERVED": (Severity.WARNING, (4,)),
        "PTP_TIMESTAMP_INVALID": (Severity.WARNING, (2,)),
        "PTP_VERSION_UNSUPPORTED": (Severity.INFO, (5,)),
    }


def test_fragments_and_missing_timestamps(tmp_path: Path) -> None:
    assert codes(tmp_path, cases.ipv4_fragments().content) == {"IP_FRAGMENTS_SKIPPED": (Severity.INFO, (5, 6, 7))}
    found = codes(tmp_path, cases.pcapng_multi().content)
    assert found == {"FRAMES_WITHOUT_TIMESTAMP": (Severity.WARNING, (141,))}


def test_malformed_frames_and_tlvs(tmp_path: Path) -> None:
    bad_ip = net.ethernet("01:00:5e:00:01:81", "02:00:00:00:00:01", net.ETHERTYPE_IPV4, b"\x55" + bytes(40))
    header = ptp.Header(ptp.MessageType.FOLLOW_UP, cases.GM.port, 1, 24)
    bad_tlv = ptp.encode(header, ptp.follow_up_body(0, b"\x00\x03\x00\x09"))
    l2 = net.ethernet(net.MAC_PTP_PRIMARY, cases.GM.mac, net.ETHERTYPE_PTP, bad_tlv)
    cut = net.ethernet(net.MAC_PTP_PRIMARY, cases.GM.mac, 0x8100, b"\x00")
    found = codes(tmp_path, pcap_bytes([Record(1, bad_ip), Record(2, l2), Record(3, cut[:15], orig_len=60)]))
    assert found == {
        "FRAMES_MALFORMED": (Severity.WARNING, (1,)),
        "FRAMES_TRUNCATED": (Severity.WARNING, (3,)),
        "PTP_TLV_MALFORMED": (Severity.WARNING, (2,)),
    }


def test_every_code_has_a_severity() -> None:
    assert all(code.severity in Severity for code in FindingCode)
    assert FindingCode.NO_PTP_TRAFFIC.severity is Severity.ERROR


def test_registry_selection() -> None:
    names = [
        "inventory",
        "announce",
        "addressing",
        "sequence",
        "intervals",
        "two_step",
        "delay_e2e",
        "delay_p2p",
        "capture_relation",
        "correction",
        "capture_quality",
    ]
    assert analyzer_names() == names
    assert [item.name for item in select_analyzers()] == names
    assert [type(item) for item in select_analyzers(only=["inventory"])] == [InventoryAnalyzer]
    assert [item.name for item in select_analyzers(skip=["inventory", "addressing"])] == [
        name for name in names if name not in ("inventory", "addressing")
    ]
    with pytest.raises(ValueError, match="unknown analyzer timing"):
        select_analyzers(only=["timing"])
    with pytest.raises(ValueError, match="selection is empty"):
        select_analyzers(skip=names)
    assert ANALYZERS[0].title == "Inventory"
    assert len({cls.name for cls in ANALYZERS}) == len(ANALYZERS)


def test_pipeline_validates_before_reading(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown analyzer"):
        run_analysis(tmp_path / "missing.pcap", AnalysisOptions(only=("nope",)))
    with pytest.raises(CaptureError):
        run_analysis(tmp_path / "missing.pcap", AnalysisOptions())


def test_pipeline_context(tmp_path: Path) -> None:
    case = cases.udp_ipv4()
    context = load_capture(write(tmp_path, case.content), AnalysisOptions())
    assert context.streams.accounting.packets == case.frames
    assert [item.profile.name for item in context.profiles] == ["default-e2e"]
    assert context.capture.packets == case.frames
    run = run_analysis(write(tmp_path, case.content), AnalysisOptions(udp_ports=frozenset({3319})))
    assert [finding.code for finding in run.findings] == ["NO_PTP_TRAFFIC"]
