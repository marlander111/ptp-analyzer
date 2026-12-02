import struct
from pathlib import Path

import pytest

from ptplab.pcap import LINKTYPE_ETHERNET, Packet, PcapError, iter_packets, read_pcap, write_pcap
from tests.builders.capture_files import Record, pcap_bytes

FRAME = bytes(range(60))


def test_write_then_read_round_trip(tmp_path: Path) -> None:
    packets = [Packet(1_700_000_000_123_456_789, FRAME, 60), Packet(1_700_000_001_000_000_001, FRAME[:20], 64)]
    path = tmp_path / "a.pcap"
    assert write_pcap(path, packets) == 2
    loaded = read_pcap(path)
    assert loaded.linktype == LINKTYPE_ETHERNET
    assert loaded.packets == tuple(packets)


@pytest.mark.parametrize("byte_order", ["<", ">"])
def test_reads_microsecond_files_in_both_byte_orders(tmp_path: Path, byte_order: str) -> None:
    path = tmp_path / "us.pcap"
    path.write_bytes(pcap_bytes([Record(5_000_123_999, FRAME)], nanosecond=False, byte_order=byte_order, linktype=113))
    loaded = read_pcap(path)
    assert loaded.linktype == 113
    assert loaded.packets[0].ts_ns == 5_000_123_000


def test_empty_file_keeps_linktype(tmp_path: Path) -> None:
    path = tmp_path / "empty.pcap"
    path.write_bytes(pcap_bytes([], linktype=276))
    assert read_pcap(path).linktype == 276
    assert read_pcap(path).packets == ()


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"\x00" * 10, "truncated pcap global header"),
        (b"\x0a\x0d\x0d\x0a" + bytes(20), "not a classic pcap"),
        (pcap_bytes([Record(0, FRAME)])[:-1], "truncated pcap record data"),
        (pcap_bytes([Record(0, FRAME)])[:30], "truncated pcap record header"),
    ],
)
def test_malformed_files_raise_pcap_error(tmp_path: Path, content: bytes, message: str) -> None:
    path = tmp_path / "bad.pcap"
    path.write_bytes(content)
    with pytest.raises(PcapError, match=message):
        list(iter_packets(path))


def test_oversized_record_is_rejected(tmp_path: Path) -> None:
    header = pcap_bytes([])
    record = struct.pack("<IIII", 0, 0, 10_000_000, 10_000_000)
    path = tmp_path / "huge.pcap"
    path.write_bytes(header + record)
    with pytest.raises(PcapError, match="exceeds limit"):
        read_pcap(path)


def test_negative_timestamp_cannot_be_written(tmp_path: Path) -> None:
    with pytest.raises(PcapError, match="negative"):
        write_pcap(tmp_path / "neg.pcap", [Packet(-1, FRAME, 60)])
