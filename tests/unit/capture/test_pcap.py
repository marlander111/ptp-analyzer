"""Classic pcap reader: byte orders, resolutions and every kind of damage."""

import struct
from pathlib import Path

import pytest

from ptp_analyzer.capture import CaptureError, CaptureFormat, DamageKind
from ptp_analyzer.capture.pcap import detect
from tests.builders.capture_files import Record, pcap_bytes
from tests.helpers import read_all, write

T0 = 1_796_000_000_123_456_789
RECORDS = [Record(T0, b"\x01" * 60), Record(T0 + 1_000, b"\x02" * 70, orig_len=90), Record(T0 + 2_000_001, b"")]


@pytest.mark.parametrize("byte_order", ["<", ">"])
@pytest.mark.parametrize("nanosecond", [True, False])
def test_reads_every_record(tmp_path: Path, byte_order: str, nanosecond: bool) -> None:
    path = write(tmp_path, pcap_bytes(RECORDS, byte_order=byte_order, nanosecond=nanosecond, linktype=113))
    packets, info = read_all(path)
    assert info.format is CaptureFormat.PCAP
    assert info.byte_order == ("little" if byte_order == "<" else "big")
    assert info.damage is None
    assert info.packets == 3
    assert [packet.frame_no for packet in packets] == [1, 2, 3]
    assert [packet.data for packet in packets] == [record.data for record in RECORDS]
    assert [packet.original_length for packet in packets] == [60, 90, 0]
    assert {packet.linktype for packet in packets} == {113}
    expected = [record.ts_ns if nanosecond else record.ts_ns // 1000 * 1000 for record in RECORDS]
    assert [packet.capture_ns for packet in packets] == expected
    (interface,) = info.interfaces
    assert interface.resolution_ns == (1.0 if nanosecond else 1000.0)
    assert interface.snaplen == 262_144


def test_linktype_fcs_bits_are_masked(tmp_path: Path) -> None:
    path = write(tmp_path, pcap_bytes(RECORDS, linktype=0x10000001 | (4 << 28)))
    packets, info = read_all(path)
    assert info.interfaces[0].linktype == 1
    assert packets[0].linktype == 1


def test_empty_file_after_header(tmp_path: Path) -> None:
    packets, info = read_all(write(tmp_path, pcap_bytes([])))
    assert packets == []
    assert info.damage is None


@pytest.mark.parametrize(
    ("cut", "reason"),
    [(8, "record header is cut short"), (30, "record data is cut short")],
)
def test_truncated_tail_keeps_complete_records(tmp_path: Path, cut: int, reason: str) -> None:
    content = pcap_bytes(RECORDS[:2])
    packets, info = read_all(write(tmp_path, content[: len(content) - 86 + cut]))
    assert len(packets) == 1
    assert info.damage is not None
    assert info.damage.kind is DamageKind.TRUNCATED
    assert info.damage.reason == reason
    assert info.damage.last_frame_no == 1
    assert info.damage.offset == 24 + 16 + 60


def test_oversized_record_is_corruption(tmp_path: Path) -> None:
    content = bytearray(pcap_bytes(RECORDS))
    struct.pack_into("<I", content, 24 + 8, 1 << 20)
    packets, info = read_all(write(tmp_path, bytes(content)), max_block_size=1024)
    assert packets == []
    assert info.damage is not None
    assert info.damage.kind is DamageKind.CORRUPT
    assert "exceeds limit 1024" in info.damage.reason


def test_fraction_out_of_range_is_corruption(tmp_path: Path) -> None:
    content = bytearray(pcap_bytes(RECORDS, nanosecond=False))
    struct.pack_into("<I", content, 24 + 16 + 60 + 4, 1_000_000)
    packets, info = read_all(write(tmp_path, bytes(content)))
    assert len(packets) == 1
    assert info.damage is not None
    assert info.damage.kind is DamageKind.CORRUPT
    assert "fraction" in info.damage.reason


def test_truncated_global_header_is_unreadable(tmp_path: Path) -> None:
    with pytest.raises(CaptureError, match="global header is truncated"):
        read_all(write(tmp_path, pcap_bytes([])[:20]))


def test_detect() -> None:
    assert detect(struct.pack("<I", 0xA1B2C3D4)) == ("<", 1_000_000)
    assert detect(struct.pack(">I", 0xA1B23C4D)) == (">", 1_000_000_000)
    assert detect(b"\x00\x00\x00\x00") is None
