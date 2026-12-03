"""pcapng reader: blocks, sections, interfaces, timestamp resolutions and damage handling."""

import io
import struct
from pathlib import Path

import pytest

from ptp_analyzer.capture import CaptureError, CaptureFormat, CaptureInfo, DamageKind
from ptp_analyzer.capture.pcap import read_pcap
from ptp_analyzer.capture.pcapng import BLOCK_OPB, PcapngReader, _clock
from tests.builders.capture_files import PcapngBuilder, TimestampResolution
from tests.helpers import read_all, write

T0 = 1_796_000_000_123_456_789
FRAME = bytes(range(60))


def _block(block_type: int, body: bytes, order: str = "<") -> bytes:
    body += bytes(-len(body) % 4)
    total = 12 + len(body)
    return struct.pack(order + "II", block_type, total) + body + struct.pack(order + "I", total)


def _read(tmp_path: Path, content: bytes, **kwargs: int) -> tuple[list[object], CaptureInfo]:
    packets, info = read_all(write(tmp_path, content, "c.pcapng"), **kwargs)
    return list(packets), info


def test_sections_interfaces_and_resolutions(tmp_path: Path) -> None:
    builder = PcapngBuilder()
    ns = builder.interface(resolution=TimestampResolution(9), name="eth0")
    us = builder.interface(resolution=TimestampResolution(6), tsoffset_s=100, snaplen=40)
    builder.packet(ns, T0, FRAME, comment="hello")
    builder.packet(us, T0 + 5_000, FRAME)
    builder.statistics(ns, T0 + 10_000, received=2, if_drop=7, os_drop=1)
    builder.section(">")
    binary = builder.interface(resolution=TimestampResolution(30, base=2), name="eth2")
    builder.packet(binary, T0, FRAME)
    builder.simple_packet(FRAME)
    packets, info = read_all(write(tmp_path, builder.to_bytes()))
    assert info.format is CaptureFormat.PCAPNG
    assert info.byte_order == "mixed"
    assert info.sections == 2
    assert info.damage is None
    assert [item.interface_id for item in info.interfaces] == [0, 1, 2]
    assert [item.section for item in info.interfaces] == [0, 0, 1]
    assert info.interfaces[0].name == "eth0"
    assert info.interfaces[1].snaplen == 40
    assert info.interfaces[2].resolution_ns == pytest.approx(0.931, abs=0.001)
    assert [packet.frame_no for packet in packets] == [1, 2, 3, 4]
    assert [packet.interface_id for packet in packets] == [0, 1, 2, 2]
    assert packets[0].capture_ns == T0
    assert packets[1].capture_ns == (T0 + 5_000) // 1000 * 1000
    assert packets[1].data == FRAME[:40]
    assert 0 <= T0 - (packets[2].capture_ns or 0) <= 1  # 2^-30 s units round down
    assert packets[3].capture_ns is None
    stats = info.statistics[0]
    assert (stats.received, stats.if_drop, stats.os_drop, stats.timestamp_ns) == (2, 7, 1, T0 + 10_000)


def test_big_endian_only(tmp_path: Path) -> None:
    builder = PcapngBuilder()
    builder.section(">")
    builder.packet(builder.interface(), T0, FRAME)
    packets, info = read_all(write(tmp_path, builder.to_bytes()[28:]))
    assert info.byte_order == "big"
    assert len(packets) == 1


def test_obsolete_packet_block_and_unknown_blocks(tmp_path: Path) -> None:
    builder = PcapngBuilder()
    builder.interface()
    units = T0 // 1000
    opb = struct.pack("<HHIIII", 0, 0, units >> 32, units & 0xFFFFFFFF, len(FRAME), 64) + FRAME
    builder.raw(_block(0x00000004, b"\x00" * 8))  # name resolution block: skipped
    builder.raw(_block(BLOCK_OPB, opb))
    packets, info = read_all(write(tmp_path, builder.to_bytes()))
    assert info.damage is None
    (packet,) = packets
    assert packet.capture_ns == units * 1000
    assert packet.original_length == 64


def test_malformed_options_are_ignored(tmp_path: Path) -> None:
    builder = PcapngBuilder()
    body = struct.pack("<HHI", 1, 0, 0) + struct.pack("<HH", 9, 200)  # if_tsresol claiming 200 octets
    builder.raw(_block(1, body))
    units = T0 // 1000
    builder.raw(_block(6, struct.pack("<IIIII", 0, units >> 32, units & 0xFFFFFFFF, len(FRAME), len(FRAME)) + FRAME))
    packets, info = read_all(write(tmp_path, builder.to_bytes()))
    assert info.damage is None
    assert info.interfaces[0].resolution_ns == 1000.0
    assert packets[0].capture_ns == T0 // 1000 * 1000


def test_absurd_timestamps_become_unusable(tmp_path: Path) -> None:
    builder = PcapngBuilder()
    body = struct.pack("<HHI", 1, 0, 0) + struct.pack("<HH", 9, 1) + b"\x00\x00\x00\x00" + struct.pack("<HH", 0, 0)
    builder.raw(_block(1, body))  # if_tsresol = 10^0: whole seconds
    epb = struct.pack("<IIIII", 0, 0xFFFFFFFF, 0xFFFFFFFF, len(FRAME), len(FRAME)) + FRAME
    builder.raw(_block(6, epb))
    isb = struct.pack("<III", 0, 0xFFFFFFFF, 0xFFFFFFFF)
    builder.raw(_block(5, isb))
    packets, info = read_all(write(tmp_path, builder.to_bytes()))
    assert packets[0].capture_ns is None
    assert info.statistics[0].timestamp_ns is None


@pytest.mark.parametrize(
    ("tsresol", "units", "expected"),
    [(9, 5, 5), (6, 5, 5_000), (12, 5_000, 5), (0x80 | 1, 1, 500_000_000), (3, 2, 2_000_000)],
)
def test_clock_conversion(tsresol: int, units: int, expected: int) -> None:
    assert _clock(tsresol, 0).to_ns(units) == expected


def test_clock_offset() -> None:
    assert _clock(9, 2).to_ns(7) == 2_000_000_007


def _damaged(tmp_path: Path, tail: bytes, **kwargs: int) -> tuple[list[object], CaptureInfo]:
    builder = PcapngBuilder()
    builder.packet(builder.interface(), T0, FRAME)
    return _read(tmp_path, builder.to_bytes() + tail, **kwargs)


@pytest.mark.parametrize(
    ("tail", "kind", "reason"),
    [
        (b"\x06\x00\x00", DamageKind.TRUNCATED, "block header is cut short"),
        (struct.pack("<II", 6, 8), DamageKind.CORRUPT, "invalid block length 8"),
        (struct.pack("<II", 6, 30), DamageKind.CORRUPT, "invalid block length 30"),
        (struct.pack("<II", 6, 64) + b"\x00" * 10, DamageKind.TRUNCATED, "block is cut short"),
        (struct.pack("<II", 6, 16) + b"\x00" * 4 + struct.pack("<I", 20), DamageKind.CORRUPT, "trailer length 20"),
        (struct.pack("<II", 6, 16) + b"\x00" * 4 + struct.pack("<I", 16), DamageKind.CORRUPT, "too short"),
        (_block(6, struct.pack("<IIIII", 5, 0, 0, 4, 4) + b"abcd"), DamageKind.CORRUPT, "undefined interface 5"),
        (_block(6, struct.pack("<IIIII", 0, 0, 0, 99, 4) + b"abcd"), DamageKind.CORRUPT, "captured length 99"),
        (_block(2, b"\x00" * 8), DamageKind.CORRUPT, "packet block is too short"),
        (_block(2, struct.pack("<HHIIII", 0, 0, 0, 0, 99, 4)), DamageKind.CORRUPT, "captured length 99"),
        (struct.pack("<III", 3, 12, 12), DamageKind.CORRUPT, "simple packet block is too short"),
        (_block(5, b"\x00" * 8), DamageKind.CORRUPT, "statistics block is too short"),
        (_block(1, b"\x00" * 4), DamageKind.CORRUPT, "interface description block is too short"),
        (
            _block(1, struct.pack("<HHI", 1, 0, 0) + struct.pack("<HH", 9, 1) + b"\x7f\x00\x00\x00"),
            DamageKind.CORRUPT,
            "10^-127",
        ),
        (
            _block(1, struct.pack("<HHI", 1, 0, 0) + struct.pack("<HH", 9, 1) + b"\xff\x00\x00\x00"),
            DamageKind.CORRUPT,
            "2^-127",
        ),
        (b"\x0a\x0d\x0d\x0a\x1c\x00\x00\x00\x4d", DamageKind.TRUNCATED, "section header is cut short"),
        (b"\x0a\x0d\x0d\x0a\x1c\x00\x00\x00ABCD", DamageKind.CORRUPT, "invalid byte-order magic"),
        (b"\x0a\x0d\x0d\x0a\x10\x00\x00\x00\x4d\x3c\x2b\x1a", DamageKind.CORRUPT, "section header block is too short"),
    ],
)
def test_damage_stops_reading_after_good_packets(tmp_path: Path, tail: bytes, kind: DamageKind, reason: str) -> None:
    packets, info = _damaged(tmp_path, tail)
    assert len(packets) == 1
    assert info.damage is not None
    assert info.damage.kind is kind
    assert reason in info.damage.reason
    assert info.damage.last_frame_no == 1


def test_block_above_limit(tmp_path: Path) -> None:
    packets, info = _damaged(tmp_path, _block(6, b"\x00" * 200), max_block_size=128)
    assert len(packets) == 1
    assert info.damage is not None
    assert "exceeds limit 128" in info.damage.reason


def test_block_before_section_header() -> None:
    info = CaptureInfo(format=CaptureFormat.PCAPNG, byte_order="little")
    reader = PcapngReader(io.BytesIO(_block(6, b"\x00" * 20)), info, 4096)
    assert list(reader) == []
    assert info.damage is not None
    assert info.damage.reason == "block before the first section header"


def test_pcap_reader_rejects_other_magic() -> None:
    info = CaptureInfo(format=CaptureFormat.PCAP, byte_order="little")
    with pytest.raises(CaptureError, match="not a pcap file"):
        list(read_pcap(io.BytesIO(b"\x00" * 24), info, 4096))
