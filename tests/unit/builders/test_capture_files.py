"""pcap/pcapng writers checked with a minimal independent block walker."""

import struct
from dataclasses import dataclass

import pytest

from tests.builders.capture_files import (
    BLOCK_EPB,
    BLOCK_IDB,
    BLOCK_ISB,
    BLOCK_SHB,
    BLOCK_SPB,
    PcapngBuilder,
    Record,
    TimestampResolution,
    pcap_bytes,
)


@dataclass
class Block:
    order: str
    type: int
    body: bytes


def walk(data: bytes) -> list[Block]:
    blocks, offset, order = [], 0, "<"
    while offset < len(data):
        if data[offset : offset + 4] == b"\x0a\x0d\x0d\x0a":
            order = "<" if data[offset + 8 : offset + 12] == b"\x4d\x3c\x2b\x1a" else ">"
        block_type, length = struct.unpack(order + "II", data[offset : offset + 8])
        assert length % 4 == 0
        assert length >= 12
        assert struct.unpack(order + "I", data[offset + length - 4 : offset + length])[0] == length
        blocks.append(Block(order, block_type, data[offset + 8 : offset + length - 4]))
        offset += length
    return blocks


def options(block: Block, start: int) -> dict[int, bytes]:
    found, offset = {}, start
    while offset < len(block.body):
        code, length = struct.unpack(block.order + "HH", block.body[offset : offset + 4])
        if code == 0:
            break
        found[code] = block.body[offset + 4 : offset + 4 + length]
        offset += 4 + length + (-length % 4)
    return found


def test_pcap_header_and_microsecond_truncation() -> None:
    data = pcap_bytes([Record(3_000_000_999, b"ab", orig_len=70)], nanosecond=False, byte_order=">", snaplen=1)
    assert data[:4] == bytes.fromhex("a1b2c3d4")
    seconds, micros, incl, orig = struct.unpack(">IIII", data[24:40])
    assert (seconds, micros, incl, orig) == (3, 0, 1, 70)
    assert data[40:] == b"a"
    assert pcap_bytes([])[:4] == bytes.fromhex("4d3cb2a1")
    with pytest.raises(ValueError, match="byte_order"):
        pcap_bytes([], byte_order="=")


@pytest.mark.parametrize(
    ("resolution", "ns", "units"),
    [
        (TimestampResolution(6), 1_234_567_891, 1_234_567),
        (TimestampResolution(9), 1_234_567_891, 1_234_567_891),
        (TimestampResolution(12), 5, 5_000),
        (TimestampResolution(30, base=2), 1_000_000_000, 1 << 30),
    ],
)
def test_timestamp_resolution_units(resolution: TimestampResolution, ns: int, units: int) -> None:
    assert resolution.to_units(ns) == units


def test_timestamp_resolution_encoding() -> None:
    assert TimestampResolution(9).encode() == 9
    assert TimestampResolution(30, base=2).encode() == 0x9E
    with pytest.raises(ValueError, match="base"):
        TimestampResolution(3, base=8).encode()


def test_pcapng_blocks_options_and_sections() -> None:
    builder = PcapngBuilder()
    ns_if = builder.interface(resolution=TimestampResolution(9), name="eth0")
    us_if = builder.interface(tsoffset_s=1_000, snaplen=4)
    builder.packet(ns_if, 2_000_000_000_123, b"abcde", comment="hi")
    builder.packet(us_if, 1_002_000_000_000, b"abcdef")
    builder.statistics(ns_if, 2_000_000_000_200, received=10, if_drop=2, os_drop=1)
    builder.section(">", comment="be")
    builder.interface()
    builder.simple_packet(b"xyz", orig_len=99)
    blocks = walk(builder.to_bytes())
    assert [b.type for b in blocks] == [
        BLOCK_SHB,
        BLOCK_IDB,
        BLOCK_IDB,
        BLOCK_EPB,
        BLOCK_EPB,
        BLOCK_ISB,
        BLOCK_SHB,
        BLOCK_IDB,
        BLOCK_SPB,
    ]
    idb_ns = blocks[1]
    assert options(idb_ns, 8) == {2: b"eth0", 9: b"\x09"}
    assert struct.unpack("<q", options(blocks[2], 8)[14])[0] == 1_000
    epb = blocks[3]
    iface, high, low, cap, orig = struct.unpack("<IIIII", epb.body[:20])
    assert (iface, (high << 32) | low, cap, orig) == (0, 2_000_000_000_123, 5, 5)
    assert options(epb, 20 + 8)[1] == b"hi"
    epb_us = blocks[4]
    iface, high, low, cap, orig = struct.unpack("<IIIII", epb_us.body[:20])
    assert (iface, (high << 32) | low, cap, orig) == (1, 2_000_000, 4, 6)
    isb = options(blocks[5], 12)
    assert {code: struct.unpack("<Q", value)[0] for code, value in isb.items()} == {4: 10, 5: 2, 7: 1}
    assert blocks[6].order == ">"
    assert struct.unpack(">I", blocks[8].body[:4])[0] == 99


def test_pcapng_misuse() -> None:
    builder = PcapngBuilder()
    with pytest.raises(ValueError, match="interface 0"):
        builder.simple_packet(b"x")
    with pytest.raises(ValueError, match="unknown interface"):
        builder.packet(3, 0, b"x")
    with pytest.raises(ValueError, match="byte_order"):
        builder.section("!")
    assert builder.raw(b"\x01\x02").to_bytes().endswith(b"\x01\x02")
