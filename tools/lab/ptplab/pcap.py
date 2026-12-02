"""Minimal classic pcap reader/writer (stdlib only).

Reads µs and ns resolution in both byte orders; always writes nanosecond little-endian.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

MAGIC_US = 0xA1B2C3D4
MAGIC_NS = 0xA1B23C4D
LINKTYPE_ETHERNET = 1
_GLOBAL_HEADER_LEN = 24
_RECORD_HEADER_LEN = 16
_MAX_SNAPLEN = 262_144


class PcapError(Exception):
    """Raised for malformed or unsupported pcap input."""


@dataclass(frozen=True, slots=True)
class Packet:
    """One captured packet. ``ts_ns`` is the capture time in ns since the Unix epoch."""

    ts_ns: int
    data: bytes
    orig_len: int


@dataclass(frozen=True, slots=True)
class PcapFile:
    linktype: int
    packets: tuple[Packet, ...]


def _parse_global_header(header: bytes) -> tuple[str, int, int]:
    if len(header) < _GLOBAL_HEADER_LEN:
        raise PcapError("truncated pcap global header")
    for endian in ("<", ">"):
        (magic,) = struct.unpack(endian + "I", header[:4])
        if magic in (MAGIC_US, MAGIC_NS):
            divisor = 1000 if magic == MAGIC_US else 1
            _, _, _, _, snaplen, linktype = struct.unpack(endian + "HHiIII", header[4:24])
            if snaplen > _MAX_SNAPLEN * 4:
                raise PcapError(f"unreasonable snaplen {snaplen}")
            return endian, divisor, linktype
    raise PcapError("not a classic pcap file (pcapng is not supported by the lab tool)")


def iter_packets(path: Path) -> Iterator[tuple[int, Packet]]:
    """Yield ``(linktype, packet)`` for every record in ``path``."""
    with path.open("rb") as stream:
        endian, divisor, linktype = _parse_global_header(stream.read(_GLOBAL_HEADER_LEN))
        record_fmt = endian + "IIII"
        while True:
            header = stream.read(_RECORD_HEADER_LEN)
            if not header:
                return
            if len(header) < _RECORD_HEADER_LEN:
                raise PcapError("truncated pcap record header")
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(record_fmt, header)
            if incl_len > _MAX_SNAPLEN:
                raise PcapError(f"record length {incl_len} exceeds limit")
            data = stream.read(incl_len)
            if len(data) < incl_len:
                raise PcapError("truncated pcap record data")
            ts_ns = ts_sec * 1_000_000_000 + ts_frac * (1000 if divisor == 1000 else 1)
            yield linktype, Packet(ts_ns=ts_ns, data=data, orig_len=orig_len)


def read_pcap(path: Path) -> PcapFile:
    with path.open("rb") as stream:
        _, _, linktype = _parse_global_header(stream.read(_GLOBAL_HEADER_LEN))
    packets = tuple(packet for _, packet in iter_packets(path))
    return PcapFile(linktype=linktype, packets=packets)


def write_pcap(path: Path, packets: Iterable[Packet], linktype: int = LINKTYPE_ETHERNET) -> int:
    """Write packets as a nanosecond pcap. Returns the number of records written."""
    count = 0
    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHiIII", MAGIC_NS, 2, 4, 0, 0, _MAX_SNAPLEN, linktype))
        for packet in packets:
            if packet.ts_ns < 0:
                raise PcapError("negative timestamp")
            seconds, nanos = divmod(packet.ts_ns, 1_000_000_000)
            stream.write(struct.pack("<IIII", seconds, nanos, len(packet.data), packet.orig_len))
            stream.write(packet.data)
            count += 1
    return count
