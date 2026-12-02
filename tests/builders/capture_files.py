"""pcap and pcapng writers for tests (both byte orders, µs/ns, SHB/IDB/EPB/SPB/ISB, multiple sections)."""

from __future__ import annotations

import struct
from collections.abc import Iterable
from dataclasses import dataclass, field

NS_PER_SECOND = 1_000_000_000
PCAP_MAGIC_US = 0xA1B2C3D4
PCAP_MAGIC_NS = 0xA1B23C4D

BLOCK_SHB = 0x0A0D0D0A
BLOCK_IDB = 0x00000001
BLOCK_SPB = 0x00000003
BLOCK_ISB = 0x00000005
BLOCK_EPB = 0x00000006
BYTE_ORDER_MAGIC = 0x1A2B3C4D

OPT_END = 0
OPT_COMMENT = 1
IF_NAME = 2
IF_TSRESOL = 9
IF_TSOFFSET = 14
ISB_STARTTIME = 2
ISB_ENDTIME = 3
ISB_IFRECV = 4
ISB_IFDROP = 5
ISB_OSDROP = 7


@dataclass(frozen=True, slots=True)
class Record:
    ts_ns: int
    data: bytes
    orig_len: int | None = None

    @property
    def original_length(self) -> int:
        return len(self.data) if self.orig_len is None else self.orig_len


def pcap_bytes(
    records: Iterable[Record],
    *,
    linktype: int = 1,
    nanosecond: bool = True,
    byte_order: str = "<",
    snaplen: int = 262_144,
) -> bytes:
    """Classic pcap. Microsecond files truncate timestamps toward zero (like libpcap)."""
    if byte_order not in ("<", ">"):
        raise ValueError("byte_order must be '<' or '>'")
    magic = PCAP_MAGIC_NS if nanosecond else PCAP_MAGIC_US
    out = bytearray(struct.pack(byte_order + "IHHiIII", magic, 2, 4, 0, 0, snaplen, linktype))
    for record in records:
        seconds, nanos = divmod(record.ts_ns, NS_PER_SECOND)
        fraction = nanos if nanosecond else nanos // 1000
        data = record.data[:snaplen]
        out += struct.pack(byte_order + "IIII", seconds, fraction, len(data), record.original_length)
        out += data
    return bytes(out)


def _pad4(data: bytes) -> bytes:
    return data + bytes(-len(data) % 4)


@dataclass(frozen=True, slots=True)
class TimestampResolution:
    """if_tsresol: ``base`` 10 or 2, units of base^-exponent seconds."""

    exponent: int = 6
    base: int = 10

    def encode(self) -> int:
        if self.base == 10:
            return self.exponent & 0x7F
        if self.base == 2:
            return 0x80 | (self.exponent & 0x7F)
        raise ValueError("base must be 10 or 2")

    def to_units(self, ns: int) -> int:
        if self.base == 10:
            if self.exponent >= 9:
                multiplier: int = 10 ** (self.exponent - 9)
                return ns * multiplier
            divisor: int = 10 ** (9 - self.exponent)
            return ns // divisor
        return (ns << self.exponent) // NS_PER_SECOND


@dataclass
class _Interface:
    linktype: int
    snaplen: int
    resolution: TimestampResolution
    tsoffset_s: int


@dataclass
class PcapngBuilder:
    """Accumulates pcapng blocks. ``section()`` starts a new SHB (and resets interface ids)."""

    _blocks: bytearray = field(default_factory=bytearray)
    _interfaces: list[_Interface] = field(default_factory=list)
    _order: str = "<"

    def __post_init__(self) -> None:
        self.section("<")

    def _option(self, code: int, value: bytes) -> bytes:
        return struct.pack(self._order + "HH", code, len(value)) + _pad4(value)

    def _options(self, options: list[tuple[int, bytes]]) -> bytes:
        if not options:
            return b""
        return b"".join(self._option(code, value) for code, value in options) + struct.pack(
            self._order + "HH", OPT_END, 0
        )

    def _block(self, block_type: int, body: bytes) -> None:
        total = 12 + len(body)
        self._blocks += (
            struct.pack(self._order + "II", block_type, total) + body + struct.pack(self._order + "I", total)
        )

    def raw(self, data: bytes) -> PcapngBuilder:
        """Append arbitrary bytes (malformed-input tests)."""
        self._blocks += data
        return self

    def section(self, byte_order: str = "<", *, comment: str | None = None) -> PcapngBuilder:
        if byte_order not in ("<", ">"):
            raise ValueError("byte_order must be '<' or '>'")
        self._order = byte_order
        self._interfaces = []
        options = [(OPT_COMMENT, comment.encode())] if comment else []
        body = struct.pack(self._order + "IHHq", BYTE_ORDER_MAGIC, 1, 0, -1) + self._options(options)
        self._block(BLOCK_SHB, body)
        return self

    def interface(
        self,
        linktype: int = 1,
        *,
        resolution: TimestampResolution | None = None,
        tsoffset_s: int = 0,
        snaplen: int = 0,
        name: str | None = None,
    ) -> int:
        """Add an IDB and return its interface id within the current section."""
        resolution = resolution or TimestampResolution()
        options: list[tuple[int, bytes]] = []
        if name:
            options.append((IF_NAME, name.encode()))
        if resolution != TimestampResolution():
            options.append((IF_TSRESOL, bytes([resolution.encode()])))
        if tsoffset_s:
            options.append((IF_TSOFFSET, struct.pack(self._order + "q", tsoffset_s)))
        body = struct.pack(self._order + "HHI", linktype, 0, snaplen) + self._options(options)
        self._block(BLOCK_IDB, body)
        self._interfaces.append(_Interface(linktype, snaplen, resolution, tsoffset_s))
        return len(self._interfaces) - 1

    def _timestamp(self, interface_id: int, ts_ns: int) -> tuple[int, int]:
        iface = self._interfaces[interface_id]
        units = iface.resolution.to_units(ts_ns - iface.tsoffset_s * NS_PER_SECOND)
        return units >> 32, units & 0xFFFFFFFF

    def packet(
        self,
        interface_id: int,
        ts_ns: int,
        data: bytes,
        *,
        orig_len: int | None = None,
        comment: str | None = None,
    ) -> PcapngBuilder:
        """Enhanced Packet Block."""
        if not 0 <= interface_id < len(self._interfaces):
            raise ValueError(f"unknown interface {interface_id}")
        high, low = self._timestamp(interface_id, ts_ns)
        snaplen = self._interfaces[interface_id].snaplen
        captured = data[:snaplen] if snaplen else data
        options = [(OPT_COMMENT, comment.encode())] if comment else []
        body = (
            struct.pack(
                self._order + "IIIII",
                interface_id,
                high,
                low,
                len(captured),
                len(data) if orig_len is None else orig_len,
            )
            + _pad4(captured)
            + self._options(options)
        )
        self._block(BLOCK_EPB, body)
        return self

    def simple_packet(self, data: bytes, *, orig_len: int | None = None) -> PcapngBuilder:
        """Simple Packet Block (always interface 0, no timestamp)."""
        if not self._interfaces:
            raise ValueError("SPB requires interface 0")
        body = struct.pack(self._order + "I", len(data) if orig_len is None else orig_len) + _pad4(data)
        self._block(BLOCK_SPB, body)
        return self

    def statistics(
        self,
        interface_id: int,
        ts_ns: int,
        *,
        received: int | None = None,
        if_drop: int | None = None,
        os_drop: int | None = None,
    ) -> PcapngBuilder:
        """Interface Statistics Block."""
        high, low = self._timestamp(interface_id, ts_ns)
        options: list[tuple[int, bytes]] = []
        for code, value in ((ISB_IFRECV, received), (ISB_IFDROP, if_drop), (ISB_OSDROP, os_drop)):
            if value is not None:
                options.append((code, struct.pack(self._order + "Q", value)))
        body = struct.pack(self._order + "III", interface_id, high, low) + self._options(options)
        self._block(BLOCK_ISB, body)
        return self

    def to_bytes(self) -> bytes:
        return bytes(self._blocks)
