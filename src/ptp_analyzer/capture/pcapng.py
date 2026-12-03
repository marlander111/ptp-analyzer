"""pcapng reader: SHB, IDB (if_tsresol, if_tsoffset), EPB, SPB, OPB, ISB; many sections and interfaces.

Blocks of other types (name resolution, decryption secrets, custom, ...) are skipped. Any framing
error stops reading and is recorded as damage; everything before it has been delivered.
"""

from __future__ import annotations

import struct
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import BinaryIO

from ptp_analyzer.capture.records import (
    CaptureDamage,
    CaptureFormat,
    CaptureInfo,
    DamageKind,
    Interface,
    InterfaceStatistics,
    RawPacket,
)
from ptp_analyzer.model.time import NS_PER_SECOND, fits_int64

BLOCK_SHB = 0x0A0D0D0A
BLOCK_IDB = 0x00000001
BLOCK_OPB = 0x00000002
BLOCK_SPB = 0x00000003
BLOCK_ISB = 0x00000005
BLOCK_EPB = 0x00000006
BYTE_ORDER_MAGIC = 0x1A2B3C4D
SHB_MAGIC_BYTES = struct.pack("<I", BLOCK_SHB)

_OPT_END = 0
_IF_NAME = 2
_IF_TSRESOL = 9
_IF_TSOFFSET = 14
_ISB_IFRECV = 4
_ISB_IFDROP = 5
_ISB_OSDROP = 7
_MIN_BLOCK = 12
_SHB_BODY = 16  # byte-order magic, version, section length
_MAX_DECIMAL_EXPONENT = 18
_MAX_BINARY_EXPONENT = 63


class _BodyError(Exception):
    """A block body is internally inconsistent."""


@dataclass(frozen=True, slots=True)
class _Clock:
    """Converts raw pcapng timestamp units of one interface to Unix nanoseconds, exactly."""

    multiply: int
    divide: int
    shift: int
    offset_ns: int

    def to_ns(self, units: int) -> int:
        return ((units * self.multiply) >> self.shift) // self.divide + self.offset_ns

    @property
    def resolution_ns(self) -> float:
        return self.multiply / self.divide / (1 << self.shift)


def _clock(tsresol: int, tsoffset_s: int) -> _Clock:
    exponent = tsresol & 0x7F
    offset = tsoffset_s * NS_PER_SECOND
    if tsresol & 0x80:
        if exponent > _MAX_BINARY_EXPONENT:
            raise _BodyError(f"if_tsresol 2^-{exponent} is not supported")
        return _Clock(NS_PER_SECOND, 1, exponent, offset)
    if exponent > _MAX_DECIMAL_EXPONENT:
        raise _BodyError(f"if_tsresol 10^-{exponent} is not supported")
    if exponent <= 9:
        return _Clock(10 ** (9 - exponent), 1, 0, offset)
    return _Clock(1, 10 ** (exponent - 9), 0, offset)


def _options(body: bytes, start: int, prefix: str) -> Iterator[tuple[int, bytes]]:
    """Yield ``(code, value)``; stops quietly at a malformed option (options are advisory)."""
    position = start
    end = len(body)
    while position + 4 <= end:
        code, length = struct.unpack_from(prefix + "HH", body, position)
        if code == _OPT_END:
            return
        position += 4
        if position + length > end:
            return
        yield code, body[position : position + length]
        position += length + (-length % 4)


@dataclass(slots=True)
class _Section:
    prefix: str
    first_interface: int
    clocks: list[_Clock]
    snaplens: list[int]
    linktypes: list[int]


class PcapngReader:
    """Iterates the packets of a pcapng stream positioned at the first SHB."""

    def __init__(self, stream: BinaryIO, info: CaptureInfo, max_block_size: int) -> None:
        self._stream = stream
        self._info = info
        self._max = max_block_size
        self._offset = 0
        self._frame_no = 0
        self._section: _Section | None = None
        self._orders: set[str] = set()
        self._handlers: dict[int, Callable[[_Section, bytes], RawPacket | None]] = {
            BLOCK_IDB: self._interface,
            BLOCK_EPB: self._enhanced,
            BLOCK_SPB: self._simple,
            BLOCK_OPB: self._obsolete,
            BLOCK_ISB: self._statistics,
        }
        info.format = CaptureFormat.PCAPNG
        info.sections = 0

    def _damage(self, kind: DamageKind, reason: str) -> None:
        self._info.damage = CaptureDamage(kind, self._offset, reason, self._frame_no)

    def __iter__(self) -> Iterator[RawPacket]:
        read = self._stream.read
        while True:
            head = read(8)
            if not head:
                break
            if len(head) < 8:
                self._damage(DamageKind.TRUNCATED, "block header is cut short")
                break
            block = self._read_block(head)
            if block is None:
                break
            block_type, body = block
            try:
                packet = self._dispatch(block_type, body)
            except _BodyError as error:
                self._damage(DamageKind.CORRUPT, str(error))
                break
            self._offset += len(body) + _MIN_BLOCK
            if packet is not None:
                yield packet
        self._info.byte_order = "mixed" if len(self._orders) > 1 else ("big" if ">" in self._orders else "little")

    def _section_prefix(self, head: bytes) -> tuple[str, bytes] | None:
        """Byte order for the block starting with ``head`` plus octets already consumed, or ``None`` on damage."""
        if head[:4] != SHB_MAGIC_BYTES:
            if self._section is None:
                self._damage(DamageKind.CORRUPT, "block before the first section header")
                return None
            return self._section.prefix, b""
        magic = self._stream.read(4)
        if len(magic) < 4:
            self._damage(DamageKind.TRUNCATED, "section header is cut short")
            return None
        for prefix in ("<", ">"):
            if struct.unpack(prefix + "I", magic)[0] == BYTE_ORDER_MAGIC:
                return prefix, magic
        self._damage(DamageKind.CORRUPT, "section header has an invalid byte-order magic")
        return None

    def _read_block(self, head: bytes) -> tuple[int, bytes] | None:
        located = self._section_prefix(head)
        if located is None:
            return None
        prefix, already = located
        block_type, total = struct.unpack(prefix + "II", head)
        problem = None
        if total < _MIN_BLOCK or total % 4:
            problem = f"invalid block length {total}"
        elif total > self._max:
            problem = f"block length {total} exceeds limit {self._max}"
        elif block_type == BLOCK_SHB and total < _MIN_BLOCK + _SHB_BODY:
            problem = "section header block is too short"
        if problem is not None:
            self._damage(DamageKind.CORRUPT, problem)
            return None
        wanted = total - 8 - len(already)
        rest = self._stream.read(wanted)
        if len(rest) < wanted:
            self._damage(DamageKind.TRUNCATED, "block is cut short")
            return None
        (trailer,) = struct.unpack(prefix + "I", rest[-4:])
        if trailer != total:
            self._damage(DamageKind.CORRUPT, f"block trailer length {trailer} differs from header {total}")
            return None
        if block_type == BLOCK_SHB:
            self._orders.add(prefix)
            self._section = _Section(prefix, len(self._info.interfaces), [], [], [])
            self._info.sections += 1
        return block_type, already + rest[:-4]

    def _dispatch(self, block_type: int, body: bytes) -> RawPacket | None:
        handler = self._handlers.get(block_type)
        if handler is None or self._section is None:
            return None
        return handler(self._section, body)

    # -- block handlers ------------------------------------------------------------------
    def _interface(self, section: _Section, body: bytes) -> None:
        if len(body) < 8:
            raise _BodyError("interface description block is too short")
        linktype, _reserved, snaplen = struct.unpack_from(section.prefix + "HHI", body)
        tsresol, tsoffset, name = 6, 0, None
        for code, value in _options(body, 8, section.prefix):
            if code == _IF_TSRESOL and len(value) == 1:
                tsresol = value[0]
            elif code == _IF_TSOFFSET and len(value) == 8:
                (tsoffset,) = struct.unpack(section.prefix + "q", value)
            elif code == _IF_NAME:
                name = value.decode("utf-8", "replace").rstrip("\x00")
        clock = _clock(tsresol, tsoffset)
        section.clocks.append(clock)
        section.snaplens.append(snaplen)
        section.linktypes.append(linktype)
        global_id = len(self._info.interfaces)
        self._info.interfaces.append(
            Interface(global_id, self._info.sections - 1, linktype, snaplen, clock.resolution_ns, name)
        )

    def _local(self, section: _Section, interface_id: int) -> int:
        if interface_id >= len(section.clocks):
            raise _BodyError(f"packet refers to undefined interface {interface_id}")
        return interface_id

    def _packet(self, section: _Section, local: int, units: int | None, data: bytes, original: int) -> RawPacket:
        self._frame_no += 1
        capture_ns = None if units is None else section.clocks[local].to_ns(units)
        if capture_ns is not None and not fits_int64(capture_ns):
            capture_ns = None  # absurd if_tsresol/if_tsoffset: counted as a frame without usable timestamp
        return RawPacket(
            self._frame_no, capture_ns, section.first_interface + local, section.linktypes[local], data, original
        )

    def _enhanced(self, section: _Section, body: bytes) -> RawPacket:
        if len(body) < 20:
            raise _BodyError("enhanced packet block is too short")
        interface_id, high, low, captured, original = struct.unpack_from(section.prefix + "IIIII", body)
        if 20 + captured > len(body):
            raise _BodyError(f"captured length {captured} exceeds the enhanced packet block")
        local = self._local(section, interface_id)
        return self._packet(section, local, (high << 32) | low, body[20 : 20 + captured], original)

    def _obsolete(self, section: _Section, body: bytes) -> RawPacket:
        if len(body) < 20:
            raise _BodyError("packet block is too short")
        interface_id, _drops, high, low, captured, original = struct.unpack_from(section.prefix + "HHIIII", body)
        if 20 + captured > len(body):
            raise _BodyError(f"captured length {captured} exceeds the packet block")
        local = self._local(section, interface_id)
        return self._packet(section, local, (high << 32) | low, body[20 : 20 + captured], original)

    def _simple(self, section: _Section, body: bytes) -> RawPacket:
        if len(body) < 4:
            raise _BodyError("simple packet block is too short")
        local = self._local(section, 0)
        (original,) = struct.unpack_from(section.prefix + "I", body)
        captured = min(original, len(body) - 4)
        if section.snaplens[local]:
            captured = min(captured, section.snaplens[local])
        return self._packet(section, local, None, body[4 : 4 + captured], original)

    def _statistics(self, section: _Section, body: bytes) -> None:
        if len(body) < 12:
            raise _BodyError("interface statistics block is too short")
        interface_id, high, low = struct.unpack_from(section.prefix + "III", body)
        local = self._local(section, interface_id)
        counters: dict[int, int] = {}
        for code, value in _options(body, 12, section.prefix):
            if code in (_ISB_IFRECV, _ISB_IFDROP, _ISB_OSDROP) and len(value) == 8:
                counters[code] = struct.unpack(section.prefix + "Q", value)[0]
        global_id = section.first_interface + local
        timestamp = section.clocks[local].to_ns((high << 32) | low)
        self._info.statistics[global_id] = InterfaceStatistics(
            global_id,
            timestamp if fits_int64(timestamp) else None,
            counters.get(_ISB_IFRECV),
            counters.get(_ISB_IFDROP),
            counters.get(_ISB_OSDROP),
        )
