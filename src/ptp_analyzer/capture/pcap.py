"""Classic libpcap reader: both byte orders, microsecond and nanosecond resolution."""

from __future__ import annotations

import struct
from collections.abc import Iterator
from typing import BinaryIO

from ptp_analyzer.capture.records import (
    CaptureDamage,
    CaptureError,
    CaptureFormat,
    CaptureInfo,
    DamageKind,
    Interface,
    RawPacket,
)
from ptp_analyzer.model.time import NS_PER_SECOND

MAGIC_MICROSECONDS = 0xA1B2C3D4
MAGIC_NANOSECONDS = 0xA1B23C4D
GLOBAL_HEADER_LENGTH = 24
RECORD_HEADER_LENGTH = 16
_LINKTYPE_MASK = 0x0FFFFFFF  # upper bits carry FCS-length information


def detect(magic: bytes) -> tuple[str, int] | None:
    """Return ``(struct byte-order prefix, units per second)`` for a pcap magic, else ``None``."""
    for prefix in ("<", ">"):
        (value,) = struct.unpack(prefix + "I", magic)
        if value == MAGIC_MICROSECONDS:
            return prefix, 1_000_000
        if value == MAGIC_NANOSECONDS:
            return prefix, NS_PER_SECOND
    return None


def read_pcap(stream: BinaryIO, info: CaptureInfo, max_block_size: int) -> Iterator[RawPacket]:
    """Yield every record; stop at damage, which is recorded in ``info.damage``."""
    header = stream.read(GLOBAL_HEADER_LENGTH)
    detected = detect(header[:4]) if len(header) >= 4 else None
    if detected is None:
        raise CaptureError("not a pcap file")
    if len(header) < GLOBAL_HEADER_LENGTH:
        raise CaptureError("pcap global header is truncated")
    prefix, units_per_second = detected
    _major, _minor, _zone, _sigfigs, snaplen, linktype_field = struct.unpack(prefix + "HHiIII", header[4:])
    linktype = linktype_field & _LINKTYPE_MASK
    multiplier = NS_PER_SECOND // units_per_second
    info.format = CaptureFormat.PCAP
    info.byte_order = "little" if prefix == "<" else "big"
    info.interfaces.append(Interface(0, 0, linktype, snaplen, float(multiplier)))
    record = struct.Struct(prefix + "IIII")
    offset = GLOBAL_HEADER_LENGTH
    frame_no = 0
    read = stream.read
    while True:
        raw = read(RECORD_HEADER_LENGTH)
        if not raw:
            return
        if len(raw) < RECORD_HEADER_LENGTH:
            info.damage = CaptureDamage(DamageKind.TRUNCATED, offset, "record header is cut short", frame_no)
            return
        seconds, fraction, captured, original = record.unpack(raw)
        if captured > max_block_size:
            info.damage = CaptureDamage(
                DamageKind.CORRUPT, offset, f"record length {captured} exceeds limit {max_block_size}", frame_no
            )
            return
        if fraction >= units_per_second:
            info.damage = CaptureDamage(
                DamageKind.CORRUPT, offset, f"timestamp fraction {fraction} out of range", frame_no
            )
            return
        data = read(captured)
        if len(data) < captured:
            info.damage = CaptureDamage(DamageKind.TRUNCATED, offset, "record data is cut short", frame_no)
            return
        frame_no += 1
        offset += RECORD_HEADER_LENGTH + captured
        yield RawPacket(frame_no, seconds * NS_PER_SECOND + fraction * multiplier, 0, linktype, data, original)
