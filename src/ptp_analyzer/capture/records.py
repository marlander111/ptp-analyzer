"""Capture-file level data: raw packet records, interfaces, statistics and damage (design §7.1)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum, StrEnum

from ptp_analyzer.model.time import TimestampNs

DEFAULT_MAX_BLOCK_SIZE = 256 * 1024
"""Largest pcap record / pcapng block accepted (bytes); larger values are treated as corruption."""


class CaptureFormat(StrEnum):
    PCAP = "pcap"
    PCAPNG = "pcapng"


class LinkType(IntEnum):
    """LINKTYPE_* values understood by the decapsulator."""

    ETHERNET = 1
    LINUX_SLL = 113
    LINUX_SLL2 = 276


_LINKTYPE_NAMES: dict[int, str] = {
    LinkType.ETHERNET: "Ethernet",
    LinkType.LINUX_SLL: "Linux cooked v1",
    LinkType.LINUX_SLL2: "Linux cooked v2",
}


def linktype_name(value: int) -> str:
    """``1`` → ``"Ethernet"``; unsupported values → ``"linktype 127"``."""
    return _LINKTYPE_NAMES.get(value, f"linktype {value}")


class CaptureError(Exception):
    """The input cannot be read as a capture at all (missing, empty, unknown format). Exit code 2."""


class DamageKind(StrEnum):
    TRUNCATED = "truncated"
    """The file ends in the middle of a record or block."""
    CORRUPT = "corrupt"
    """A length or structure field is invalid; reading stopped there."""


@dataclass(frozen=True, slots=True)
class CaptureDamage:
    """Where and why reading stopped early. Every packet before ``offset`` was delivered."""

    kind: DamageKind
    offset: int
    reason: str
    last_frame_no: int


@dataclass(frozen=True, slots=True)
class Interface:
    """One capture interface (pcap: the single implicit interface; pcapng: one IDB)."""

    interface_id: int
    section: int
    linktype: int
    snaplen: int
    resolution_ns: float
    """Timestamp unit in nanoseconds (1000.0 for µs, 1.0 for ns, ≈0.93 for 2^-30 s)."""
    name: str | None = None


@dataclass(frozen=True, slots=True)
class InterfaceStatistics:
    """pcapng ISB counters (latest block per interface wins); ``None`` = not reported."""

    interface_id: int
    timestamp_ns: TimestampNs | None
    received: int | None
    if_drop: int | None
    os_drop: int | None


@dataclass(frozen=True, slots=True)
class RawPacket:
    """One packet record. ``frame_no`` follows Wireshark numbering (1-based, every packet in the file).

    ``capture_ns`` is ``None`` for pcapng Simple Packet Blocks, which carry no timestamp.
    ``interface_id`` is global across pcapng sections (index into ``CaptureInfo.interfaces``).
    """

    frame_no: int
    capture_ns: TimestampNs | None
    interface_id: int
    linktype: int
    data: bytes
    original_length: int


@dataclass(slots=True)
class CaptureInfo:
    """File-level facts collected while reading; complete once iteration has finished."""

    format: CaptureFormat
    byte_order: str
    """``"little"``, ``"big"`` or ``"mixed"`` (pcapng sections with different byte orders)."""
    interfaces: list[Interface] = field(default_factory=list)
    sections: int = 1
    statistics: dict[int, InterfaceStatistics] = field(default_factory=dict)
    damage: CaptureDamage | None = None
    packets: int = 0
    file_size: int = 0
