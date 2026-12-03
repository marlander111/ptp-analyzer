"""Capture layer: pcap/pcapng reading and decapsulation to PTP payloads (design §7.1)."""

from ptp_analyzer.capture.decap import PTP_UDP_PORTS, Frame, SkipReason, Transport, decapsulate
from ptp_analyzer.capture.reader import CaptureReader
from ptp_analyzer.capture.records import (
    DEFAULT_MAX_BLOCK_SIZE,
    CaptureDamage,
    CaptureError,
    CaptureFormat,
    CaptureInfo,
    DamageKind,
    Interface,
    InterfaceStatistics,
    LinkType,
    RawPacket,
    linktype_name,
)

__all__ = [
    "DEFAULT_MAX_BLOCK_SIZE",
    "PTP_UDP_PORTS",
    "CaptureDamage",
    "CaptureError",
    "CaptureFormat",
    "CaptureInfo",
    "CaptureReader",
    "DamageKind",
    "Frame",
    "Interface",
    "InterfaceStatistics",
    "LinkType",
    "RawPacket",
    "SkipReason",
    "Transport",
    "decapsulate",
    "linktype_name",
]
