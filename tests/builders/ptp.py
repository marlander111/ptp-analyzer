"""Test encoder for PTPv2/2.1 messages (IEEE 1588-2019), written from the specification.

Deliberately permissive: it can produce invalid values (reserved enums, ns ≥ 10⁹, wrong
lengths) so that decoder robustness can be tested.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import IntEnum

HEADER_LENGTH = 34
NS_PER_SECOND = 1_000_000_000
LOG_INTERVAL_UNSPECIFIED = 0x7F


class MessageType(IntEnum):
    SYNC = 0x0
    DELAY_REQ = 0x1
    PDELAY_REQ = 0x2
    PDELAY_RESP = 0x3
    FOLLOW_UP = 0x8
    DELAY_RESP = 0x9
    PDELAY_RESP_FOLLOW_UP = 0xA
    ANNOUNCE = 0xB
    SIGNALING = 0xC
    MANAGEMENT = 0xD


EVENT_MESSAGES = frozenset({MessageType.SYNC, MessageType.DELAY_REQ, MessageType.PDELAY_REQ, MessageType.PDELAY_RESP})

_CONTROL_FIELD = {
    MessageType.SYNC: 0,
    MessageType.DELAY_REQ: 1,
    MessageType.FOLLOW_UP: 2,
    MessageType.DELAY_RESP: 3,
    MessageType.MANAGEMENT: 4,
}


class Flag:
    """flagField bits as a 16-bit big-endian value (octet 0 in the high byte)."""

    ALTERNATE_MASTER = 0x0100
    TWO_STEP = 0x0200
    UNICAST = 0x0400
    PROFILE_SPECIFIC_1 = 0x2000
    PROFILE_SPECIFIC_2 = 0x4000
    LEAP_61 = 0x0001
    LEAP_59 = 0x0002
    CURRENT_UTC_OFFSET_VALID = 0x0004
    PTP_TIMESCALE = 0x0008
    TIME_TRACEABLE = 0x0010
    FREQUENCY_TRACEABLE = 0x0020
    SYNCHRONIZATION_UNCERTAIN = 0x0040


class TlvType(IntEnum):
    MANAGEMENT = 0x0001
    MANAGEMENT_ERROR_STATUS = 0x0002
    ORGANIZATION_EXTENSION = 0x0003
    REQUEST_UNICAST_TRANSMISSION = 0x0004
    GRANT_UNICAST_TRANSMISSION = 0x0005
    CANCEL_UNICAST_TRANSMISSION = 0x0006
    ACKNOWLEDGE_CANCEL_UNICAST_TRANSMISSION = 0x0007
    PATH_TRACE = 0x0008


@dataclass(frozen=True, slots=True)
class PortIdentity:
    clock_identity: bytes
    port_number: int = 1

    def __post_init__(self) -> None:
        if len(self.clock_identity) != 8:
            raise ValueError("clockIdentity is 8 octets")
        if not 0 <= self.port_number <= 0xFFFF:
            raise ValueError("portNumber is 16 bits")

    @classmethod
    def from_mac(cls, mac: str, port_number: int = 1) -> PortIdentity:
        """EUI-48 → EUI-64 (insert FF:FE), as most implementations derive clockIdentity."""
        raw = bytes.fromhex(mac.replace(":", "").replace("-", ""))
        if len(raw) != 6:
            raise ValueError(f"not a MAC address: {mac!r}")
        return cls(raw[:3] + b"\xff\xfe" + raw[3:], port_number)

    def encode(self) -> bytes:
        return self.clock_identity + struct.pack(">H", self.port_number)

    def text(self) -> str:
        """Same notation as linuxptp: ``aabbcc.fffe.ddeeff-1``."""
        hexid = self.clock_identity.hex()
        return f"{hexid[:6]}.{hexid[6:10]}.{hexid[10:]}-{self.port_number}"


@dataclass(frozen=True, slots=True)
class Header:
    message_type: MessageType | int
    source: PortIdentity
    sequence_id: int = 0
    domain: int = 0
    flags: int = 0
    correction_scaled: int = 0
    log_message_interval: int = 0
    major_sdo_id: int = 0
    minor_sdo_id: int = 0
    version: int = 2
    minor_version: int = 0
    message_type_specific: int = 0
    control_field: int | None = None


def timestamp(ns: int, *, nanoseconds_override: int | None = None) -> bytes:
    """10-octet PTP Timestamp: 48-bit seconds + 32-bit nanoseconds.

    ``nanoseconds_override`` writes an arbitrary (possibly invalid, ≥ 10⁹) nanoseconds field.
    """
    seconds, nanos = divmod(ns, NS_PER_SECOND)
    if nanoseconds_override is not None:
        nanos = nanoseconds_override
    if not 0 <= seconds < 1 << 48:
        raise ValueError("seconds out of 48-bit range")
    return seconds.to_bytes(6, "big") + struct.pack(">I", nanos)


def correction_scaled(ns: float) -> int:
    """correctionField value (ns * 2^16) for a correction in nanoseconds."""
    return round(ns * 65536)


def encode(header: Header, body: bytes, *, message_length: int | None = None) -> bytes:
    """Serialise a message. ``message_length`` overrides the computed length (for malformed tests)."""
    length = HEADER_LENGTH + len(body) if message_length is None else message_length
    message_type = int(header.message_type)
    control = header.control_field
    if control is None:
        control = _CONTROL_FIELD.get(MessageType(message_type), 5) if message_type in MessageType else 5
    raw = struct.pack(
        ">BBHBBHqI10sHBb",
        ((header.major_sdo_id & 0xF) << 4) | (message_type & 0xF),
        ((header.minor_version & 0xF) << 4) | (header.version & 0xF),
        length,
        header.domain,
        header.minor_sdo_id,
        header.flags,
        header.correction_scaled,
        header.message_type_specific,
        header.source.encode(),
        header.sequence_id & 0xFFFF,
        control,
        header.log_message_interval,
    )
    return raw + body


def tlv(tlv_type: int, value: bytes) -> bytes:
    return struct.pack(">HH", tlv_type, len(value)) + value


# -- bodies ---------------------------------------------------------------------------
def sync_body(origin_ns: int = 0) -> bytes:
    return timestamp(origin_ns)


def delay_req_body(origin_ns: int = 0) -> bytes:
    return timestamp(origin_ns)


def follow_up_body(precise_origin_ns: int, tlvs: bytes = b"", *, nanoseconds_override: int | None = None) -> bytes:
    return timestamp(precise_origin_ns, nanoseconds_override=nanoseconds_override) + tlvs


def delay_resp_body(receive_ns: int, requesting: PortIdentity) -> bytes:
    return timestamp(receive_ns) + requesting.encode()


def pdelay_req_body(origin_ns: int = 0) -> bytes:
    return timestamp(origin_ns) + bytes(10)


def pdelay_resp_body(request_receipt_ns: int, requesting: PortIdentity) -> bytes:
    return timestamp(request_receipt_ns) + requesting.encode()


def pdelay_resp_follow_up_body(response_origin_ns: int, requesting: PortIdentity) -> bytes:
    return timestamp(response_origin_ns) + requesting.encode()


@dataclass(frozen=True, slots=True)
class AnnounceFields:
    grandmaster_identity: bytes
    utc_offset: int = 37
    priority1: int = 128
    clock_class: int = 6
    clock_accuracy: int = 0x21
    offset_scaled_log_variance: int = 0x4E5D
    priority2: int = 128
    steps_removed: int = 0
    time_source: int = 0x20
    origin_ns: int = 0


def announce_body(fields: AnnounceFields, tlvs: bytes = b"") -> bytes:
    return (
        timestamp(fields.origin_ns)
        + struct.pack(
            ">hBBBBHB8sHB",
            fields.utc_offset,
            0,
            fields.priority1,
            fields.clock_class,
            fields.clock_accuracy,
            fields.offset_scaled_log_variance,
            fields.priority2,
            fields.grandmaster_identity,
            fields.steps_removed,
            fields.time_source,
        )
        + tlvs
    )


def signaling_body(target: PortIdentity, tlvs: bytes) -> bytes:
    return target.encode() + tlvs


def request_unicast_tlv(message_type: MessageType, log_inter_message_period: int, duration_s: int) -> bytes:
    value = struct.pack(">BbI", (int(message_type) & 0xF) << 4, log_inter_message_period, duration_s)
    return tlv(TlvType.REQUEST_UNICAST_TRANSMISSION, value)


def grant_unicast_tlv(message_type: MessageType, log_inter_message_period: int, duration_s: int) -> bytes:
    value = struct.pack(">BbIBB", (int(message_type) & 0xF) << 4, log_inter_message_period, duration_s, 0, 1)
    return tlv(TlvType.GRANT_UNICAST_TRANSMISSION, value)


@dataclass(frozen=True, slots=True)
class ManagementFields:
    target: PortIdentity
    action: int = 0  # GET
    management_id: int = 0x2000  # DEFAULT_DATA_SET
    data: bytes = b""
    starting_boundary_hops: int = 1
    boundary_hops: int = 1


def management_body(fields: ManagementFields) -> bytes:
    management_tlv = tlv(TlvType.MANAGEMENT, struct.pack(">H", fields.management_id) + fields.data)
    return (
        fields.target.encode()
        + struct.pack(">BBBB", fields.starting_boundary_hops, fields.boundary_hops, fields.action & 0xF, 0)
        + management_tlv
    )


@dataclass(frozen=True, slots=True)
class Message:
    """Convenience bundle used by the stream synthesizer."""

    header: Header
    body: bytes
    message_length: int | None = None
    extra: bytes = field(default=b"")

    def encode(self) -> bytes:
        return encode(self.header, self.body, message_length=self.message_length) + self.extra
