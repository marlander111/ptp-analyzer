"""PTPv2/2.1 decoder written from IEEE 1588-2019. Raises only :class:`DecodeError`."""

from __future__ import annotations

import struct
from collections.abc import Callable
from enum import StrEnum

from ptp_analyzer.codec.enums import MessageType
from ptp_analyzer.codec.messages import (
    AnnounceBody,
    Body,
    DelayRespBody,
    FollowUpBody,
    Header,
    ManagementBody,
    Message,
    OriginBody,
    PdelayRespBody,
    PdelayRespFollowUpBody,
    PortIdentity,
    PtpTimestamp,
    ReservedBody,
    SignalingBody,
    Tlv,
)

HEADER_LENGTH = 34
SUPPORTED_VERSION = 2
_HEADER = struct.Struct(">BBHBBHqI8sHHBb")
_TIMESTAMP = struct.Struct(">HII")
_PORT = struct.Struct(">8sH")
_ANNOUNCE_TAIL = struct.Struct(">hxBBBHB8sHB")
_TLV_HEADER = struct.Struct(">HH")
_MANAGEMENT_TAIL = struct.Struct(">BBBx")


class DecodeErrorReason(StrEnum):
    TRUNCATED = "truncated"
    """Fewer octets than ``messageLength`` (snaplen) or than a header."""
    BAD_LENGTH = "bad_length"
    """``messageLength`` too small for the message type."""
    UNSUPPORTED_VERSION = "unsupported_version"
    """``versionPTP`` ≠ 2 (PTPv1 or garbage)."""

    @property
    def description(self) -> str:
        return _REASON_DESCRIPTIONS[self]


_REASON_DESCRIPTIONS = {
    DecodeErrorReason.TRUNCATED: "PTP message cut short",
    DecodeErrorReason.BAD_LENGTH: "messageLength too small for the message type",
    DecodeErrorReason.UNSUPPORTED_VERSION: "not PTPv2 (versionPTP != 2)",
}


class DecodeError(Exception):
    """A payload that cannot be decoded as a PTPv2 message."""

    def __init__(self, reason: DecodeErrorReason, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


def _timestamp(data: bytes, offset: int) -> PtpTimestamp:
    high, low, nanoseconds = _TIMESTAMP.unpack_from(data, offset)
    return PtpTimestamp((high << 32) | low, nanoseconds)


def _port(data: bytes, offset: int) -> PortIdentity:
    identity, number = _PORT.unpack_from(data, offset)
    return PortIdentity(identity, number)


def _origin(data: bytes) -> OriginBody:
    return OriginBody(_timestamp(data, HEADER_LENGTH))


def _follow_up(data: bytes) -> FollowUpBody:
    return FollowUpBody(_timestamp(data, HEADER_LENGTH))


def _delay_resp(data: bytes) -> DelayRespBody:
    return DelayRespBody(_timestamp(data, HEADER_LENGTH), _port(data, HEADER_LENGTH + 10))


def _pdelay_resp(data: bytes) -> PdelayRespBody:
    return PdelayRespBody(_timestamp(data, HEADER_LENGTH), _port(data, HEADER_LENGTH + 10))


def _pdelay_resp_follow_up(data: bytes) -> PdelayRespFollowUpBody:
    return PdelayRespFollowUpBody(_timestamp(data, HEADER_LENGTH), _port(data, HEADER_LENGTH + 10))


def _announce(data: bytes) -> AnnounceBody:
    utc, priority1, clock_class, accuracy, variance, priority2, gm, steps, source = _ANNOUNCE_TAIL.unpack_from(
        data, HEADER_LENGTH + 10
    )
    return AnnounceBody(
        _timestamp(data, HEADER_LENGTH), utc, priority1, clock_class, accuracy, variance, priority2, gm, steps, source
    )


def _signaling(data: bytes) -> SignalingBody:
    return SignalingBody(_port(data, HEADER_LENGTH))


def _management(data: bytes) -> ManagementBody:
    starting, hops, action = _MANAGEMENT_TAIL.unpack_from(data, HEADER_LENGTH + 10)
    return ManagementBody(_port(data, HEADER_LENGTH), starting, hops, action & 0x0F)


_BODIES: dict[int, tuple[int, Callable[[bytes], Body]]] = {
    MessageType.SYNC: (10, _origin),
    MessageType.DELAY_REQ: (10, _origin),
    MessageType.PDELAY_REQ: (20, _origin),
    MessageType.PDELAY_RESP: (20, _pdelay_resp),
    MessageType.FOLLOW_UP: (10, _follow_up),
    MessageType.DELAY_RESP: (20, _delay_resp),
    MessageType.PDELAY_RESP_FOLLOW_UP: (20, _pdelay_resp_follow_up),
    MessageType.ANNOUNCE: (30, _announce),
    MessageType.SIGNALING: (10, _signaling),
    MessageType.MANAGEMENT: (14, _management),
}


def body_length(message_type: int) -> int | None:
    """Fixed body length (octets after the header, before TLVs); ``None`` for reserved types."""
    entry = _BODIES.get(message_type)
    return entry[0] if entry is not None else None


def _tlvs(data: bytes, start: int, end: int) -> tuple[tuple[Tlv, ...], str | None]:
    tlvs: list[Tlv] = []
    position = start
    while end - position >= _TLV_HEADER.size:
        tlv_type, length = _TLV_HEADER.unpack_from(data, position)
        position += _TLV_HEADER.size
        if position + length > end:
            return tuple(tlvs), f"TLV 0x{tlv_type:04X} declares {length} octets, {end - position} remain"
        tlvs.append(Tlv(tlv_type, data[position : position + length]))
        position += length
    if position != end:
        return tuple(tlvs), f"{end - position} trailing octet(s) after the last TLV"
    return tuple(tlvs), None


def decode(payload: bytes) -> Message:
    """Decode one PTP message. Octets beyond ``messageLength`` (Ethernet padding, FCS) are ignored."""
    size = len(payload)
    if size < 2:
        raise DecodeError(DecodeErrorReason.TRUNCATED, f"only {size} octet(s)")
    version = payload[1] & 0x0F
    if version != SUPPORTED_VERSION:
        raise DecodeError(DecodeErrorReason.UNSUPPORTED_VERSION, f"versionPTP {version}")
    if size < HEADER_LENGTH:
        raise DecodeError(DecodeErrorReason.TRUNCATED, f"header needs {HEADER_LENGTH} octets, {size} present")
    (
        type_byte,
        version_byte,
        length,
        domain,
        minor_sdo,
        flags,
        correction,
        type_specific,
        clock_identity,
        port_number,
        sequence_id,
        control,
        log_interval,
    ) = _HEADER.unpack_from(payload)
    message_type = type_byte & 0x0F
    entry = _BODIES.get(message_type)
    required = HEADER_LENGTH + (entry[0] if entry is not None else 0)
    if length < required:
        raise DecodeError(DecodeErrorReason.BAD_LENGTH, f"messageLength {length} < {required}")
    if size < length:
        raise DecodeError(DecodeErrorReason.TRUNCATED, f"messageLength {length}, {size} octets present")
    header = Header(
        type_byte >> 4,
        message_type,
        version_byte >> 4,
        version,
        length,
        domain,
        minor_sdo,
        flags,
        correction,
        type_specific,
        PortIdentity(clock_identity, port_number),
        sequence_id,
        control,
        log_interval,
    )
    if entry is None:
        return Message(header, ReservedBody(payload[HEADER_LENGTH:length]))
    if length == required:
        return Message(header, entry[1](payload))
    tlvs, error = _tlvs(payload, required, length)
    return Message(header, entry[1](payload), tlvs, error)
