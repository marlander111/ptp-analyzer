"""Decoded PTP message model. Timestamps are exact (seconds, nanoseconds); never floats."""

from __future__ import annotations

from dataclasses import dataclass

from ptp_analyzer.codec.enums import Flag, message_label
from ptp_analyzer.model.time import NS_PER_SECOND, fits_int64


@dataclass(frozen=True, slots=True)
class PortIdentity:
    """clockIdentity (8 octets) + portNumber."""

    clock_identity: bytes
    port_number: int

    def __str__(self) -> str:
        """linuxptp notation, e.g. ``001b19.fffe.000001-1``."""
        return f"{clock_identity_text(self.clock_identity)}-{self.port_number}"


def clock_identity_text(identity: bytes) -> str:
    """``001b19fffe000001`` → ``001b19.fffe.000001`` (linuxptp notation)."""
    text = identity.hex()
    return f"{text[:6]}.{text[6:10]}.{text[10:]}"


@dataclass(frozen=True, slots=True)
class PtpTimestamp:
    """48-bit seconds + 32-bit nanoseconds as transmitted; may be invalid (see :attr:`valid`)."""

    seconds: int
    nanoseconds: int

    @property
    def valid(self) -> bool:
        """nanoseconds < 10^9 and the total fits a signed 64-bit nanosecond count (until year 2262)."""
        return self.nanoseconds < NS_PER_SECOND and fits_int64(self.total_ns)

    @property
    def total_ns(self) -> int:
        return self.seconds * NS_PER_SECOND + self.nanoseconds


@dataclass(frozen=True, slots=True)
class Header:
    """Common 34-octet header (IEEE 1588-2019 §13.3)."""

    major_sdo_id: int
    message_type: int
    minor_version: int
    version: int
    message_length: int
    domain: int
    minor_sdo_id: int
    flags: int
    correction_scaled: int
    """correctionField: signed nanoseconds x 2¹⁶."""
    message_type_specific: int
    source: PortIdentity
    sequence_id: int
    control_field: int
    log_message_interval: int

    @property
    def label(self) -> str:
        return message_label(self.message_type)

    def has(self, flag: Flag) -> bool:
        return bool(self.flags & flag)


@dataclass(frozen=True, slots=True)
class OriginBody:
    """Sync, Delay_Req and Pdelay_Req: originTimestamp (t1/t3 estimate, often zero in two-step)."""

    origin: PtpTimestamp


@dataclass(frozen=True, slots=True)
class FollowUpBody:
    precise_origin: PtpTimestamp


@dataclass(frozen=True, slots=True)
class DelayRespBody:
    receive: PtpTimestamp
    requesting: PortIdentity


@dataclass(frozen=True, slots=True)
class PdelayRespBody:
    request_receipt: PtpTimestamp
    requesting: PortIdentity


@dataclass(frozen=True, slots=True)
class PdelayRespFollowUpBody:
    response_origin: PtpTimestamp
    requesting: PortIdentity


@dataclass(frozen=True, slots=True)
class AnnounceBody:
    origin: PtpTimestamp
    current_utc_offset: int
    priority1: int
    clock_class: int
    clock_accuracy: int
    offset_scaled_log_variance: int
    priority2: int
    grandmaster_identity: bytes
    steps_removed: int
    time_source: int


@dataclass(frozen=True, slots=True)
class SignalingBody:
    target: PortIdentity


@dataclass(frozen=True, slots=True)
class ManagementBody:
    target: PortIdentity
    starting_boundary_hops: int
    boundary_hops: int
    action: int


@dataclass(frozen=True, slots=True)
class ReservedBody:
    """Body of a reserved message type, kept as raw octets."""

    raw: bytes


type Body = (
    OriginBody
    | FollowUpBody
    | DelayRespBody
    | PdelayRespBody
    | PdelayRespFollowUpBody
    | AnnounceBody
    | SignalingBody
    | ManagementBody
    | ReservedBody
)


@dataclass(frozen=True, slots=True)
class Tlv:
    tlv_type: int
    value: bytes


@dataclass(frozen=True, slots=True)
class Message:
    """One decoded message. ``tlv_error`` describes trailing octets that do not form valid TLVs."""

    header: Header
    body: Body
    tlvs: tuple[Tlv, ...] = ()
    tlv_error: str | None = None
