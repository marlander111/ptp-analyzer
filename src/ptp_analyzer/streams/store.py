"""Streams: one sender port x message type (x unicast destination), stored column-wise (design §7.3)."""

from __future__ import annotations

import ipaddress
from array import array
from collections import Counter
from dataclasses import dataclass, field
from enum import StrEnum

from ptp_analyzer.capture.decap import Frame, Transport
from ptp_analyzer.codec.enums import LOG_INTERVAL_UNSPECIFIED, TWO_STEP_MASK, Flag, message_label
from ptp_analyzer.codec.messages import (
    AnnounceBody,
    Body,
    DelayRespBody,
    FollowUpBody,
    Message,
    OriginBody,
    PdelayRespBody,
    PdelayRespFollowUpBody,
    PortIdentity,
    PtpTimestamp,
)
from ptp_analyzer.model.time import NS_PER_SECOND, TimestampNs

NO_REQUESTER = -1
_ANNOUNCE_FLAGS = (
    Flag.LEAP_61
    | Flag.LEAP_59
    | Flag.CURRENT_UTC_OFFSET_VALID
    | Flag.PTP_TIMESCALE
    | Flag.TIME_TRACEABLE
    | Flag.FREQUENCY_TRACEABLE
    | Flag.SYNCHRONIZATION_UNCERTAIN
)


class AddressField(StrEnum):
    SRC_MAC = "source MAC"
    DST_MAC = "destination MAC"
    SRC_IP = "source IP"
    DST_IP = "destination IP"
    VLAN = "VLAN stack"


@dataclass(frozen=True, slots=True)
class StreamKey:
    """Identity of a stream. ``destination`` is set only for unicast messages (IP if UDP, else MAC):
    a grandmaster numbers unicast sequences per receiver, so each receiver is a separate stream."""

    domain: int
    major_sdo_id: int
    transport: Transport
    source: PortIdentity
    message_type: int
    destination: bytes | None = None

    @property
    def label(self) -> str:
        return message_label(self.message_type)

    def __str__(self) -> str:
        suffix = f" -> {format_address(self.destination)}" if self.destination is not None else ""
        return f"{self.source} {self.label} d{self.domain} {self.transport}{suffix}"


def format_address(raw: bytes) -> str:
    """MAC (6 octets), IPv4 (4) or IPv6 (16) in conventional notation."""
    if len(raw) == 6:
        return ":".join(f"{octet:02x}" for octet in raw)
    if len(raw) == 4:
        return ".".join(str(octet) for octet in raw)
    return str(ipaddress.IPv6Address(raw))


@dataclass(frozen=True, slots=True)
class AnnounceState:
    """Announce content that matters for change tracking (origin timestamp and sequence excluded)."""

    grandmaster_identity: bytes
    priority1: int
    priority2: int
    clock_class: int
    clock_accuracy: int
    offset_scaled_log_variance: int
    steps_removed: int
    time_source: int
    current_utc_offset: int
    flags: int


@dataclass(frozen=True, slots=True)
class AnnounceChange:
    frame_no: int
    capture_ns: TimestampNs
    state: AnnounceState


_TIMESTAMP_FIELDS: dict[type, str] = {
    OriginBody: "origin",
    FollowUpBody: "precise_origin",
    DelayRespBody: "receive",
    PdelayRespBody: "request_receipt",
    PdelayRespFollowUpBody: "response_origin",
    AnnounceBody: "origin",
}


def event_timestamp(body: Body) -> PtpTimestamp | None:
    """The body's timestamp (t1, t2, t3 or t4 depending on the type); ``None`` for bodies without one."""
    name = _TIMESTAMP_FIELDS.get(type(body))
    if name is None:
        return None
    value: PtpTimestamp = getattr(body, name)
    return value


@dataclass(slots=True)
class Stream:
    """Column store: one entry per message, all columns of equal length.

    ``timestamp_ns`` holds the body timestamp (t1 for Sync/Follow_Up, t4 for Delay_Resp, …; 0 when the
    message has none). ``requester`` indexes :attr:`StreamSet.ports` for responses, else ``NO_REQUESTER``.
    """

    key: StreamKey
    frame_no: array[int] = field(default_factory=lambda: array("Q"))
    capture_ns: array[int] = field(default_factory=lambda: array("q"))
    sequence_id: array[int] = field(default_factory=lambda: array("H"))
    correction_scaled: array[int] = field(default_factory=lambda: array("q"))
    log_interval: array[int] = field(default_factory=lambda: array("b"))
    flags: array[int] = field(default_factory=lambda: array("H"))
    timestamp_ns: array[int] = field(default_factory=lambda: array("q"))
    requester: array[int] = field(default_factory=lambda: array("i"))
    invalid_timestamp_frames: list[int] = field(default_factory=list)
    src_macs: set[bytes] = field(default_factory=set)
    dst_macs: set[bytes] = field(default_factory=set)
    src_ips: set[bytes] = field(default_factory=set)
    dst_ips: set[bytes] = field(default_factory=set)
    vlan_stacks: set[tuple[int, ...]] = field(default_factory=set)
    first_seen: dict[tuple[AddressField, bytes | tuple[int, ...]], int] = field(default_factory=dict)
    """Frame number of the first message with each source/destination address and VLAN stack (evidence)."""
    announce_changes: list[AnnounceChange] = field(default_factory=list)
    tlv_types: Counter[int] = field(default_factory=Counter)

    def append(self, frame: Frame, message: Message, requester: int) -> None:
        header = message.header
        self.frame_no.append(frame.frame_no)
        self.capture_ns.append(frame.capture_ns)
        self.sequence_id.append(header.sequence_id)
        self.correction_scaled.append(header.correction_scaled)
        self.log_interval.append(header.log_message_interval)
        self.flags.append(header.flags)
        self.requester.append(requester)
        stamp = event_timestamp(message.body)
        if stamp is None:
            self.timestamp_ns.append(0)
        elif stamp.valid:
            self.timestamp_ns.append(stamp.total_ns)
        else:
            self.timestamp_ns.append(0)
            self.invalid_timestamp_frames.append(frame.frame_no)
        frame_no = frame.frame_no
        if frame.src_mac is not None and frame.src_mac not in self.src_macs:
            self.src_macs.add(frame.src_mac)
            self.first_seen[(AddressField.SRC_MAC, frame.src_mac)] = frame_no
        if frame.dst_mac is not None and frame.dst_mac not in self.dst_macs:
            self.dst_macs.add(frame.dst_mac)
            self.first_seen[(AddressField.DST_MAC, frame.dst_mac)] = frame_no
        if frame.src_ip is not None and frame.src_ip not in self.src_ips:
            self.src_ips.add(frame.src_ip)
            self.first_seen[(AddressField.SRC_IP, frame.src_ip)] = frame_no
        if frame.dst_ip is not None and frame.dst_ip not in self.dst_ips:
            self.dst_ips.add(frame.dst_ip)
            self.first_seen[(AddressField.DST_IP, frame.dst_ip)] = frame_no
        if frame.vlan_ids not in self.vlan_stacks:
            self.vlan_stacks.add(frame.vlan_ids)
            self.first_seen[(AddressField.VLAN, frame.vlan_ids)] = frame_no
        for tlv in message.tlvs:
            self.tlv_types[tlv.tlv_type] += 1
        body = message.body
        if isinstance(body, AnnounceBody):
            state = AnnounceState(
                body.grandmaster_identity,
                body.priority1,
                body.priority2,
                body.clock_class,
                body.clock_accuracy,
                body.offset_scaled_log_variance,
                body.steps_removed,
                body.time_source,
                body.current_utc_offset,
                header.flags & _ANNOUNCE_FLAGS,
            )
            if not self.announce_changes or self.announce_changes[-1].state != state:
                self.announce_changes.append(AnnounceChange(frame.frame_no, frame.capture_ns, state))

    # -- derived values ---------------------------------------------------------------------
    @property
    def count(self) -> int:
        return len(self.frame_no)

    @property
    def first_ns(self) -> TimestampNs:
        return min(self.capture_ns)

    @property
    def last_ns(self) -> TimestampNs:
        return max(self.capture_ns)

    def measured_rate(self) -> float | None:
        """Messages per second over the stream's own span; ``None`` with fewer than two messages."""
        if self.count < 2:
            return None
        span = self.last_ns - self.first_ns
        return None if span <= 0 else (self.count - 1) * NS_PER_SECOND / span

    def dominant_log_interval(self) -> int | None:
        """Most frequent ``logMessageInterval`` other than 0x7F (unspecified); ``None`` if none."""
        values = Counter(value for value in self.log_interval if value != LOG_INTERVAL_UNSPECIFIED)
        return values.most_common(1)[0][0] if values else None

    def requester_counts(self) -> Counter[int]:
        return Counter(index for index in self.requester if index != NO_REQUESTER)

    def two_step_share(self) -> float:
        if not self.count:
            return 0.0
        return sum(1 for value in self.flags if value & TWO_STEP_MASK) / self.count
