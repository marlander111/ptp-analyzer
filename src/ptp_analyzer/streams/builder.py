"""Collects every frame of a capture: decoded messages into streams, everything else into accounting."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from ptp_analyzer.capture.decap import Frame, SkipReason
from ptp_analyzer.codec.decoder import DecodeErrorReason
from ptp_analyzer.codec.enums import UNICAST_MASK, message_type
from ptp_analyzer.codec.messages import (
    DelayRespBody,
    Message,
    PdelayRespBody,
    PdelayRespFollowUpBody,
    PortIdentity,
)
from ptp_analyzer.model.time import TimestampNs
from ptp_analyzer.streams.store import NO_REQUESTER, Stream, StreamKey

SAMPLE_LIMIT = 20
"""Frame numbers kept as evidence per accounting bucket."""


@dataclass(slots=True)
class FrameSample:
    """A counter with the first :data:`SAMPLE_LIMIT` frame numbers as evidence."""

    count: int = 0
    frames: list[int] = field(default_factory=list)

    def add(self, frame_no: int) -> None:
        self.count += 1
        if len(self.frames) < SAMPLE_LIMIT:
            self.frames.append(frame_no)


@dataclass(slots=True)
class FrameAccounting:
    """Where every packet of the file went; ``packets == ptp_messages + skipped + decode errors``."""

    packets: int = 0
    ptp_messages: int = 0
    skipped: dict[SkipReason, FrameSample] = field(default_factory=dict)
    decode_errors: dict[DecodeErrorReason, FrameSample] = field(default_factory=dict)
    tlv_errors: FrameSample = field(default_factory=FrameSample)
    reserved_types: dict[int, FrameSample] = field(default_factory=dict)
    first_ns: TimestampNs | None = None
    last_ns: TimestampNs | None = None
    non_monotonic: FrameSample = field(default_factory=FrameSample)

    @property
    def not_analysed(self) -> int:
        return sum(item.count for item in self.skipped.values()) + sum(
            item.count for item in self.decode_errors.values()
        )


@dataclass(slots=True)
class StreamSet:
    """Result of reading a capture: streams by key, the port table for requesters, accounting."""

    streams: dict[StreamKey, Stream]
    ports: list[PortIdentity]
    accounting: FrameAccounting
    message_counts: Counter[int]

    def by_type(self, value: int) -> list[Stream]:
        return [stream for stream in self.streams.values() if stream.key.message_type == value]


_RESPONSE_BODIES = (DelayRespBody, PdelayRespBody, PdelayRespFollowUpBody)


class StreamBuilder:
    """Feed every packet outcome in file order, then call :meth:`finish` once."""

    def __init__(self) -> None:
        self._streams: dict[tuple[object, ...], Stream] = {}
        self._ports: list[PortIdentity] = []
        self._port_index: dict[PortIdentity, int] = {}
        self._accounting = FrameAccounting()
        self._counts: Counter[int] = Counter()
        self._last_capture: TimestampNs | None = None

    def _timestamp(self, frame_no: int, capture_ns: TimestampNs | None) -> None:
        if capture_ns is None:
            return
        accounting = self._accounting
        if accounting.first_ns is None or capture_ns < accounting.first_ns:
            accounting.first_ns = capture_ns
        if accounting.last_ns is None or capture_ns > accounting.last_ns:
            accounting.last_ns = capture_ns
        if self._last_capture is not None and capture_ns < self._last_capture:
            accounting.non_monotonic.add(frame_no)
        self._last_capture = capture_ns

    def skip(self, frame_no: int, capture_ns: TimestampNs | None, reason: SkipReason) -> None:
        self._accounting.packets += 1
        self._timestamp(frame_no, capture_ns)
        self._accounting.skipped.setdefault(reason, FrameSample()).add(frame_no)

    def decode_error(self, frame: Frame, reason: DecodeErrorReason) -> None:
        self._accounting.packets += 1
        self._timestamp(frame.frame_no, frame.capture_ns)
        self._accounting.decode_errors.setdefault(reason, FrameSample()).add(frame.frame_no)

    def _port(self, port: PortIdentity) -> int:
        index = self._port_index.get(port)
        if index is None:
            index = len(self._ports)
            self._ports.append(port)
            self._port_index[port] = index
        return index

    def add(self, frame: Frame, message: Message) -> None:
        accounting = self._accounting
        accounting.packets += 1
        accounting.ptp_messages += 1
        self._timestamp(frame.frame_no, frame.capture_ns)
        header = message.header
        self._counts[header.message_type] += 1
        if message.tlv_error is not None:
            accounting.tlv_errors.add(frame.frame_no)
        if message_type(header.message_type) is None:
            accounting.reserved_types.setdefault(header.message_type, FrameSample()).add(frame.frame_no)
        destination = None
        if header.flags & UNICAST_MASK:
            destination = frame.dst_ip if frame.dst_ip is not None else frame.dst_mac
        raw_key = (
            header.domain,
            header.major_sdo_id,
            frame.transport,
            header.source,
            header.message_type,
            destination,
        )
        stream = self._streams.get(raw_key)
        if stream is None:
            stream = Stream(
                StreamKey(
                    header.domain, header.major_sdo_id, frame.transport, header.source, header.message_type, destination
                )
            )
            self._streams[raw_key] = stream
        body = message.body
        requester = self._port(body.requesting) if isinstance(body, _RESPONSE_BODIES) else NO_REQUESTER
        stream.append(frame, message, requester)

    def finish(self) -> StreamSet:
        streams = {stream.key: stream for stream in self._streams.values()}
        return StreamSet(streams, self._ports, self._accounting, self._counts)
