"""Pairing of requests and responses (Sync↔Follow_Up, Delay_Req↔Delay_Resp, Pdelay) by sequenceId and time."""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass

from ptp_analyzer.codec.enums import MessageType
from ptp_analyzer.streams.builder import StreamSet
from ptp_analyzer.streams.store import Stream, StreamKey


@dataclass(frozen=True, slots=True)
class Event:
    """One message as seen in the capture. ``tag`` is the caller's reference (e.g. the sender's index)."""

    capture_ns: int
    sequence_id: int
    frame_no: int
    tag: int = 0


@dataclass(frozen=True, slots=True)
class Matching:
    matched: tuple[tuple[Event, tuple[Event, ...]], ...]
    """Requests with every response found in their window, in request time order."""
    unanswered: tuple[Event, ...]
    orphans: tuple[Event, ...]
    """Responses that belong to no request, in time order."""


def _ordered(events: Iterable[Event]) -> list[Event]:
    return sorted(events, key=lambda event: (event.capture_ns, event.frame_no))


def match_by_sequence(
    requests: Iterable[Event], responses: Iterable[Event], *, before_ns: int, after_ns: int
) -> Matching:
    """Assign each response to the request with the same sequenceId captured within
    ``[request - before_ns, request + after_ns]``.

    Linear in the number of messages: responses are queued per sequenceId and consumed in time order, so a
    sequenceId reused after wrapping (65536 messages later) never matches an old response.
    """
    queues: dict[int, deque[Event]] = {}
    for response in _ordered(responses):
        queues.setdefault(response.sequence_id, deque()).append(response)
    matched: list[tuple[Event, tuple[Event, ...]]] = []
    unanswered: list[Event] = []
    orphans: list[Event] = []
    for request in _ordered(requests):
        queue = queues.get(request.sequence_id)
        found: list[Event] = []
        if queue:
            while queue and queue[0].capture_ns < request.capture_ns - before_ns:
                orphans.append(queue.popleft())
            while queue and queue[0].capture_ns <= request.capture_ns + after_ns:
                found.append(queue.popleft())
        if found:
            matched.append((request, tuple(found)))
        else:
            unanswered.append(request)
    for queue in queues.values():
        orphans.extend(queue)
    return Matching(tuple(matched), tuple(unanswered), tuple(_ordered(orphans)))


def partner_stream(streams: StreamSet, stream: Stream, message_type: MessageType) -> Stream | None:
    """The stream of ``message_type`` from the same sender to the same destination (e.g. Sync → Follow_Up)."""
    key = stream.key
    return streams.streams.get(
        StreamKey(key.domain, key.major_sdo_id, key.transport, key.source, message_type, key.destination)
    )
