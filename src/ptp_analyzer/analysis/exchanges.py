"""Shared timing rules for request/response exchanges (A7 Delay_Req/Delay_Resp, A8 Pdelay).

Requesters send at random intervals in (0, 2T] (IEEE 1588 9.5.11.2; linuxptp does the same), so the usual
±30 % rule does not apply. A pause longer than (2 + tolerance) x T is the first reliable sign of late
transmission, and the mean interval must stay within ±tolerance of T (checked on enough intervals only).
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from itertools import pairwise

from ptp_analyzer.analysis.evidence import interval_ns, median_step, usable_log
from ptp_analyzer.analysis.matching import Event
from ptp_analyzer.profiles.builtin import RateRange
from ptp_analyzer.streams.store import Stream

EARLY_TOLERANCE_NS = 1_000_000
"""A response captured up to 1 ms before its request still pairs (capture timestamp noise)."""
MIN_RESPONSE_WINDOW_NS = 1_000_000_000
WINDOW_INTERVALS = 4
"""Responses later than max(4 T, 1 s) are not paired; they count as missing plus orphaned."""
MIN_RATE_INTERVALS = 30
"""The mean of uniform random intervals needs this many samples before ±30 % becomes meaningful."""


class IntervalSource(StrEnum):
    GRANTED = "granted"
    DECLARED = "declared"
    PROFILE = "profile default"
    MEASURED = "measured"


@dataclass(frozen=True, slots=True)
class RequestInterval:
    nominal: int
    source: IntervalSource
    log_interval: int | None


def request_events(streams: Iterable[Stream]) -> list[Event]:
    """All messages of the given streams in capture order (tag = position in that order)."""
    raw = sorted(
        (stream.capture_ns[i], stream.frame_no[i], stream.sequence_id[i])
        for stream in streams
        for i in range(stream.count)
    )
    return [Event(capture, sequence, frame, index) for index, (capture, frame, sequence) in enumerate(raw)]


def request_interval(
    events: Sequence[Event], *, granted: int | None, declared: int | None, rate: RateRange | None
) -> RequestInterval | None:
    """Nominal request interval: granted by the responder, declared by the requester, profile default, median."""
    for raw, source in ((granted, IntervalSource.GRANTED), (declared, IntervalSource.DECLARED)):
        log = usable_log(raw)
        if log is not None:
            return RequestInterval(interval_ns(log), source, log)
    if rate is not None and rate.default is not None:
        return RequestInterval(interval_ns(rate.default), IntervalSource.PROFILE, rate.default)
    measured = median_step([event.capture_ns for event in events])
    return RequestInterval(measured, IntervalSource.MEASURED, None) if measured is not None else None


def response_window(nominal: int | None) -> int:
    return max(WINDOW_INTERVALS * nominal, MIN_RESPONSE_WINDOW_NS) if nominal else MIN_RESPONSE_WINDOW_NS


def long_pauses(events: Sequence[Event], limit: int) -> list[tuple[Event, Event]]:
    """Consecutive requests further apart than ``limit``."""
    return [(a, b) for a, b in pairwise(events) if b.capture_ns - a.capture_ns > limit]


def longest_pause(events: Sequence[Event]) -> int:
    return max((b.capture_ns - a.capture_ns for a, b in pairwise(events)), default=0)


def mean_interval(events: Sequence[Event]) -> float | None:
    """Mean interval over at least :data:`MIN_RATE_INTERVALS` intervals, else ``None``."""
    if len(events) <= MIN_RATE_INTERVALS:
        return None
    return (events[-1].capture_ns - events[0].capture_ns) / (len(events) - 1)
