"""A11 capture_quality: what the capture itself allows to conclude (design §7.5).

Judges the file, not port sessions: timestamp resolution, timestamps that run backwards, periods without any
PTP frame, drops reported by the capture tool (pcapng interface statistics), and the Sync interval jitter (the
steadiest Sync stream, sender and receiver jitter together), a yardstick for the timing results.
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import ClassVar

from ptp_analyzer.analysis.base import AnalysisContext, AnalyzerResult
from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.evidence import make_finding, median, median_step, plural, sequence_step
from ptp_analyzer.analysis.robust import mad
from ptp_analyzer.analysis.subjects import CAPTURE_SUBJECT, point_event
from ptp_analyzer.codec.enums import MessageType
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.model.series import PointEvent
from ptp_analyzer.model.time import NS_PER_SECOND, format_duration
from ptp_analyzer.streams.store import Stream

COARSE_RESOLUTION_NS = 1_000.0
SILENCE_MIN_NS = NS_PER_SECOND
SILENCE_INTERVALS = 3
"""Silence: no PTP frame at all for longer than max(1 s, 3 Sync intervals)."""
MIN_JITTER_INTERVALS = 30


class CaptureQualityAnalyzer:
    name: ClassVar[str] = "capture_quality"
    title: ClassVar[str] = "Capture quality (resolution, time order, silence, drops)"

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        streams = [stream for stream in context.streams.streams.values() if stream.count]
        findings: list[Finding] = []
        events: list[PointEvent] = []
        parts: list[str] = []
        resolutions = sorted({item.resolution_ns for item in context.capture.interfaces})
        coarse = [value for value in resolutions if value >= COARSE_RESOLUTION_NS]
        if resolutions:
            parts.append("resolution " + ", ".join(format_duration(round(value)) for value in resolutions))
        if coarse:
            findings.append(
                make_finding(
                    FindingCode.CAPTURE_RESOLUTION_COARSE,
                    self.name,
                    f"capture timestamps have {format_duration(round(max(coarse)))} resolution: timing below that "
                    "cannot be resolved (tcpdump --time-stamp-precision=nano gives ns)",
                )
            )
        scan = _scan(streams, _silence_limit(streams))
        parts.append(self._order(scan, findings))
        parts.append(self._silence(scan, findings, events))
        parts.append(self._drops(context, findings))
        floor = _jitter_floor(streams)
        if floor is not None:
            parts.append(f"Sync interval jitter {format_duration(floor)} (MAD)")
        return AnalyzerResult(tuple(findings), (), (), tuple(events), "; ".join(part for part in parts if part))

    def _order(self, scan: TimeScan, findings: list[Finding]) -> str:
        backwards = scan.backwards
        if not backwards:
            return "time order OK"
        worst = max(step for _, step in backwards)
        findings.append(
            make_finding(
                FindingCode.CAPTURE_NON_MONOTONIC,
                self.name,
                f"{plural(len(backwards), 'PTP frame')} with a timestamp earlier than the previous frame (largest "
                f"{format_duration(worst)} back); usual for software timestamps of sent vs received frames",
                frames=[frame for frame, _ in backwards],
                count=len(backwards),
                largest_ns=worst,
            )
        )
        return f"{plural(len(backwards), 'timestamp')} out of order (max {format_duration(worst)})"

    def _silence(self, scan: TimeScan, findings: list[Finding], events: list[PointEvent]) -> str:
        if scan.limit is None:
            return ""
        silences = scan.silences
        if not silences:
            return "no silence"
        longest = max(end - start for start, end, _ in silences)
        for start, end, frame in silences:
            events.append(
                point_event(
                    FindingCode.CAPTURE_SILENCE,
                    CAPTURE_SUBJECT,
                    end,
                    frame,
                    nominal_ns=scan.limit,
                    value=end - start,
                    start_ns=start,
                )
            )
        findings.append(
            make_finding(
                FindingCode.CAPTURE_SILENCE,
                self.name,
                f"{plural(len(silences), 'period')} without any PTP frame longer than {format_duration(scan.limit)} "
                f"(longest {format_duration(longest)}): capture stopped, host stalled or all senders silent",
                frames=[frame for _, _, frame in silences],
                start=silences[0][0],
                end=silences[-1][1],
                count=len(silences),
                longest_ns=longest,
            )
        )
        return f"{plural(len(silences), 'silence')} (longest {format_duration(longest)})"

    def _drops(self, context: AnalysisContext, findings: list[Finding]) -> str:
        statistics = list(context.capture.statistics.values())
        if not statistics:
            return ""
        dropped = [
            (item.interface_id, (item.if_drop or 0) + (item.os_drop or 0))
            for item in statistics
            if (item.if_drop or 0) + (item.os_drop or 0) > 0
        ]
        if not dropped:
            return "no drops reported"
        total = sum(count for _, count in dropped)
        findings.append(
            make_finding(
                FindingCode.CAPTURE_DROPS,
                self.name,
                f"the capture tool reports {plural(total, 'dropped packet')} on "
                + ", ".join(f"interface {interface}" for interface, _ in dropped)
                + ": missing messages may be capture losses, not network losses",
                count=total,
            )
        )
        return f"{plural(total, 'drop')} reported"


@dataclass(slots=True)
class TimeScan:
    """One pass over every PTP frame in file order."""

    limit: int | None
    """Silence threshold; ``None`` when no Sync or Announce stream sets the expected heartbeat."""
    backwards: list[tuple[int, int]] = field(default_factory=list)
    """(frame, how far back) for each frame earlier than the frame before it."""
    silences: list[tuple[int, int, int]] = field(default_factory=list)
    """(last time before, first time after, first frame after) of each silence."""


def _silence_limit(streams: list[Stream]) -> int | None:
    heartbeat = [
        step
        for stream in streams
        if stream.key.message_type in (MessageType.SYNC, MessageType.ANNOUNCE)
        for step in [median_step(stream.capture_ns)]
        if step is not None
    ]
    return max(SILENCE_MIN_NS, SILENCE_INTERVALS * max(heartbeat)) if heartbeat else None


def _scan(streams: list[Stream], limit: int | None) -> TimeScan:
    """Streams merged by frame number, without materialising all frames: time order and silences."""
    scan = TimeScan(limit)
    merged = heapq.merge(*(zip(stream.frame_no, stream.capture_ns, strict=True) for stream in streams))
    previous: int | None = None
    latest: int | None = None
    for frame, capture in merged:
        if previous is not None and capture < previous:
            scan.backwards.append((frame, previous - capture))
        if latest is not None and limit is not None and capture - latest > limit:
            scan.silences.append((latest, capture, frame))
        previous = capture
        latest = capture if latest is None else max(latest, capture)
    return scan


def _jitter_floor(streams: list[Stream]) -> int | None:
    """Smallest MAD of consecutive Sync capture intervals over the Sync streams with enough intervals."""
    floors = []
    for stream in streams:
        if stream.key.message_type != MessageType.SYNC:
            continue
        intervals = [
            stream.capture_ns[i] - stream.capture_ns[i - 1]
            for i in range(1, stream.count)
            if sequence_step(stream.sequence_id[i - 1], stream.sequence_id[i]) == 1
        ]
        if len(intervals) >= MIN_JITTER_INTERVALS:
            floors.append(mad(intervals, median(intervals)))
    return min(floors) if floors else None
