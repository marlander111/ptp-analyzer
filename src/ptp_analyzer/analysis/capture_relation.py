"""A9 capture_relation (L3): how far PTP times sit from the capture clock, per direction (design §7.5).

Forward: Δ_fwd = capture(Sync) - (t1 + correction), with t1 and the Follow_Up correction from Follow_Up for
two-step Sync. Reverse: Δ_rev = (t4 - correction(Delay_Resp)) - capture(Delay_Req), per slave port. Both mix the
path delay, the reception or transmission latency at the capture point and the offset and drift of the capture
clock against the PTP timescale. The offset and drift form a slow trend, removed with a robust line
(Theil-Sen) fitted per segment; the residuals measure how the delay varies and feed episode detection.

A persistent level change (a step) splits the trend. A step that appears at the same moment in both directions
with opposite signs moved the capture clock (e.g. phc2sys or NTP stepping the system clock); any other step
changed the path (route, link or transparent clock).
"""

from __future__ import annotations

import heapq
from array import array
from collections import deque
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import ClassVar

from ptp_analyzer.analysis.base import AnalysisContext, AnalyzerResult
from ptp_analyzer.analysis.checks import CheckResult
from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.evidence import make_finding, median, median_step, percentile
from ptp_analyzer.analysis.exchanges import EARLY_TOLERANCE_NS, response_window
from ptp_analyzer.analysis.matching import partner_stream
from ptp_analyzer.analysis.robust import Step, StepRule, local_line, mad, piecewise_residuals, theil_sen
from ptp_analyzer.analysis.subjects import port_subject, stream_subject
from ptp_analyzer.codec.enums import TWO_STEP_MASK, MessageType
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.model.series import Metric, MetricSeries, Subject
from ptp_analyzer.model.time import NS_PER_SECOND, format_duration
from ptp_analyzer.streams.sessions import PortActivity, PortKey, Role
from ptp_analyzer.streams.store import Stream

CORRECTION_SCALE = 1 << 16
MIN_SAMPLES = 30
"""Fewer paired messages give no trend and no residuals (the check is N/A)."""
FOLLOW_UP_WINDOW_NS = 2 * NS_PER_SECOND
TREND_CHUNK_NS = 600 * NS_PER_SECOND
"""Trend lines are fitted on pieces of at most 10 minutes, so slow clock wander does not accumulate."""
STEPS = StepRule(floor_ns=5_000)
"""A delay level change must exceed max(8 x MAD, 5 µs) and hold for 30 s and 64 samples on both sides."""
CLOCK_STEP_MATCH = 0.25
"""Forward and reverse steps are one capture clock step when their sizes cancel within 25 %."""
CLOCK_STEP_WINDOW_NS = NS_PER_SECOND
TIMESCALE_TOLERANCE_NS = 10_000_000
"""Offsets within 10 ms of 0 or of -currentUtcOffset classify the capture clock (path delay is far smaller)."""
PPM = 1_000_000


class Direction(StrEnum):
    FORWARD = "forward"
    REVERSE = "reverse"


@dataclass(slots=True)
class Relation:
    """One raw relation series (columns in time order) and what the trend analysis found in it."""

    direction: Direction
    port: PortKey
    subject: Subject
    nominal: int
    times: array[int]
    raw: array[int]
    frames: array[int]
    residuals: array[int] = field(default_factory=lambda: array("q"))
    steps: list[Step] = field(default_factory=list)
    drift_ppm: float = 0.0
    offset_ns: int = 0
    noise_ns: int = 0
    clock_steps: set[int] = field(default_factory=set)
    """Indices into ``steps`` explained by a capture clock step."""

    @property
    def count(self) -> int:
        return len(self.raw)

    def p99(self) -> int:
        return percentile(sorted(abs(value) for value in self.residuals), 0.99)


class CaptureRelationAnalyzer:
    name: ClassVar[str] = "capture_relation"
    title: ClassVar[str] = "PTP times against capture times (forward and reverse delay variation)"

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        collected = _collect(context)
        for relation in collected.relations:
            _detrend(relation)
        clock_findings = list(self._clock_steps(collected.relations))
        findings: list[Finding] = [*clock_findings]
        checks: list[CheckResult] = []
        utc_offsets = _utc_offsets(context)
        for port in context.topology.ports:
            relations = [relation for relation in collected.relations if relation.port == port.key]
            too_few = collected.too_few.get(port.key, [])
            no_t1 = collected.missing_t1.get(port.key, [])
            if not relations and not too_few and not no_t1:
                continue
            own: list[Finding] = []
            for relation in relations:
                own.extend(self._path_steps(relation))
                if relation.direction is Direction.FORWARD:
                    own.append(self._clock_info(relation, utc_offsets.get(port.key.domain)))
            own.extend(self._missing_t1(no_t1))
            related = [
                finding for finding in clock_findings if any(_touched(relation, finding) for relation in relations)
            ]
            findings.extend(own)
            checks.append(self._check(port, relations, too_few, [*related, *own]))
        series = tuple(
            MetricSeries(
                Metric.DELTA_FWD if relation.direction is Direction.FORWARD else Metric.DELTA_REV,
                relation.subject,
                relation.nominal,
                relation.times,
                relation.residuals,
                relation.frames,
            )
            for relation in collected.relations
        )
        return AnalyzerResult(tuple(findings), tuple(checks), series)

    def _check(
        self, port: PortActivity, relations: list[Relation], too_few: list[str], findings: list[Finding]
    ) -> CheckResult:
        parts = [_relation_summary(relation) for relation in relations]
        if not parts:
            reason = "; ".join(too_few) if too_few else "no t1 for any Sync (Follow_Up missing)"
            if findings:
                return CheckResult(self.name, port.key, reason, tuple(findings))
            return CheckResult(self.name, port.key, "", (), f"too few samples ({reason})" if too_few else reason)
        return CheckResult(self.name, port.key, "; ".join(parts), tuple(findings))

    def _clock_steps(self, relations: list[Relation]) -> Iterator[Finding]:
        """Pair forward and reverse steps of opposite sign at the same moment: the capture clock moved."""
        forward = [
            (relation, index)
            for relation in relations
            if relation.direction is Direction.FORWARD
            for index in range(len(relation.steps))
        ]
        reverse = [
            (relation, index)
            for relation in relations
            if relation.direction is Direction.REVERSE
            for index in range(len(relation.steps))
        ]
        for f_relation, f_index in forward:
            f_step = f_relation.steps[f_index]
            f_time = f_relation.times[f_step.index]
            matches = [
                (r_relation, r_index)
                for r_relation, r_index in reverse
                if abs(r_relation.times[r_relation.steps[r_index].index] - f_time) <= CLOCK_STEP_WINDOW_NS
                and abs(f_step.size + r_relation.steps[r_index].size) <= CLOCK_STEP_MATCH * abs(f_step.size)
            ]
            if not matches or f_index in f_relation.clock_steps:
                continue
            f_relation.clock_steps.add(f_index)
            for r_relation, r_index in matches:
                r_relation.clock_steps.add(r_index)
            involved = [(f_relation, f_index), *matches]
            frames = sorted(relation.frames[relation.steps[index].index] for relation, index in involved)
            yield make_finding(
                FindingCode.RELATION_CAPTURE_CLOCK_STEP,
                self.name,
                f"capture clock stepped by {format_duration(f_step.size)}: forward delay "
                f"{_signed(f_step.size)} and reverse delay {_signed(matches[0][0].steps[matches[0][1]].size)} at the "
                "same moment (system clock stepped, e.g. by phc2sys or NTP)",
                frames=frames,
                start=f_time,
                end=f_time,
                stream_id=f_relation.subject.stream_id,
                step_ns=f_step.size,
                series=[relation.subject.label for relation, _ in involved],
            )

    def _path_steps(self, relation: Relation) -> Iterator[Finding]:
        for index, step in enumerate(relation.steps):
            if index in relation.clock_steps:
                continue
            when = relation.times[step.index]
            yield make_finding(
                FindingCode.RELATION_PATH_STEP,
                self.name,
                f"{relation.subject.label}: {relation.direction.value} delay changed {_signed(step.size)} and "
                "stayed (route, link or transparent clock change)",
                frames=[relation.frames[step.index]],
                start=when,
                end=when,
                stream_id=relation.subject.stream_id,
                step_ns=step.size,
                before_ns=step.before,
                after_ns=step.after,
            )

    def _clock_info(self, relation: Relation, utc_offset: int | None) -> Finding:
        relation_text = _timescale(relation.offset_ns, utc_offset)
        return make_finding(
            FindingCode.RELATION_CAPTURE_CLOCK,
            self.name,
            f"{relation.subject.label}: capture clock {relation_text}, drift {relation.drift_ppm:+.3f} ppm against "
            f"the PTP time (median capture - t1 {format_duration(relation.offset_ns)})",
            frames=[relation.frames[0]],
            start=relation.times[0],
            end=relation.times[-1],
            stream_id=relation.subject.stream_id,
            offset_ns=relation.offset_ns,
            drift_ppm=round(relation.drift_ppm, 6),
        )

    def _missing_t1(self, streams: list[Stream]) -> Iterator[Finding]:
        for stream in streams:
            yield make_finding(
                FindingCode.RELATION_NO_T1,
                self.name,
                f"{stream_subject(stream.key).label}: two-step Sync without Follow_Up, no t1 to compare with the "
                "capture time",
                frames=[stream.frame_no[0]],
                start=stream.first_ns,
                end=stream.last_ns,
                stream_id=str(stream.key),
            )


@dataclass(slots=True)
class Collected:
    relations: list[Relation] = field(default_factory=list)
    missing_t1: dict[PortKey, list[Stream]] = field(default_factory=dict)
    """Two-step Sync streams without any Follow_Up stream, per port."""
    too_few: dict[PortKey, list[str]] = field(default_factory=dict)
    """Why a port's relations were too short to analyse."""


def _collect(context: AnalysisContext) -> Collected:
    collected = Collected()
    for port in context.topology.ports:
        candidates: list[Relation | None] = []
        for sync in port.stream(MessageType.SYNC):
            relation = _forward(context, port, sync)
            if relation is None:
                collected.missing_t1.setdefault(port.key, []).append(sync)
            candidates.append(relation)
        if Role.SLAVE in port.roles:
            candidates.append(_reverse(context, port))
        for relation in candidates:
            if relation is None:
                continue
            if relation.count >= MIN_SAMPLES:
                collected.relations.append(relation)
            else:
                what = "Sync with t1" if relation.direction is Direction.FORWARD else "answered Delay_Req"
                collected.too_few.setdefault(port.key, []).append(f"{relation.count} {what}")
    return collected


@dataclass(frozen=True, slots=True)
class Timeline:
    """Messages of one kind in time order: capture time and sequenceId per message."""

    times: Sequence[int]
    sequences: Sequence[int]


def _pairs(leads: Timeline, follows: Timeline, *, before: int, after: int) -> Iterator[tuple[int, int]]:
    """(lead index, follower index) for followers with the same sequenceId captured at most ``before`` earlier
    and ``after`` later than their lead; one pass in time order, earliest waiting lead first."""
    waiting: dict[int, deque[int]] = {}
    lead = 0
    for index, time in enumerate(follows.times):
        while lead < len(leads.times) and leads.times[lead] <= time + before:
            waiting.setdefault(leads.sequences[lead], deque()).append(lead)
            lead += 1
        queue = waiting.get(follows.sequences[index])
        while queue and time - leads.times[queue[0]] > after:
            queue.popleft()
        if queue:
            yield queue.popleft(), index


def _forward(context: AnalysisContext, port: PortActivity, sync: Stream) -> Relation | None:
    """Δ_fwd per Sync; ``None`` when two-step Sync have no Follow_Up stream at all."""
    two_step = any(value & TWO_STEP_MASK for value in sync.flags)
    follow = partner_stream(context.streams, sync, MessageType.FOLLOW_UP) if two_step else None
    if two_step and follow is None:
        return None
    t1 = array(
        "q",
        (0 if flags & TWO_STEP_MASK else origin for flags, origin in zip(sync.flags, sync.timestamp_ns, strict=True)),
    )
    correction = array("q", sync.correction_scaled)
    if follow is not None:
        pairs = _pairs(
            Timeline(sync.capture_ns, sync.sequence_id),
            Timeline(follow.capture_ns, follow.sequence_id),
            before=EARLY_TOLERANCE_NS,
            after=FOLLOW_UP_WINDOW_NS,
        )
        for index, partner in pairs:
            if sync.flags[index] & TWO_STEP_MASK:
                t1[index] = follow.timestamp_ns[partner]
                correction[index] += follow.correction_scaled[partner]
    kept = [i for i in range(sync.count) if t1[i]]
    nominal = median_step(sync.capture_ns) or NS_PER_SECOND
    series = MetricSeries.build(
        Metric.DELTA_FWD,
        stream_subject(sync.key),
        nominal,
        times=(sync.capture_ns[i] for i in kept),
        values=(sync.capture_ns[i] - t1[i] - round(correction[i] / CORRECTION_SCALE) for i in kept),
        frames=(sync.frame_no[i] for i in kept),
    )
    return _relation(Direction.FORWARD, port.key, series)


def _reverse(context: AnalysisContext, port: PortActivity) -> Relation | None:
    """Δ_rev per answered Delay_Req of one slave port; ``None`` when the port receives no Delay_Resp."""
    requests = list(
        heapq.merge(
            *(
                zip(stream.capture_ns, stream.sequence_id, stream.frame_no, strict=True)
                for stream in port.stream(MessageType.DELAY_REQ)
            )
        )
    )
    answers = sorted(
        (stream.capture_ns[i], stream.sequence_id[i], stream.timestamp_ns[i], stream.correction_scaled[i])
        for master in context.topology.ports
        if master.key.domain == port.key.domain and master.key.major_sdo_id == port.key.major_sdo_id
        for stream in master.stream(MessageType.DELAY_RESP)
        for i in range(stream.count)
        if context.streams.ports[stream.requester[i]] == port.key.port and stream.timestamp_ns[i]
    )
    if not answers or not requests:
        return None
    request_times = array("q", (request[0] for request in requests))
    nominal = median_step(request_times) or NS_PER_SECOND
    times, delays, frames = array("q"), array("q"), array("Q")
    pairs = _pairs(
        Timeline(request_times, array("q", (request[1] for request in requests))),
        Timeline(array("q", (answer[0] for answer in answers)), array("q", (answer[1] for answer in answers))),
        before=EARLY_TOLERANCE_NS,
        after=response_window(nominal),
    )
    for index, partner in pairs:
        sent, _, frame = requests[index]
        _, _, timestamp, correction = answers[partner]
        times.append(sent)
        delays.append(timestamp - round(correction / CORRECTION_SCALE) - sent)
        frames.append(frame)
    stream_id = str(port.stream(MessageType.DELAY_REQ)[0].key)
    subject = port_subject("slave", port.key, stream_id)
    series = MetricSeries.build(Metric.DELTA_REV, subject, nominal, times=times, values=delays, frames=frames)
    return _relation(Direction.REVERSE, port.key, series)


def _relation(direction: Direction, port: PortKey, series: MetricSeries) -> Relation:
    """A relation from its columns, put in time order (stable for equal times) by ``MetricSeries.build``."""
    return Relation(direction, port, series.subject, series.nominal_ns, series.time_ns, series.value, series.frame_no)


def _detrend(relation: Relation) -> None:
    """Fit the trend, find steps, and refit per segment between steps."""
    times, raw = relation.times, relation.raw
    relation.drift_ppm = theil_sen(times, raw).slope * PPM
    relation.offset_ns = median(raw)
    first = piecewise_residuals(times, raw, [], TREND_CHUNK_NS, fit=local_line)
    relation.steps = STEPS.find(times, first)
    relation.residuals = piecewise_residuals(times, raw, [step.index for step in relation.steps], TREND_CHUNK_NS)
    relation.noise_ns = mad(relation.residuals, median(relation.residuals))


def _utc_offsets(context: AnalysisContext) -> dict[int, int]:
    """currentUtcOffset (seconds) per domain from the latest Announce content."""
    offsets: dict[int, int] = {}
    for port in context.topology.ports:
        for stream in port.stream(MessageType.ANNOUNCE):
            if stream.announce_changes:
                offsets[port.key.domain] = stream.announce_changes[-1].state.current_utc_offset
    return offsets


def _timescale(offset_ns: int, utc_offset: int | None) -> str:
    if abs(offset_ns) <= TIMESCALE_TOLERANCE_NS:
        return "on the PTP timescale"
    if utc_offset is not None and abs(offset_ns + utc_offset * NS_PER_SECOND) <= TIMESCALE_TOLERANCE_NS:
        return f"on UTC derived from PTP (PTP - {utc_offset} s)"
    return f"not aligned with this PTP time (offset {format_duration(offset_ns)})"


def _touched(relation: Relation, finding: Finding) -> bool:
    labels = finding.data.get("series")
    return isinstance(labels, list) and relation.subject.label in labels


def _signed(value: int) -> str:
    return ("+" if value >= 0 else "") + format_duration(value)


def _relation_summary(relation: Relation) -> str:
    symbol = "fwd" if relation.direction is Direction.FORWARD else "rev"
    text = f"delta_{symbol} {relation.subject.label.split(' ')[0]}: MAD {format_duration(relation.noise_ns)}"
    text += f", p99 {format_duration(relation.p99())}"
    if relation.direction is Direction.FORWARD:
        text += f", drift {relation.drift_ppm:+.3f} ppm"
    if relation.steps:
        text += f", {len(relation.steps)} step{'s' if len(relation.steps) > 1 else ''}"
    return text
