"""A5 intervals: Announce and Sync timing from PTP timestamps (L1) and from capture times (L3), separately.

L1 uses the transmitter's own origin timestamps (t1 from Follow_Up for two-step Sync) and judges the source
against IEEE 1588-2019 9.5.9.2 / 802.1AS-2020 10.7.2.3: the mean interval within ±tolerance of
2^logMessageInterval and at least ``interval_compliance`` of the intervals within the tolerance.
L3 uses capture times: irregular reception is a symptom (network queues or a busy receiving host) whose cause
the diagnosis stage attributes; it is reported, not blamed on the sender.

An interval that spans lost messages (sequenceId step > 1) is already a gap in A4; it is excluded from the
statistics here but still counts towards the receipt timeout. A pause longer than the receipt timeout is an
outage, not jitter: it is reported once (or as a hand-over when another port of the domain sent the same message
type meanwhile) and kept out of the statistics, so it cannot distort the mean.
"""

from __future__ import annotations

import bisect
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from typing import ClassVar

from ptp_analyzer.analysis.base import AnalysisContext, AnalyzerResult
from ptp_analyzer.analysis.checks import CheckResult
from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.evidence import (
    interval_ns,
    make_finding,
    median,
    percentile,
    plural,
    sequence_step,
    usable_log,
)
from ptp_analyzer.analysis.labels import stream_label
from ptp_analyzer.analysis.matching import Event, match_by_sequence, partner_stream
from ptp_analyzer.analysis.subjects import point_event, stream_subject
from ptp_analyzer.codec.enums import TWO_STEP_MASK, MessageType
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.model.series import Metric, MetricSeries, PointEvent
from ptp_analyzer.model.time import format_duration
from ptp_analyzer.profiles.builtin import DEFAULT_E2E, Profile, RateKind
from ptp_analyzer.streams.builder import StreamSet
from ptp_analyzer.streams.sessions import PortActivity
from ptp_analyzer.streams.store import Stream

MIN_INTERVALS = 10
"""Fewer normal intervals give no verdict on the mean or the 90 % rule (outliers are still reported)."""
_KINDS = {MessageType.ANNOUNCE: RateKind.ANNOUNCE, MessageType.SYNC: RateKind.SYNC}
_MS = 1_000_000
FOLLOW_UP_WINDOW_NS = 2_000_000_000
"""A Follow_Up later than this after its Sync is not used as t1 (A6 reports it)."""


@dataclass(slots=True)
class Deviations:
    """Signed deviations from the nominal interval and the message index that closes each interval."""

    values: list[int] = field(default_factory=list)
    indices: list[int] = field(default_factory=list)
    outliers: list[int] = field(default_factory=list)
    """Positions in ``values`` beyond the tolerance."""

    def add(self, deviation: int, index: int, limit: int) -> None:
        if abs(deviation) > limit:
            self.outliers.append(len(self.values))
        self.values.append(deviation)
        self.indices.append(index)

    @property
    def count(self) -> int:
        return len(self.values)

    def p99(self) -> int:
        return percentile(sorted(abs(value) for value in self.values), 0.99)

    def compliant(self, nominal: int, tolerance: float, share: float) -> bool | None:
        """The 1588 rule; ``None`` when there are too few intervals for a verdict."""
        if self.count < MIN_INTERVALS:
            return None
        mean_ok = abs(sum(self.values) / self.count) <= tolerance * nominal
        within = 1 - len(self.outliers) / self.count
        return mean_ok and within >= share


@dataclass(slots=True)
class Segment:
    """Messages ``start..end`` (inclusive) with one declared logMessageInterval (``None`` = unspecified)."""

    start: int
    end: int
    log_interval: int | None


@dataclass(slots=True)
class StreamTiming:
    stream: Stream
    nominal: int | None = None
    log_interval: int | None = None
    capture: Deviations = field(default_factory=Deviations)
    ptp: Deviations | None = None
    pauses: list[int] = field(default_factory=list)
    """Indices of messages that end a pause longer than (receipt_timeout + tolerance) x nominal."""
    longest_pause: int = 0
    non_monotonic: int = 0


def log_segments(log_intervals: Sequence[int]) -> list[Segment]:
    """Split at changes of the declared logMessageInterval; 0x7F and implausible values keep the current one."""
    segments: list[Segment] = []
    current: int | None = None
    start = 0
    for index, raw in enumerate(log_intervals):
        value = usable_log(raw)
        if value is None:
            continue
        if current is None:
            current = value
        elif value != current:
            segments.append(Segment(start, index - 1, current))
            start, current = index, value
    segments.append(Segment(start, len(log_intervals) - 1, current))
    return segments


def origin_times(stream: Stream, streams: StreamSet) -> list[int] | None:
    """t1 per message (0 = unknown): Follow_Up preciseOriginTimestamp for two-step Sync, else the origin."""
    if stream.key.message_type == MessageType.SYNC and any(value & TWO_STEP_MASK for value in stream.flags):
        follow = partner_stream(streams, stream, MessageType.FOLLOW_UP)
        if follow is None:
            return None
        requests = [
            Event(stream.capture_ns[i], stream.sequence_id[i], stream.frame_no[i], i) for i in range(stream.count)
        ]
        responses = [
            Event(follow.capture_ns[i], follow.sequence_id[i], follow.frame_no[i], i) for i in range(follow.count)
        ]
        matching = match_by_sequence(requests, responses, before_ns=_MS, after_ns=FOLLOW_UP_WINDOW_NS)
        times = [0] * stream.count
        for request, found in matching.matched:
            times[request.tag] = follow.timestamp_ns[found[0].tag]
        return times
    times = list(stream.timestamp_ns)
    return times if any(times) else None


def measure_stream(stream: Stream, origins: Sequence[int] | None, profile: Profile, segment: Segment) -> StreamTiming:
    timing = StreamTiming(stream, log_interval=segment.log_interval)
    capture, sequence = stream.capture_ns, stream.sequence_id
    indices = range(segment.start + 1, segment.end + 1)
    if segment.log_interval is not None:
        nominal = interval_ns(segment.log_interval)
    else:
        normal = [
            capture[i] - capture[i - 1]
            for i in indices
            if sequence_step(sequence[i - 1], sequence[i]) == 1 and capture[i] > capture[i - 1]
        ]
        if not normal:
            return timing
        nominal = median(normal)
    timing.nominal = nominal
    limit = round(profile.interval_tolerance * nominal)
    timeout = (profile.receipt_timeout + profile.interval_tolerance) * nominal
    for i in indices:
        elapsed = capture[i] - capture[i - 1]
        if elapsed < 0:
            timing.non_monotonic += 1
            continue
        timing.longest_pause = max(timing.longest_pause, elapsed)
        if elapsed > timeout:
            timing.pauses.append(i)
        elif sequence_step(sequence[i - 1], sequence[i]) == 1:
            timing.capture.add(elapsed - nominal, i, limit)
    if origins is not None:
        ptp = Deviations()
        excluded = set(timing.pauses)
        for i in indices:
            if i in excluded or not (origins[i] and origins[i - 1]):
                continue
            if sequence_step(sequence[i - 1], sequence[i]) == 1:
                ptp.add(origins[i] - origins[i - 1] - nominal, i, limit)
        timing.ptp = ptp if ptp.count else None
    return timing


class IntervalsAnalyzer:
    name: ClassVar[str] = "intervals"
    title: ClassVar[str] = "Announce and Sync intervals (PTP timestamps and capture times)"

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        findings: list[Finding] = []
        checks: list[CheckResult] = []
        series: list[MetricSeries] = []
        events: list[PointEvent] = []
        for port in context.topology.ports:
            streams = [stream for stream in port.streams if stream.key.message_type in _KINDS]
            if not streams:
                continue
            assigned = context.profile_for(port.key.domain, port.key.major_sdo_id)
            profile = assigned or DEFAULT_E2E
            own: list[Finding] = []
            timings: list[StreamTiming] = []
            for stream in streams:
                segments = log_segments(stream.log_interval)
                own.extend(self._declared(stream, segments, assigned))
                origins = origin_times(stream, context.streams)
                others = _other_senders(context, port, stream.key.message_type)
                stream_timings = []
                for segment in segments:
                    timing = measure_stream(stream, origins, profile, segment)
                    stream_timings.append(timing)
                    timing_findings = list(self._timing_findings(timing, profile, others))
                    own.extend(timing_findings)
                    events.extend(_timing_events(timing, timing_findings, others))
                timings.extend(stream_timings)
                series.extend(_lateness_series(stream, stream_timings))
            findings.extend(own)
            checks.append(self._check(port, timings, own))
        return AnalyzerResult(tuple(findings), tuple(checks), tuple(series), tuple(events))

    def _check(self, port: PortActivity, timings: list[StreamTiming], own: list[Finding]) -> CheckResult:
        measured = [timing for timing in timings if timing.nominal is not None and timing.capture.count]
        if not measured:
            reason = "fewer than 2 consecutive messages"
            if own:
                return CheckResult(self.name, port.key, reason, tuple(own))
            return CheckResult(self.name, port.key, "", (), reason)
        return CheckResult(self.name, port.key, _summary(measured), tuple(own))

    def _declared(self, stream: Stream, segments: list[Segment], profile: Profile | None) -> Iterator[Finding]:
        """Declared-rate findings; the profile range check needs an assigned profile."""
        label = stream_label(stream.key)
        stream_id = str(stream.key)
        if len(segments) > 1:
            changes = segments[1:]
            text = ", ".join(f"{a.log_interval} -> {b.log_interval}" for a, b in zip(segments, changes, strict=False))
            yield make_finding(
                FindingCode.INTERVAL_LOG_CHANGED,
                self.name,
                f"{label}: logMessageInterval changed {text}",
                frames=[stream.frame_no[segment.start] for segment in changes],
                start=stream.capture_ns[changes[0].start],
                end=stream.capture_ns[changes[-1].start],
                stream_id=stream_id,
            )
        if segments[0].log_interval is None and stream.key.destination is None and stream.count > 1:
            yield make_finding(
                FindingCode.INTERVAL_LOG_UNSPECIFIED,
                self.name,
                f"{label}: multicast messages declare no logMessageInterval (0x7F); nominal taken from the median",
                frames=[stream.frame_no[0]],
                start=stream.first_ns,
                end=stream.first_ns,
                stream_id=stream_id,
            )
        if profile is None:
            return
        rate = profile.rates.get(_KINDS[MessageType(stream.key.message_type)])
        if rate is None:
            return
        outside = [
            segment
            for segment in segments
            if segment.log_interval is not None and not rate.contains(segment.log_interval)
        ]
        if outside:
            values = sorted({segment.log_interval for segment in outside if segment.log_interval is not None})
            yield make_finding(
                FindingCode.INTERVAL_RATE_OUTSIDE_PROFILE,
                self.name,
                f"{label}: logMessageInterval {', '.join(map(str, values))} outside {rate} allowed by {profile.name}",
                frames=[stream.frame_no[segment.start] for segment in outside],
                start=stream.capture_ns[outside[0].start],
                end=stream.capture_ns[outside[-1].end],
                stream_id=stream_id,
            )

    def _timing_findings(self, timing: StreamTiming, profile: Profile, others: list[Stream]) -> Iterator[Finding]:
        stream, nominal = timing.stream, timing.nominal
        if nominal is None:
            return
        label = stream_label(stream.key)
        stream_id = str(stream.key)
        frames, times = stream.frame_no, stream.capture_ns
        tolerance = f"{format_duration(nominal)} ±{profile.interval_tolerance:.0%}"
        handovers = [i for i in timing.pauses if _covered(times[i - 1], times[i], others)]
        outages = [i for i in timing.pauses if i not in handovers]
        if outages:
            pauses = [times[i] - times[i - 1] for i in outages]
            yield make_finding(
                FindingCode.INTERVAL_GAP_TIMEOUT,
                self.name,
                f"{label}: {plural(len(pauses), 'pause')} longer than {profile.receipt_timeout} intervals "
                f"(longest {format_duration(max(pauses))}); receivers time out after {profile.receipt_timeout} "
                "missing messages",
                frames=[frames[i] for i in outages],
                start=times[outages[0] - 1],
                end=times[outages[-1]],
                stream_id=stream_id,
                pauses=len(pauses),
                longest_ns=max(pauses),
            )
        if handovers:
            pauses = [times[i] - times[i - 1] for i in handovers]
            yield make_finding(
                FindingCode.INTERVAL_PAUSE_OTHER_MASTER,
                self.name,
                f"{label}: {plural(len(pauses), 'pause')} (longest {format_duration(max(pauses))}) while another "
                f"port of domain {stream.key.domain} sent {stream.key.label} (master role handed over)",
                frames=[frames[i] for i in handovers],
                start=times[handovers[0] - 1],
                end=times[handovers[-1]],
                stream_id=stream_id,
                pauses=len(pauses),
            )
        capture = timing.capture
        if timing.log_interval is not None and capture.count >= MIN_INTERVALS:
            mean = sum(capture.values) / capture.count + nominal
            if abs(mean - nominal) > profile.interval_tolerance * nominal:
                yield make_finding(
                    FindingCode.INTERVAL_LOG_MISMATCH,
                    self.name,
                    f"{label}: declares logMessageInterval {timing.log_interval} ({format_duration(nominal)}) but "
                    f"the mean interval is {format_duration(round(mean))}",
                    frames=[frames[capture.indices[0]]],
                    start=times[capture.indices[0]],
                    end=times[capture.indices[-1]],
                    stream_id=stream_id,
                )
        if capture.outliers:
            yield self._outliers(FindingCode.INTERVAL_CAPTURE_OUTLIERS, "capture", timing, capture, tolerance)
        if timing.ptp is not None:
            ptp = timing.ptp
            compliant = ptp.compliant(nominal, profile.interval_tolerance, profile.interval_compliance)
            if compliant is False:
                yield self._outliers(FindingCode.INTERVAL_PTP_NONCOMPLIANT, "PTP timestamp", timing, ptp, tolerance)
            elif ptp.outliers:
                yield self._outliers(FindingCode.INTERVAL_PTP_OUTLIERS, "PTP timestamp", timing, ptp, tolerance)

    def _outliers(
        self, code: FindingCode, kind: str, timing: StreamTiming, deviations: Deviations, tolerance: str
    ) -> Finding:
        stream = timing.stream
        positions = deviations.outliers
        indices = [deviations.indices[position] for position in positions]
        worst = max(positions, key=lambda position: abs(deviations.values[position]))
        share = len(positions) / deviations.count
        rule = " (fails the 90 % rule)" if code is FindingCode.INTERVAL_PTP_NONCOMPLIANT else ""
        return make_finding(
            code,
            self.name,
            f"{stream_label(stream.key)}: {len(positions)} of {deviations.count} {kind} intervals outside "
            f"{tolerance} ({share:.1%}){rule}; worst {format_duration(deviations.values[worst])} at frame "
            f"{stream.frame_no[deviations.indices[worst]]}",
            frames=[stream.frame_no[index] for index in indices],
            start=stream.capture_ns[indices[0] - 1],
            end=stream.capture_ns[indices[-1]],
            stream_id=str(stream.key),
            outliers=len(positions),
            intervals=deviations.count,
            worst_ns=deviations.values[worst],
        )


_EVENT_CODES = (
    FindingCode.INTERVAL_GAP_TIMEOUT,
    FindingCode.INTERVAL_CAPTURE_OUTLIERS,
    FindingCode.INTERVAL_PTP_OUTLIERS,
    FindingCode.INTERVAL_PTP_NONCOMPLIANT,
)


def _timing_events(timing: StreamTiming, findings: list[Finding], others: list[Stream]) -> Iterator[PointEvent]:
    """One event per outage and per interval outlier behind the timing findings of one segment."""
    reported = {finding.code for finding in findings} & set(_EVENT_CODES)
    if not reported:
        return
    stream = timing.stream
    subject = stream_subject(stream.key)
    frames, times = stream.frame_no, stream.capture_ns
    nominal = timing.nominal
    if FindingCode.INTERVAL_GAP_TIMEOUT in reported:
        for i in timing.pauses:
            if not _covered(times[i - 1], times[i], others):
                yield point_event(
                    FindingCode.INTERVAL_GAP_TIMEOUT,
                    subject,
                    times[i],
                    frames[i],
                    nominal_ns=nominal,
                    value=times[i] - times[i - 1],
                    start_ns=times[i - 1],
                )
    if FindingCode.INTERVAL_CAPTURE_OUTLIERS in reported:
        for position in timing.capture.outliers:
            i = timing.capture.indices[position]
            yield point_event(
                FindingCode.INTERVAL_CAPTURE_OUTLIERS,
                subject,
                times[i],
                frames[i],
                nominal_ns=nominal,
                value=timing.capture.values[position],
            )
    ptp = timing.ptp
    for code in (FindingCode.INTERVAL_PTP_OUTLIERS, FindingCode.INTERVAL_PTP_NONCOMPLIANT):
        if code in reported and ptp is not None:
            for position in ptp.outliers:
                i = ptp.indices[position]
                yield point_event(code, subject, times[i], frames[i], nominal_ns=nominal, value=ptp.values[position])


def _lateness_series(stream: Stream, timings: list[StreamTiming]) -> Iterator[MetricSeries]:
    """How much longer than nominal each interval was: L1 from t1 (Sync with origin times), L3 from capture
    times (Announce, and Sync without t1; A9 describes the reception of Sync with t1).

    Only intervals between consecutively numbered messages count; pauses beyond the receipt timeout are outages
    (reported as gap timeouts), not lateness. A late message yields one long interval and one short one; only
    the long one is anomalous, so a single late message is a single anomaly.
    """
    measured = [timing for timing in timings if timing.nominal is not None]
    if not measured:
        return
    nominal = median([timing.nominal for timing in measured if timing.nominal is not None])
    subject = stream_subject(stream.key)
    use_ptp = stream.key.message_type == MessageType.SYNC and any(timing.ptp is not None for timing in measured)
    metric = Metric.TX_TIMING if use_ptp else Metric.RX_TIMING
    parts = [deviations for timing in measured if (deviations := timing.ptp if use_ptp else timing.capture)]
    indices = [index for deviations in parts for index in deviations.indices]
    if indices:
        yield MetricSeries.build(
            metric,
            subject,
            nominal,
            times=(stream.capture_ns[index] for index in indices),
            values=(value for deviations in parts for value in deviations.values),
            frames=(stream.frame_no[index] for index in indices),
        )


def _summary(timings: list[StreamTiming]) -> str:
    by_type: dict[str, list[StreamTiming]] = {}
    for timing in timings:
        by_type.setdefault(timing.stream.key.label, []).append(timing)
    parts = []
    for label, items in by_type.items():
        nominal = items[0].nominal or 0
        capture = max(item.capture.p99() for item in items if item.capture.count)
        text = f"{label} {format_duration(nominal)}" if len(items) == 1 else f"{label} x{len(items)}"
        text += f": capture ±{format_duration(capture)}"
        ptp = [item.ptp for item in items if item.ptp is not None]
        if ptp:
            text += f", PTP ±{format_duration(max(value.p99() for value in ptp))}"
        text += " p99"
        outliers = sum(len(item.capture.outliers) for item in items)
        if outliers:
            text += f", {plural(outliers, 'capture outlier')}"
        pauses = sum(len(item.pauses) for item in items)
        if pauses:
            text += f", {plural(pauses, 'long pause')}"
        parts.append(text)
    return "; ".join(parts)


def _other_senders(context: AnalysisContext, port: PortActivity, message_type: int) -> list[Stream]:
    """Streams of the same message type sent by other ports of the same domain."""
    return [
        stream
        for other in context.topology.ports
        if other.key != port.key
        and (other.key.domain, other.key.major_sdo_id) == (port.key.domain, port.key.major_sdo_id)
        for stream in other.streams
        if stream.key.message_type == message_type
    ]


def _covered(start: int, end: int, others: list[Stream]) -> bool:
    """Whether some other stream has at least two messages strictly inside ``(start, end)``."""
    for stream in others:
        position = bisect.bisect_right(stream.capture_ns, start)
        inside = 0
        while position < stream.count and stream.capture_ns[position] < end:
            inside += 1
            if inside >= 2:
                return True
            position += 1
    return False
