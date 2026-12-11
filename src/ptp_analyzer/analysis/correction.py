"""A10 correction (L1): correctionField per stream (design §7.5).

A non-zero correctionField means transparent clocks (or boundary/peer delay corrections) on the path; its level
changes when the route or the clocks on it change, and its variation is queueing inside transparent clocks.
One-step Pdelay_Resp carries the responder turnaround there by design (A8 judges it), so it is not analysed here.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import ClassVar

from ptp_analyzer.analysis.base import AnalysisContext, AnalyzerResult
from ptp_analyzer.analysis.checks import CheckResult
from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.evidence import make_finding, median, median_step, plural
from ptp_analyzer.analysis.labels import stream_label
from ptp_analyzer.analysis.robust import Step, StepRule
from ptp_analyzer.analysis.subjects import stream_subject
from ptp_analyzer.codec.enums import Flag, MessageType
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.model.series import Metric, MetricSeries
from ptp_analyzer.model.time import NS_PER_SECOND, format_duration
from ptp_analyzer.streams.store import Stream

CORRECTION_SCALE = 1 << 16
ABSURD_NS = NS_PER_SECOND
"""A correction beyond ±1 s cannot be a residence or path delay."""
MIN_SAMPLES = 30
STEPS = StepRule(floor_ns=1_000)
"""A correctionField level change must exceed max(8 x MAD, 1 µs) and hold for 30 s on both sides."""
_TYPES = (
    MessageType.SYNC,
    MessageType.FOLLOW_UP,
    MessageType.DELAY_RESP,
    MessageType.PDELAY_RESP,
    MessageType.PDELAY_RESP_FOLLOW_UP,
)


@dataclass(slots=True)
class StreamCorrection:
    stream: Stream
    values: list[int] = field(default_factory=list)
    """correctionField in ns (rounded), one per message."""
    nonzero: int = 0
    negative: list[int] = field(default_factory=list)
    absurd: list[int] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)


def measure(stream: Stream) -> StreamCorrection:
    result = StreamCorrection(stream, [round(value / CORRECTION_SCALE) for value in stream.correction_scaled])
    for index, value in enumerate(result.values):
        if value:
            result.nonzero += 1
        if value < 0:
            result.negative.append(index)
        if abs(value) > ABSURD_NS:
            result.absurd.append(index)
    if result.nonzero and len(result.values) >= MIN_SAMPLES and not result.absurd:
        result.steps = STEPS.find(stream.capture_ns, result.values)
    return result


def _analysed(stream: Stream) -> bool:
    """Pdelay_Resp from a one-step responder holds the turnaround, not a path correction."""
    if stream.key.message_type == MessageType.PDELAY_RESP:
        return any(value & Flag.TWO_STEP for value in stream.flags)
    return stream.key.message_type in _TYPES


class CorrectionAnalyzer:
    name: ClassVar[str] = "correction"
    title: ClassVar[str] = "correctionField (transparent clocks, path corrections)"

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        findings: list[Finding] = []
        checks: list[CheckResult] = []
        series: list[MetricSeries] = []
        for port in context.topology.ports:
            streams = [stream for stream in port.streams if _analysed(stream) and stream.count]
            if not streams:
                continue
            measured = [measure(stream) for stream in streams]
            own = [finding for item in measured for finding in self._findings(item)]
            findings.extend(own)
            checks.append(CheckResult(self.name, port.key, _summary(measured), tuple(own)))
            series.extend(_series(item) for item in measured if item.nonzero and len(item.values) >= MIN_SAMPLES)
        return AnalyzerResult(tuple(findings), tuple(checks), tuple(series))

    def _findings(self, item: StreamCorrection) -> Iterator[Finding]:
        stream = item.stream
        label = stream_label(stream.key)
        stream_id = str(stream.key)
        frames, times = stream.frame_no, stream.capture_ns
        if item.nonzero:
            usable = sorted(value for value in item.values if abs(value) <= ABSURD_NS)
            spread = (
                f"min {format_duration(usable[0])}, median {format_duration(median(usable))}, "
                f"max {format_duration(usable[-1])}"
                if usable
                else "all beyond ±1 s"
            )
            first = next(index for index, value in enumerate(item.values) if value)
            yield make_finding(
                FindingCode.CORRECTION_PRESENT,
                self.name,
                f"{label}: correctionField non-zero in {item.nonzero} of {len(item.values)} messages ({spread}); "
                "transparent clocks or path corrections between sender and capture point",
                frames=[frames[first]],
                start=times[first],
                end=stream.last_ns,
                stream_id=stream_id,
                nonzero=item.nonzero,
            )
        if item.negative:
            yield make_finding(
                FindingCode.CORRECTION_NEGATIVE,
                self.name,
                f"{label}: negative correctionField in {plural(len(item.negative), 'message')} "
                f"(asymmetry correction or a sender error), lowest {format_duration(min(item.values))}",
                frames=[frames[index] for index in item.negative],
                start=times[item.negative[0]],
                end=times[item.negative[-1]],
                stream_id=stream_id,
                count=len(item.negative),
            )
        if item.absurd:
            yield make_finding(
                FindingCode.CORRECTION_INVALID,
                self.name,
                f"{label}: correctionField beyond ±1 s in {plural(len(item.absurd), 'message')} (not a residence or "
                "path delay; corrupted or misused field)",
                frames=[frames[index] for index in item.absurd],
                start=times[item.absurd[0]],
                end=times[item.absurd[-1]],
                stream_id=stream_id,
                count=len(item.absurd),
            )
        for step in item.steps:
            yield make_finding(
                FindingCode.CORRECTION_STEP,
                self.name,
                f"{label}: correctionField level changed {format_duration(step.before)} -> "
                f"{format_duration(step.after)} and stayed (transparent clocks or route changed)",
                frames=[frames[step.index]],
                start=times[step.index],
                end=times[step.index],
                stream_id=stream_id,
                before_ns=step.before,
                after_ns=step.after,
            )


def _series(item: StreamCorrection) -> MetricSeries:
    stream = item.stream
    nominal = median_step(stream.capture_ns) or NS_PER_SECOND
    kept = [i for i, value in enumerate(item.values) if abs(value) <= ABSURD_NS]
    return MetricSeries.build(
        Metric.CORRECTION,
        stream_subject(stream.key),
        nominal,
        times=(stream.capture_ns[i] for i in kept),
        values=(item.values[i] for i in kept),
        frames=(stream.frame_no[i] for i in kept),
    )


def _summary(measured: list[StreamCorrection]) -> str:
    zero = [item for item in measured if not item.nonzero]
    parts = []
    if zero:
        labels = list(dict.fromkeys(item.stream.key.label for item in zero))
        parts.append(f"{'/'.join(labels)}: always 0")
    for item in measured:
        if item.nonzero:
            usable = sorted(value for value in item.values if abs(value) <= ABSURD_NS)
            text = f"{item.stream.key.label}: non-zero {item.nonzero}/{len(item.values)}"
            if usable:
                text += f", median {format_duration(median(usable))}"
            if item.steps:
                text += f", {plural(len(item.steps), 'step')}"
            parts.append(text)
    return "; ".join(parts)
