"""A4 sequence: sequenceId continuity per sender-numbered stream (gaps, duplicates, reordering, restarts).

Responses (Delay_Resp, Pdelay_Resp, Pdelay_Resp_Follow_Up) repeat the requester's sequenceId and are judged
against the requests by A7/A8; Signaling and Management are outside the analysis scope (design §3).
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from typing import ClassVar

from ptp_analyzer.analysis.base import AnalysisContext, AnalyzerResult
from ptp_analyzer.analysis.checks import CheckResult
from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.evidence import (
    SEQUENCE_HALF,
    SEQUENCE_MODULO,
    make_finding,
    median,
    plural,
    sequence_step,
)
from ptp_analyzer.analysis.labels import stream_label
from ptp_analyzer.analysis.subjects import point_event, stream_subject
from ptp_analyzer.codec.enums import MessageType, message_label
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.model.series import PointEvent
from ptp_analyzer.model.time import format_duration
from ptp_analyzer.streams.sessions import PortActivity
from ptp_analyzer.streams.store import Stream

SEQUENCED_TYPES = (
    MessageType.ANNOUNCE,
    MessageType.SYNC,
    MessageType.FOLLOW_UP,
    MessageType.DELAY_REQ,
    MessageType.PDELAY_REQ,
)
RECENT_WINDOW = 64
"""Recently received and recently missing sequenceIds remembered to tell reordering from a restart."""
DUPLICATE_WINDOW = 2
"""A repeated sequenceId later than this many typical intervals after the original is a restart."""
RESET_SLACK = 8
"""A forward jump losing more than 2 x (elapsed / typical interval) + this many messages is a restart."""
GAPS_IN_DATA = 20


@dataclass(slots=True)
class SequenceGap:
    before: int
    """Index of the last message before the gap."""
    after: int
    """Index of the first message after the gap."""
    lost: int


@dataclass(slots=True)
class SequenceScan:
    gaps: list[SequenceGap] = field(default_factory=list)
    duplicates: list[int] = field(default_factory=list)
    reordered: list[int] = field(default_factory=list)
    resets: list[int] = field(default_factory=list)

    @property
    def lost(self) -> int:
        return sum(gap.lost for gap in self.gaps)

    @property
    def clean(self) -> bool:
        return not (self.gaps or self.duplicates or self.reordered or self.resets)


def _typical_interval(sequence_ids: Sequence[int], capture_ns: Sequence[int]) -> int | None:
    steps = [
        capture_ns[index] - capture_ns[index - 1]
        for index in range(1, len(sequence_ids))
        if sequence_step(sequence_ids[index - 1], sequence_ids[index]) == 1
        and capture_ns[index] > capture_ns[index - 1]
    ]
    return median(steps) if steps else None


def scan_sequence(sequence_ids: Sequence[int], capture_ns: Sequence[int]) -> SequenceScan:
    """Classify every sequenceId step of one stream in file order (wrap 65535 → 0 is consecutive).

    A step back to a value seen recently is a duplicate only if it arrives within :data:`DUPLICATE_WINDOW`
    typical intervals of the original; otherwise the sender restarted its numbering.
    """
    scan = SequenceScan()
    if len(sequence_ids) < 2:
        return scan
    typical = _typical_interval(sequence_ids, capture_ns)
    received: dict[int, int] = {sequence_ids[0]: capture_ns[0]}
    missing: dict[int, SequenceGap] = {}
    previous = sequence_ids[0]

    def remember(value: int, when: int) -> None:
        received.pop(value, None)
        received[value] = when
        while len(received) > RECENT_WINDOW:
            del received[next(iter(received))]

    for index in range(1, len(sequence_ids)):
        current, now = sequence_ids[index], capture_ns[index]
        step = sequence_step(previous, current)
        if step == 1:
            previous = current
            remember(current, now)
        elif step == 0:
            scan.duplicates.append(index)
        elif step < SEQUENCE_HALF and not _is_restart(step - 1, now - capture_ns[index - 1], typical):
            gap = SequenceGap(index - 1, index, step - 1)
            scan.gaps.append(gap)
            for back in range(min(step - 1, RECENT_WINDOW), 0, -1):
                value = (current - back) % SEQUENCE_MODULO
                missing.pop(value, None)
                missing[value] = gap
            while len(missing) > RECENT_WINDOW:
                del missing[next(iter(missing))]
            previous = current
            remember(current, now)
        else:
            filled = missing.pop(current, None)
            original = received.get(current)
            if filled is not None:
                filled.lost -= 1
                scan.reordered.append(index)
                remember(current, now)
            elif original is not None and (typical is None or now - original <= DUPLICATE_WINDOW * typical):
                scan.duplicates.append(index)
            else:
                scan.resets.append(index)
                previous = current
                received.clear()
                missing.clear()
                remember(current, now)
    scan.gaps = [gap for gap in scan.gaps if gap.lost > 0]
    return scan


def _is_restart(lost: int, elapsed_ns: int, typical_ns: int | None) -> bool:
    """A forward jump far larger than the time elapsed allows (sender restarted with a new sequenceId)."""
    if typical_ns is None or typical_ns <= 0:
        return False
    expected = max(elapsed_ns, 0) / typical_ns
    return lost > 2 * expected + RESET_SLACK


class SequenceAnalyzer:
    name: ClassVar[str] = "sequence"
    title: ClassVar[str] = "sequenceId continuity"

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        findings: list[Finding] = []
        checks: list[CheckResult] = []
        events: list[PointEvent] = []
        for port in context.topology.ports:
            streams = [stream for stream in port.streams if stream.key.message_type in SEQUENCED_TYPES]
            if not streams:
                continue
            port_findings: list[Finding] = []
            notes: list[str] = []
            for stream in streams:
                scan = scan_sequence(stream.sequence_id, stream.capture_ns)
                port_findings.extend(self._findings(stream, scan))
                notes.extend(_notes(stream, scan))
                events.extend(_events(stream, scan))
            findings.extend(port_findings)
            checks.append(self._check(port, streams, port_findings, notes))
        return AnalyzerResult(tuple(findings), tuple(checks), events=tuple(events))

    def _check(
        self, port: PortActivity, streams: list[Stream], findings: list[Finding], notes: list[str]
    ) -> CheckResult:
        if all(stream.count < 2 for stream in streams):
            return CheckResult(self.name, port.key, "", (), "fewer than 2 messages per stream")
        if notes:
            return CheckResult(self.name, port.key, "; ".join(notes), tuple(findings))
        counts: dict[str, int] = {}
        for stream in streams:
            counts[stream.key.label] = counts.get(stream.key.label, 0) + stream.count
        summary = ", ".join(f"{label} {count}" for label, count in counts.items()) + ": continuous"
        return CheckResult(self.name, port.key, summary, tuple(findings))

    def _findings(self, stream: Stream, scan: SequenceScan) -> Iterator[Finding]:
        label = stream_label(stream.key)
        stream_id = str(stream.key)
        frames, times = stream.frame_no, stream.capture_ns
        if scan.gaps:
            largest = max(gap.lost for gap in scan.gaps)
            first, last = scan.gaps[0], scan.gaps[-1]
            yield make_finding(
                FindingCode.SEQ_GAP,
                self.name,
                f"{label}: {plural(scan.lost, 'message')} lost in {plural(len(scan.gaps), 'gap')} "
                f"(largest {largest}, longest silence {format_duration(_longest_silence(scan.gaps, times))})",
                frames=[frames[gap.after] for gap in scan.gaps],
                start=times[first.before],
                end=times[last.after],
                stream_id=stream_id,
                lost=scan.lost,
                gaps=len(scan.gaps),
                largest=largest,
                first_gaps=[(frames[gap.before], frames[gap.after], gap.lost) for gap in scan.gaps[:GAPS_IN_DATA]],
            )
        for code, indices, text in (
            (FindingCode.SEQ_DUPLICATE, scan.duplicates, "with a repeated sequenceId"),
            (FindingCode.SEQ_REORDERED, scan.reordered, "arrived out of order"),
        ):
            if indices:
                yield make_finding(
                    code,
                    self.name,
                    f"{label}: {plural(len(indices), 'message')} {text}",
                    frames=[frames[index] for index in indices],
                    start=times[indices[0]],
                    end=times[indices[-1]],
                    stream_id=stream_id,
                    count=len(indices),
                )
        if scan.resets:
            first_reset = scan.resets[0]
            yield make_finding(
                FindingCode.SEQ_RESET,
                self.name,
                f"{label}: sequenceId restarted {plural(len(scan.resets), 'time')} "
                f"(first {stream.sequence_id[first_reset - 1]} -> {stream.sequence_id[first_reset]}): "
                "sender restarted or reconfigured",
                frames=[frames[index] for index in scan.resets],
                start=times[scan.resets[0]],
                end=times[scan.resets[-1]],
                stream_id=stream_id,
                count=len(scan.resets),
            )


def _events(stream: Stream, scan: SequenceScan) -> Iterator[PointEvent]:
    """One point event per gap (value: messages lost), duplicate, reordered message and restart."""
    if scan.clean:
        return
    subject = stream_subject(stream.key)
    nominal = _typical_interval(stream.sequence_id, stream.capture_ns)
    frames, times = stream.frame_no, stream.capture_ns
    for gap in scan.gaps:
        yield point_event(
            FindingCode.SEQ_GAP,
            subject,
            times[gap.after],
            frames[gap.after],
            nominal_ns=nominal,
            value=gap.lost,
            start_ns=times[gap.before],
        )
    for code, indices in (
        (FindingCode.SEQ_DUPLICATE, scan.duplicates),
        (FindingCode.SEQ_REORDERED, scan.reordered),
        (FindingCode.SEQ_RESET, scan.resets),
    ):
        for index in indices:
            yield point_event(code, subject, times[index], frames[index], nominal_ns=nominal)


def _longest_silence(gaps: Sequence[SequenceGap], capture_ns: Sequence[int]) -> int:
    return max(capture_ns[gap.after] - capture_ns[gap.before] for gap in gaps)


def _notes(stream: Stream, scan: SequenceScan) -> list[str]:
    label = message_label(stream.key.message_type)
    notes = []
    if scan.gaps:
        notes.append(f"{label} {scan.lost} lost in {plural(len(scan.gaps), 'gap')}")
    if scan.duplicates:
        notes.append(f"{label} {plural(len(scan.duplicates), 'duplicate')}")
    if scan.reordered:
        notes.append(f"{label} {len(scan.reordered)} reordered")
    if scan.resets:
        notes.append(f"{label} {plural(len(scan.resets), 'restart')}")
    return notes
