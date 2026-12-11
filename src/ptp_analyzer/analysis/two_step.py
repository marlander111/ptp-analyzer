"""A6 two_step: Sync ↔ Follow_Up pairing by sequenceId (missing, orphaned, late Follow_Up, flag consistency)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import ClassVar

from ptp_analyzer.analysis.base import AnalysisContext, AnalyzerResult
from ptp_analyzer.analysis.checks import CheckResult
from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.evidence import make_finding, median, median_step, messages, percentile
from ptp_analyzer.analysis.labels import stream_label
from ptp_analyzer.analysis.matching import Event, Matching, match_by_sequence, partner_stream
from ptp_analyzer.analysis.subjects import point_event, stream_subject
from ptp_analyzer.codec.enums import TWO_STEP_MASK, MessageType
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.model.series import Metric, MetricSeries, PointEvent
from ptp_analyzer.model.time import format_duration
from ptp_analyzer.profiles.builtin import DEFAULT_E2E
from ptp_analyzer.streams.store import Stream

EARLY_TOLERANCE_NS = 1_000_000
"""A Follow_Up captured up to 1 ms before its Sync still pairs (capture timestamp noise)."""
MIN_WINDOW_NS = 1_000_000_000
SUMMARY_PARTS = 2


@dataclass(slots=True)
class Pairing:
    sync: Stream
    follow_up: Stream | None
    two_step: int = 0
    one_step: int = 0
    missing: list[int] = field(default_factory=list)
    """Sync indices with TWO_STEP set and no Follow_Up."""
    orphans: list[int] = field(default_factory=list)
    """Follow_Up indices without a Sync."""
    late: list[int] = field(default_factory=list)
    """Follow_Up indices captured after the next Sync."""
    flagless: list[int] = field(default_factory=list)
    """Sync indices without TWO_STEP that nevertheless have a Follow_Up."""
    delays: list[int] = field(default_factory=list)
    delayed: list[int] = field(default_factory=list)
    """Sync index of each entry in ``delays``."""
    interval: int = MIN_WINDOW_NS
    """Typical Sync interval (median step)."""


def _follow_up_stream(context: AnalysisContext, sync: Stream) -> Stream | None:
    return partner_stream(context.streams, sync, MessageType.FOLLOW_UP)


def _sync_stream(context: AnalysisContext, follow_up: Stream) -> Stream | None:
    return partner_stream(context.streams, follow_up, MessageType.SYNC)


def pair_sync(sync: Stream, follow_up: Stream | None, first_ns: int, last_ns: int, receipt_timeout: int) -> Pairing:
    """Pair one Sync stream with its Follow_Up stream; messages at the capture edges are not judged."""
    pairing = Pairing(sync, follow_up)
    for value in sync.flags:
        if value & TWO_STEP_MASK:
            pairing.two_step += 1
        else:
            pairing.one_step += 1
    interval = median_step(sync.capture_ns) or MIN_WINDOW_NS
    pairing.interval = interval
    window = max(receipt_timeout * interval, MIN_WINDOW_NS)
    requests = [Event(sync.capture_ns[i], sync.sequence_id[i], sync.frame_no[i], i) for i in range(sync.count)]
    responses = (
        [
            Event(follow_up.capture_ns[i], follow_up.sequence_id[i], follow_up.frame_no[i], i)
            for i in range(follow_up.count)
        ]
        if follow_up is not None
        else []
    )
    matching: Matching = match_by_sequence(requests, responses, before_ns=EARLY_TOLERANCE_NS, after_ns=window)
    for request, found in matching.matched:
        index = request.tag
        if not sync.flags[index] & TWO_STEP_MASK:
            pairing.flagless.append(index)
        delay = found[0].capture_ns - request.capture_ns
        pairing.delays.append(delay)
        pairing.delayed.append(index)
        if index + 1 < sync.count and found[0].capture_ns > sync.capture_ns[index + 1]:
            pairing.late.append(found[0].tag)
    pairing.missing = [
        event.tag
        for event in matching.unanswered
        if sync.flags[event.tag] & TWO_STEP_MASK and event.capture_ns <= last_ns - interval
    ]
    pairing.orphans = [event.tag for event in matching.orphans if event.capture_ns >= first_ns + interval]
    return pairing


class TwoStepAnalyzer:
    name: ClassVar[str] = "two_step"
    title: ClassVar[str] = "Sync and Follow_Up pairing"

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        accounting = context.streams.accounting
        first_ns, last_ns = accounting.first_ns or 0, accounting.last_ns or 0
        findings: list[Finding] = []
        checks: list[CheckResult] = []
        series: list[MetricSeries] = []
        events: list[PointEvent] = []
        for port in context.topology.ports:
            syncs = port.stream(MessageType.SYNC)
            follow_ups = [
                stream for stream in port.stream(MessageType.FOLLOW_UP) if _sync_stream(context, stream) is None
            ]
            if not syncs and not follow_ups:
                continue
            profile = context.profile_for(port.key.domain, port.key.major_sdo_id) or DEFAULT_E2E
            pairings = [
                pair_sync(sync, _follow_up_stream(context, sync), first_ns, last_ns, profile.receipt_timeout)
                for sync in syncs
            ]
            own = [finding for pairing in pairings for finding in self._findings(pairing)]
            own.extend(self._unpaired_streams(follow_ups))
            findings.extend(own)
            checks.append(CheckResult(self.name, port.key, _summary(pairings, follow_ups), tuple(own)))
            for pairing in pairings:
                series.extend(_delay_series(pairing))
                events.extend(_events(pairing))
        return AnalyzerResult(tuple(findings), tuple(checks), tuple(series), tuple(events))

    def _unpaired_streams(self, follow_ups: list[Stream]) -> Iterator[Finding]:
        for stream in follow_ups:
            yield make_finding(
                FindingCode.TWO_STEP_FUP_ORPHAN,
                self.name,
                f"{stream_label(stream.key)}: {messages(stream.count, 'Follow_Up')} and no Sync from this port",
                frames=list(stream.frame_no),
                start=stream.first_ns,
                end=stream.last_ns,
                stream_id=str(stream.key),
                count=stream.count,
            )

    def _findings(self, pairing: Pairing) -> Iterator[Finding]:
        sync, follow = pairing.sync, pairing.follow_up
        label = stream_label(sync.key)
        stream_id = str(sync.key)
        if pairing.two_step and pairing.one_step:
            minority = TWO_STEP_MASK if pairing.two_step < pairing.one_step else 0
            frames = [sync.frame_no[i] for i in range(sync.count) if sync.flags[i] & TWO_STEP_MASK == minority]
            yield make_finding(
                FindingCode.TWO_STEP_FLAG_INCONSISTENT,
                self.name,
                f"{label}: TWO_STEP flag set on {pairing.two_step} and clear on {pairing.one_step} messages",
                frames=frames,
                start=sync.first_ns,
                end=sync.last_ns,
                stream_id=stream_id,
            )
        if pairing.flagless:
            yield make_finding(
                FindingCode.TWO_STEP_FLAG_INCONSISTENT,
                self.name,
                f"{label}: {messages(len(pairing.flagless), 'Sync')} without the TWO_STEP flag followed by a Follow_Up",
                frames=[sync.frame_no[i] for i in pairing.flagless],
                start=sync.capture_ns[pairing.flagless[0]],
                end=sync.capture_ns[pairing.flagless[-1]],
                stream_id=stream_id,
            )
        if pairing.missing:
            yield make_finding(
                FindingCode.TWO_STEP_FUP_MISSING,
                self.name,
                f"{label}: {messages(len(pairing.missing), 'two-step Sync')} without Follow_Up "
                "(the receiver cannot use them)",
                frames=[sync.frame_no[i] for i in pairing.missing],
                start=sync.capture_ns[pairing.missing[0]],
                end=sync.capture_ns[pairing.missing[-1]],
                stream_id=stream_id,
                count=len(pairing.missing),
            )
        if follow is not None and pairing.orphans:
            yield make_finding(
                FindingCode.TWO_STEP_FUP_ORPHAN,
                self.name,
                f"{stream_label(follow.key)}: {messages(len(pairing.orphans), 'Follow_Up')} without their Sync "
                "(Sync lost or not captured)",
                frames=[follow.frame_no[i] for i in pairing.orphans],
                start=follow.capture_ns[pairing.orphans[0]],
                end=follow.capture_ns[pairing.orphans[-1]],
                stream_id=str(follow.key),
                count=len(pairing.orphans),
            )
        if follow is not None and pairing.late:
            yield make_finding(
                FindingCode.TWO_STEP_FUP_LATE,
                self.name,
                f"{stream_label(follow.key)}: {messages(len(pairing.late), 'Follow_Up')} captured after the next Sync",
                frames=[follow.frame_no[i] for i in pairing.late],
                start=follow.capture_ns[pairing.late[0]],
                end=follow.capture_ns[pairing.late[-1]],
                stream_id=str(follow.key),
                count=len(pairing.late),
            )


def _delay_series(pairing: Pairing) -> Iterator[MetricSeries]:
    """Follow_Up delay after its Sync, at the Sync's capture time."""
    if not pairing.delays:
        return
    sync = pairing.sync
    yield MetricSeries.build(
        Metric.FUP_DELAY,
        stream_subject(sync.key),
        pairing.interval,
        times=(sync.capture_ns[index] for index in pairing.delayed),
        values=pairing.delays,
        frames=(sync.frame_no[index] for index in pairing.delayed),
    )


def _events(pairing: Pairing) -> Iterator[PointEvent]:
    """One event per two-step Sync without Follow_Up and per Follow_Up captured after the next Sync."""
    sync, follow = pairing.sync, pairing.follow_up
    subject = stream_subject(sync.key)
    for index in pairing.missing:
        yield point_event(
            FindingCode.TWO_STEP_FUP_MISSING,
            subject,
            sync.capture_ns[index],
            sync.frame_no[index],
            nominal_ns=pairing.interval,
        )
    if follow is not None:
        for index in pairing.late:
            yield point_event(
                FindingCode.TWO_STEP_FUP_LATE,
                subject,
                follow.capture_ns[index],
                follow.frame_no[index],
                nominal_ns=pairing.interval,
            )


def _summary(pairings: list[Pairing], follow_ups: list[Stream]) -> str:
    parts = []
    for pairing in pairings:
        if not pairing.two_step:
            parts.append("one-step" if not pairing.flagless else "one-step with Follow_Up")
            continue
        text = f"two-step, {len(pairing.delays)}/{pairing.two_step} Follow_Up"
        if pairing.orphans:
            text += f", {len(pairing.orphans)} without Sync"
        if pairing.late:
            text += f", {len(pairing.late)} late"
        if pairing.delays:
            ordered = sorted(pairing.delays)
            text += f", delay p50 {format_duration(median(ordered))} p99 {format_duration(percentile(ordered, 0.99))}"
        parts.append(text)
    if follow_ups:
        parts.append(f"{messages(sum(stream.count for stream in follow_ups), 'Follow_Up')} without Sync stream")
    unique = list(dict.fromkeys(parts))
    if len(unique) > SUMMARY_PARTS:
        return f"{len(pairings)} Sync streams: " + "; ".join(unique[:SUMMARY_PARTS]) + "; ..."
    return "; ".join(unique)
