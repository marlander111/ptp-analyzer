"""A8 delay_p2p: Pdelay_Req ↔ Pdelay_Resp ↔ Pdelay_Resp_Follow_Up per requesting port (design §7.5).

Turnaround (t3 - t2) comes from the responder's timestamps: two-step responders report t2 in Pdelay_Resp and t3
in Pdelay_Resp_Follow_Up, one-step responders put the turnaround into the Pdelay_Resp correctionField; the
correctionFields of both responses are added in every case (IEEE 1588-2019 11.4.2).
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import ClassVar

from ptp_analyzer.analysis.base import AnalysisContext, AnalyzerResult
from ptp_analyzer.analysis.checks import CheckResult
from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.evidence import make_finding, median, messages, percentile, plural
from ptp_analyzer.analysis.exchanges import (
    EARLY_TOLERANCE_NS,
    RequestInterval,
    long_pauses,
    request_events,
    request_interval,
    response_window,
)
from ptp_analyzer.analysis.matching import Event, match_by_sequence
from ptp_analyzer.analysis.subjects import point_event, port_subject
from ptp_analyzer.codec.enums import Flag, MessageType
from ptp_analyzer.codec.messages import PortIdentity
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.model.series import Metric, MetricSeries, PointEvent
from ptp_analyzer.model.time import format_duration
from ptp_analyzer.profiles.builtin import DEFAULT_P2P, Profile, RateRange
from ptp_analyzer.streams.sessions import PortActivity

CORRECTION_SCALE = 1 << 16

type GroupKey = tuple[int, int, PortIdentity]


@dataclass(frozen=True, slots=True)
class Reply:
    """One Pdelay_Resp or Pdelay_Resp_Follow_Up with what the turnaround needs."""

    responder: PortIdentity
    two_step: bool
    timestamp_ns: int
    correction_scaled: int


@dataclass(slots=True)
class LinkExchanges:
    requests: list[Event]
    interval: RequestInterval | None
    judged: int = 0
    answered: int = 0
    responders: set[PortIdentity] = field(default_factory=set)
    missing: list[Event] = field(default_factory=list)
    orphans: list[Event] = field(default_factory=list)
    multiple: list[Event] = field(default_factory=list)
    late: list[tuple[Event, int]] = field(default_factory=list)
    missing_follow_up: list[Event] = field(default_factory=list)
    negative: list[tuple[Event, int]] = field(default_factory=list)
    response_times: list[int] = field(default_factory=list)
    answered_requests: list[Event] = field(default_factory=list)
    """The request of each entry in ``response_times``."""
    turnarounds: list[int] = field(default_factory=list)
    turnaround_events: list[Event] = field(default_factory=list)
    """The Pdelay_Resp of each entry in ``turnarounds``."""
    pauses: list[tuple[Event, Event]] = field(default_factory=list)


def _collect(
    context: AnalysisContext, message: MessageType
) -> tuple[dict[GroupKey, list[Event]], list[Reply], dict[GroupKey, set[PortIdentity]]]:
    """Responses per (domain, sdo, requester) with ``tag`` indexing the returned replies."""
    events: dict[GroupKey, list[Event]] = {}
    replies: list[Reply] = []
    senders: dict[GroupKey, set[PortIdentity]] = {}
    for port in context.topology.ports:
        for stream in port.stream(message):
            for i in range(stream.count):
                requester = context.streams.ports[stream.requester[i]]
                key = (port.key.domain, port.key.major_sdo_id, requester)
                events.setdefault(key, []).append(
                    Event(stream.capture_ns[i], stream.sequence_id[i], stream.frame_no[i], len(replies))
                )
                replies.append(
                    Reply(
                        port.key.port,
                        bool(stream.flags[i] & Flag.TWO_STEP),
                        stream.timestamp_ns[i],
                        stream.correction_scaled[i],
                    )
                )
                senders.setdefault(key, set()).add(port.key.port)
    return events, replies, senders


class DelayP2PAnalyzer:
    name: ClassVar[str] = "delay_p2p"
    title: ClassVar[str] = "Peer delay exchanges"

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        responses, replies, responders = _collect(context, MessageType.PDELAY_RESP)
        follow_ups, follow_replies, _ = _collect(context, MessageType.PDELAY_RESP_FOLLOW_UP)
        requesters = {
            (port.key.domain, port.key.major_sdo_id, port.key.port)
            for port in context.topology.ports
            if port.stream(MessageType.PDELAY_REQ)
        }
        findings: list[Finding] = []
        checks: list[CheckResult] = []
        series: list[MetricSeries] = []
        events: list[PointEvent] = []
        for port in context.topology.ports:
            key = (port.key.domain, port.key.major_sdo_id, port.key.port)
            requesting = key in requesters
            unknown = self._unknown_requesters(port, responses, replies, requesters)
            if not requesting and unknown is None:
                continue
            assigned = context.profile_for(port.key.domain, port.key.major_sdo_id)
            profile = assigned or DEFAULT_P2P
            own: list[Finding] = []
            summary = ""
            if requesting:
                exchanges = self._link(
                    context,
                    port,
                    profile,
                    rate=assigned.rates.pdelay_req if assigned is not None else None,
                    responses=(responses.get(key, []), replies),
                    follow_ups=(follow_ups.get(key, []), follow_replies),
                )
                exchanges.responders = responders.get(key, set())
                own.extend(self._findings(port, exchanges, profile))
                summary = _summary(exchanges)
                series.extend(_link_series(port, exchanges))
                events.extend(_link_events(port, exchanges))
            if unknown is not None:
                own.append(unknown)
                summary = "; ".join(part for part in (summary, "answers ports not in the capture") if part)
            findings.extend(own)
            checks.append(CheckResult(self.name, port.key, summary, tuple(own)))
        return AnalyzerResult(tuple(findings), tuple(checks), tuple(series), tuple(events))

    def _link(
        self,
        context: AnalysisContext,
        port: PortActivity,
        profile: Profile,
        *,
        rate: RateRange | None,
        responses: tuple[list[Event], list[Reply]],
        follow_ups: tuple[list[Event], list[Reply]],
    ) -> LinkExchanges:
        streams = port.stream(MessageType.PDELAY_REQ)
        requests = request_events(streams)
        declared = next(
            (value for value in (stream.dominant_log_interval() for stream in streams) if value is not None), None
        )
        interval = request_interval(requests, granted=None, declared=declared, rate=rate)
        nominal = interval.nominal if interval is not None else None
        result = LinkExchanges(requests, interval)
        window = response_window(nominal)
        accounting = context.streams.accounting
        last_judged = (accounting.last_ns or 0) - (nominal or window)
        first_judged = (accounting.first_ns or 0) + window
        events, replies = responses
        matching = match_by_sequence(requests, events, before_ns=EARLY_TOLERANCE_NS, after_ns=window)
        result.judged = sum(1 for event in requests if event.capture_ns <= last_judged)
        result.missing = [event for event in matching.unanswered if event.capture_ns <= last_judged]
        result.orphans = [event for event in matching.orphans if event.capture_ns >= first_judged]
        two_step: dict[PortIdentity, list[Event]] = {}
        for request, found in matching.matched:
            result.answered += 1
            if len({replies[event.tag].responder for event in found}) > 1:
                result.multiple.append(request)
            first = found[0]
            elapsed = first.capture_ns - request.capture_ns
            result.response_times.append(elapsed)
            result.answered_requests.append(request)
            if nominal is not None and elapsed > nominal:
                result.late.append((request, elapsed))
            reply = replies[first.tag]
            if reply.two_step:
                two_step.setdefault(reply.responder, []).append(first)
            else:
                self._turnaround(result, first, reply.correction_scaled / CORRECTION_SCALE)
        self._follow_ups(result, two_step, replies, follow_ups, window=window, last_judged=last_judged)
        if nominal is not None:
            result.pauses = long_pauses(requests, round((2 + profile.interval_tolerance) * nominal))
        return result

    def _follow_ups(
        self,
        result: LinkExchanges,
        two_step: dict[PortIdentity, list[Event]],
        replies: list[Reply],
        follow_ups: tuple[list[Event], list[Reply]],
        *,
        window: int,
        last_judged: int,
    ) -> None:
        events, follow_replies = follow_ups
        for responder, answers in two_step.items():
            candidates = [event for event in events if follow_replies[event.tag].responder == responder]
            matching = match_by_sequence(answers, candidates, before_ns=EARLY_TOLERANCE_NS, after_ns=window)
            result.missing_follow_up.extend(event for event in matching.unanswered if event.capture_ns <= last_judged)
            for answer, found in matching.matched:
                reply, follow = replies[answer.tag], follow_replies[found[0].tag]
                difference = (
                    follow.timestamp_ns - reply.timestamp_ns if reply.timestamp_ns and follow.timestamp_ns else 0
                )
                corrections = (reply.correction_scaled + follow.correction_scaled) / CORRECTION_SCALE
                self._turnaround(result, answer, difference + corrections)

    @staticmethod
    def _turnaround(result: LinkExchanges, event: Event, value: float) -> None:
        turnaround = round(value)
        result.turnarounds.append(turnaround)
        result.turnaround_events.append(event)
        if turnaround < 0:
            result.negative.append((event, turnaround))

    def _findings(self, port: PortActivity, exchanges: LinkExchanges, profile: Profile) -> Iterator[Finding]:
        label = f"port {port.key.port}"
        stream_id = str(port.stream(MessageType.PDELAY_REQ)[0].key)
        nominal = exchanges.interval.nominal if exchanges.interval is not None else None

        def finding(code: FindingCode, message: str, events: list[Event], **data: object) -> Finding:
            return make_finding(
                code,
                self.name,
                f"{label}: {message}",
                frames=[event.frame_no for event in events],
                start=events[0].capture_ns,
                end=events[-1].capture_ns,
                stream_id=stream_id,
                **data,
            )

        if exchanges.missing and not exchanges.answered:
            yield finding(
                FindingCode.PDELAY_NONE,
                f"none of {messages(len(exchanges.requests), 'Pdelay_Req')} answered (no peer delay measurement, "
                "or the responses are not visible at this capture point)",
                exchanges.requests,
                count=len(exchanges.requests),
            )
        elif exchanges.missing:
            yield finding(
                FindingCode.PDELAY_RESP_MISSING,
                f"{len(exchanges.missing)} of {messages(exchanges.judged, 'Pdelay_Req')} without Pdelay_Resp",
                exchanges.missing,
                count=len(exchanges.missing),
            )
        if exchanges.orphans:
            yield finding(
                FindingCode.PDELAY_ORPHAN,
                f"{messages(len(exchanges.orphans), 'Pdelay_Resp')} for Pdelay_Req not in the capture",
                exchanges.orphans,
                count=len(exchanges.orphans),
            )
        if exchanges.multiple:
            names = ", ".join(sorted(str(responder) for responder in exchanges.responders))
            yield finding(
                FindingCode.PDELAY_MULTIPLE_RESPONDERS,
                f"{messages(len(exchanges.multiple), 'Pdelay_Req')} answered by more than one port ({names}): "
                "the link is not point-to-point (a device without peer delay support in between?)",
                exchanges.multiple,
            )
        if exchanges.missing_follow_up:
            events = sorted(exchanges.missing_follow_up, key=lambda event: event.capture_ns)
            yield finding(
                FindingCode.PDELAY_FUP_MISSING,
                f"{messages(len(events), 'two-step Pdelay_Resp')} without Pdelay_Resp_Follow_Up",
                events,
                count=len(events),
            )
        if exchanges.late and nominal is not None:
            worst = max(elapsed for _, elapsed in exchanges.late)
            yield finding(
                FindingCode.PDELAY_RESP_LATE,
                f"{messages(len(exchanges.late), 'Pdelay_Resp')} later than the request interval "
                f"{format_duration(nominal)} (worst {format_duration(worst)})",
                [request for request, _ in exchanges.late],
                worst_ns=worst,
            )
        if exchanges.negative:
            worst = min(value for _, value in exchanges.negative)
            yield finding(
                FindingCode.PDELAY_TURNAROUND_NEGATIVE,
                f"{plural(len(exchanges.negative), 'exchange')} with negative responder turnaround (t3 < t2, "
                f"worst {format_duration(worst)}): responder timestamps are wrong",
                [event for event, _ in exchanges.negative],
                worst_ns=worst,
            )
        if exchanges.pauses and nominal is not None:
            gaps = [b.capture_ns - a.capture_ns for a, b in exchanges.pauses]
            limit = (2 + profile.interval_tolerance) * nominal
            yield make_finding(
                FindingCode.PDELAY_REQ_GAP,
                self.name,
                f"{label}: {plural(len(gaps), 'pause')} between Pdelay_Req longer than "
                f"{format_duration(round(limit))} ({2 + profile.interval_tolerance:g} x {format_duration(nominal)}), "
                f"longest {format_duration(max(gaps))}",
                frames=[b.frame_no for _, b in exchanges.pauses],
                start=exchanges.pauses[0][0].capture_ns,
                end=exchanges.pauses[-1][1].capture_ns,
                stream_id=stream_id,
                pauses=len(gaps),
                longest_ns=max(gaps),
            )

    def _unknown_requesters(
        self,
        port: PortActivity,
        responses: dict[GroupKey, list[Event]],
        replies: list[Reply],
        requesters: set[GroupKey],
    ) -> Finding | None:
        unknown = sorted(
            (
                event
                for key, events in responses.items()
                if key not in requesters and key[:2] == (port.key.domain, port.key.major_sdo_id)
                for event in events
                if replies[event.tag].responder == port.key.port
            ),
            key=lambda event: event.capture_ns,
        )
        if not unknown:
            return None
        names = sorted(
            {
                str(key[2])
                for key, events in responses.items()
                if key not in requesters and any(replies[event.tag].responder == port.key.port for event in events)
            }
        )
        return make_finding(
            FindingCode.PDELAY_ORPHAN,
            self.name,
            f"port {port.key.port}: {messages(len(unknown), 'Pdelay_Resp')} to {', '.join(names)} whose Pdelay_Req "
            "is not in the capture",
            frames=[event.frame_no for event in unknown],
            start=unknown[0].capture_ns,
            end=unknown[-1].capture_ns,
            stream_id=str(port.stream(MessageType.PDELAY_RESP)[0].key),
            count=len(unknown),
        )


def _link_series(port: PortActivity, exchanges: LinkExchanges) -> Iterator[MetricSeries]:
    """Pdelay response times (at the request) and responder turnarounds t3 - t2 (at the response)."""
    if exchanges.interval is None:
        return
    nominal = exchanges.interval.nominal
    subject = port_subject("peer", port.key, str(port.stream(MessageType.PDELAY_REQ)[0].key))
    for metric, events, values in (
        (Metric.PDELAY_TURNAROUND, exchanges.answered_requests, exchanges.response_times),
        (Metric.PDELAY_RESPONDER, exchanges.turnaround_events, exchanges.turnarounds),
    ):
        if values:
            yield MetricSeries.build(
                metric,
                subject,
                nominal,
                times=(event.capture_ns for event in events),
                values=values,
                frames=(event.frame_no for event in events),
            )


def _link_events(port: PortActivity, exchanges: LinkExchanges) -> Iterator[PointEvent]:
    """One event per unanswered request (unless none is answered), missing Follow_Up, late response, negative
    turnaround and long pause."""
    nominal = exchanges.interval.nominal if exchanges.interval is not None else None
    subject = port_subject("peer", port.key, str(port.stream(MessageType.PDELAY_REQ)[0].key))
    singles: list[tuple[FindingCode, list[Event]]] = [
        (FindingCode.PDELAY_FUP_MISSING, exchanges.missing_follow_up),
    ]
    if exchanges.answered:
        singles.append((FindingCode.PDELAY_RESP_MISSING, exchanges.missing))
    for code, items in singles:
        for event in items:
            yield point_event(code, subject, event.capture_ns, event.frame_no, nominal_ns=nominal)
    for code, valued in (
        (FindingCode.PDELAY_TURNAROUND_NEGATIVE, exchanges.negative),
        (FindingCode.PDELAY_RESP_LATE, exchanges.late if nominal is not None else []),
    ):
        for event, value in valued:
            yield point_event(code, subject, event.capture_ns, event.frame_no, nominal_ns=nominal, value=value)
    if nominal is not None:
        for before, after in exchanges.pauses:
            yield point_event(
                FindingCode.PDELAY_REQ_GAP,
                subject,
                after.capture_ns,
                after.frame_no,
                nominal_ns=nominal,
                value=after.capture_ns - before.capture_ns,
                start_ns=before.capture_ns,
            )


def _summary(exchanges: LinkExchanges) -> str:
    count = len(exchanges.requests)
    interval = exchanges.interval
    text = f"Pdelay_Req {count}"
    if interval is not None:
        text += (
            f" (log {interval.log_interval} {interval.source})"
            if interval.log_interval is not None
            else f" (every {format_duration(interval.nominal)} measured)"
        )
    if exchanges.responders:
        text += " -> " + ", ".join(sorted(str(responder) for responder in exchanges.responders))
    text += f", {exchanges.answered}/{count} answered"
    if exchanges.response_times:
        ordered = sorted(exchanges.response_times)
        text += f", response p99 {format_duration(percentile(ordered, 0.99))}"
    if exchanges.turnarounds:
        text += f", turnaround p50 {format_duration(median(exchanges.turnarounds))}"
    return text
