"""A7 delay_e2e: Delay_Req ↔ Delay_Resp per slave port (answers, response time, slave transmission timing).

Responses are paired by (requestingPortIdentity, sequenceId) from any master of the domain, so a mirror port
with several masters and slaves keeps every exchange apart. The slave's transmission is judged against the
logMinDelayReqInterval its master grants in Delay_Resp.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from itertools import pairwise
from typing import ClassVar

from ptp_analyzer.analysis.base import AnalysisContext, AnalyzerResult
from ptp_analyzer.analysis.checks import CheckResult
from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.evidence import make_finding, median, messages, percentile, plural
from ptp_analyzer.analysis.exchanges import (
    EARLY_TOLERANCE_NS,
    IntervalSource,
    RequestInterval,
    long_pauses,
    longest_pause,
    mean_interval,
    request_events,
    request_interval,
    response_window,
)
from ptp_analyzer.analysis.matching import Event, match_by_sequence
from ptp_analyzer.analysis.subjects import point_event, port_subject
from ptp_analyzer.codec.enums import MessageType
from ptp_analyzer.codec.messages import PortIdentity
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.model.series import Metric, MetricSeries, PointEvent
from ptp_analyzer.model.time import format_duration
from ptp_analyzer.profiles.builtin import DEFAULT_E2E, Profile, RateRange
from ptp_analyzer.streams.sessions import PortActivity, Role

type GroupKey = tuple[int, int, PortIdentity]
"""(domain, majorSdoId, requesting port)."""


@dataclass(slots=True)
class SlaveExchanges:
    requests: list[Event]
    interval: RequestInterval | None
    judged: int = 0
    answered: int = 0
    missing: list[Event] = field(default_factory=list)
    orphans: list[Event] = field(default_factory=list)
    duplicates: list[Event] = field(default_factory=list)
    multiple: list[Event] = field(default_factory=list)
    late: list[tuple[Event, int]] = field(default_factory=list)
    response_times: list[int] = field(default_factory=list)
    answered_requests: list[Event] = field(default_factory=list)
    """The request of each entry in ``response_times``."""
    pauses: list[tuple[Event, Event]] = field(default_factory=list)
    mean: float | None = None


class DelayE2EAnalyzer:
    name: ClassVar[str] = "delay_e2e"
    title: ClassVar[str] = "Delay_Req / Delay_Resp exchanges"

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        masters = [port for port in context.topology.ports if port.stream(MessageType.DELAY_RESP)]
        responses: dict[GroupKey, list[Event]] = {}
        for index, master in enumerate(masters):
            for stream in master.stream(MessageType.DELAY_RESP):
                for i in range(stream.count):
                    requester = context.streams.ports[stream.requester[i]]
                    key = (master.key.domain, master.key.major_sdo_id, requester)
                    responses.setdefault(key, []).append(
                        Event(stream.capture_ns[i], stream.sequence_id[i], stream.frame_no[i], index)
                    )
        slaves = {
            (port.key.domain, port.key.major_sdo_id, port.key.port)
            for port in context.topology.ports
            if Role.SLAVE in port.roles
        }
        findings: list[Finding] = []
        checks: list[CheckResult] = []
        series: list[MetricSeries] = []
        events: list[PointEvent] = []
        for port in context.topology.ports:
            is_slave = Role.SLAVE in port.roles
            is_master = port in masters
            if not is_slave and not is_master:
                continue
            assigned = context.profile_for(port.key.domain, port.key.major_sdo_id)
            profile = assigned or DEFAULT_E2E
            own: list[Finding] = []
            parts: list[str] = []
            if is_slave:
                key = (port.key.domain, port.key.major_sdo_id, port.key.port)
                rate = assigned.rates.delay_req if assigned is not None else None
                exchanges = self._slave(context, port, responses.get(key, []), profile, rate=rate)
                own.extend(self._slave_findings(port, exchanges, masters, profile))
                parts.append(_slave_summary(port, exchanges))
                series.extend(_slave_series(port, exchanges))
                events.extend(_slave_events(port, exchanges))
            if is_master:
                served = {k: v for k, v in responses.items() if any(masters[e.tag] is port for e in v)}
                own.extend(self._unknown_requesters(port, served, slaves, masters))
                parts.append(_master_summary(port))
            findings.extend(own)
            checks.append(CheckResult(self.name, port.key, "; ".join(parts), tuple(own)))
        return AnalyzerResult(tuple(findings), tuple(checks), tuple(series), tuple(events))

    def _slave(
        self,
        context: AnalysisContext,
        port: PortActivity,
        responses: list[Event],
        profile: Profile,
        *,
        rate: RateRange | None,
    ) -> SlaveExchanges:
        """``profile`` supplies tolerances; ``rate`` is the assigned profile's Delay_Req rate (``None``: unknown)."""
        requests = request_events(port.stream(MessageType.DELAY_REQ))
        interval = request_interval(requests, granted=port.log_min_delay_req, declared=None, rate=rate)
        nominal = interval.nominal if interval is not None else None
        result = SlaveExchanges(requests, interval)
        window = response_window(nominal)
        matching = match_by_sequence(requests, responses, before_ns=EARLY_TOLERANCE_NS, after_ns=window)
        accounting = context.streams.accounting
        last_judged = (accounting.last_ns or 0) - (nominal or window)
        first_judged = (accounting.first_ns or 0) + window
        result.judged = sum(1 for event in requests if event.capture_ns <= last_judged)
        result.missing = [event for event in matching.unanswered if event.capture_ns <= last_judged]
        result.orphans = [event for event in matching.orphans if event.capture_ns >= first_judged]
        for request, found in matching.matched:
            result.answered += 1
            by_master: dict[int, int] = {}
            for response in found:
                by_master[response.tag] = by_master.get(response.tag, 0) + 1
            if len(by_master) > 1:
                result.multiple.append(request)
            if any(count > 1 for count in by_master.values()):
                result.duplicates.append(request)
            elapsed = found[0].capture_ns - request.capture_ns
            result.response_times.append(elapsed)
            result.answered_requests.append(request)
            if nominal is not None and elapsed > nominal:
                result.late.append((request, elapsed))
        if nominal is not None:
            result.pauses = long_pauses(requests, round((2 + profile.interval_tolerance) * nominal))
            if interval is not None and interval.source is not IntervalSource.MEASURED:
                result.mean = mean_interval(requests)
        return result

    def _slave_findings(
        self, port: PortActivity, exchanges: SlaveExchanges, masters: list[PortActivity], profile: Profile
    ) -> Iterator[Finding]:
        label = f"slave {port.key.port}"
        stream_id = str(port.stream(MessageType.DELAY_REQ)[0].key)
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
                FindingCode.DRESP_NONE,
                f"none of {messages(len(exchanges.requests), 'Delay_Req')} answered (no delay measurement possible, "
                "or the responses are not visible at this capture point)",
                exchanges.requests,
                count=len(exchanges.requests),
            )
        elif exchanges.missing:
            yield finding(
                FindingCode.DRESP_MISSING,
                f"{len(exchanges.missing)} of {messages(exchanges.judged, 'Delay_Req')} without Delay_Resp",
                exchanges.missing,
                count=len(exchanges.missing),
            )
        if exchanges.orphans:
            yield finding(
                FindingCode.DRESP_ORPHAN,
                f"{messages(len(exchanges.orphans), 'Delay_Resp')} for Delay_Req not in the capture",
                exchanges.orphans,
                count=len(exchanges.orphans),
            )
        if exchanges.duplicates:
            yield finding(
                FindingCode.DRESP_DUPLICATE,
                f"{messages(len(exchanges.duplicates), 'Delay_Req')} answered more than once by the same master",
                exchanges.duplicates,
            )
        if exchanges.multiple:
            yield finding(
                FindingCode.DRESP_MULTIPLE_MASTERS,
                f"{messages(len(exchanges.multiple), 'Delay_Req')} answered by more than one master",
                exchanges.multiple,
            )
        if exchanges.late and nominal is not None:
            worst = max(elapsed for _, elapsed in exchanges.late)
            yield finding(
                FindingCode.DRESP_LATE,
                f"{messages(len(exchanges.late), 'Delay_Resp')} later than the request interval "
                f"{format_duration(nominal)} (worst {format_duration(worst)})",
                [request for request, _ in exchanges.late],
                worst_ns=worst,
            )
        if exchanges.pauses and nominal is not None:
            gaps = [b.capture_ns - a.capture_ns for a, b in exchanges.pauses]
            limit = (2 + profile.interval_tolerance) * nominal
            yield make_finding(
                FindingCode.DREQ_GAP,
                self.name,
                f"{label}: {plural(len(gaps), 'pause')} between Delay_Req longer than {format_duration(round(limit))} "
                f"({2 + profile.interval_tolerance:g} x {format_duration(nominal)}), longest "
                f"{format_duration(max(gaps))}",
                frames=[b.frame_no for _, b in exchanges.pauses],
                start=exchanges.pauses[0][0].capture_ns,
                end=exchanges.pauses[-1][1].capture_ns,
                stream_id=stream_id,
                pauses=len(gaps),
                longest_ns=max(gaps),
            )
        if exchanges.mean is not None and nominal is not None:
            ratio = exchanges.mean / nominal
            code = None
            if ratio < 1 - profile.interval_tolerance:
                code = FindingCode.DREQ_RATE_HIGH
            elif ratio > 1 + profile.interval_tolerance:
                code = FindingCode.DREQ_RATE_LOW
            if code is not None:
                events = exchanges.requests
                yield finding(
                    code,
                    f"mean Delay_Req interval {format_duration(round(exchanges.mean))} where "
                    f"{format_duration(nominal)} is {exchanges.interval.source if exchanges.interval else ''}",
                    [events[0], events[-1]],
                    mean_ns=round(exchanges.mean),
                )

    def _unknown_requesters(
        self,
        port: PortActivity,
        served: dict[GroupKey, list[Event]],
        slaves: set[GroupKey],
        masters: list[PortActivity],
    ) -> Iterator[Finding]:
        unknown = sorted(
            (
                event
                for key, events in served.items()
                if key not in slaves
                for event in events
                if masters[event.tag] is port
            ),
            key=lambda event: event.capture_ns,
        )
        if not unknown:
            return
        requesters = sorted({str(key[2]) for key in served if key not in slaves})
        yield make_finding(
            FindingCode.DRESP_ORPHAN,
            self.name,
            f"master {port.key.port}: {messages(len(unknown), 'Delay_Resp')} to {', '.join(requesters)} "
            "whose Delay_Req is not in the capture",
            frames=[event.frame_no for event in unknown],
            start=unknown[0].capture_ns,
            end=unknown[-1].capture_ns,
            stream_id=str(port.stream(MessageType.DELAY_RESP)[0].key),
            count=len(unknown),
        )


def _slave_series(port: PortActivity, exchanges: SlaveExchanges) -> Iterator[MetricSeries]:
    """Delay_Req transmission gaps (at the later request) and Delay_Resp response times (at the request)."""
    if exchanges.interval is None:
        return
    nominal = exchanges.interval.nominal
    subject = port_subject("slave", port.key, str(port.stream(MessageType.DELAY_REQ)[0].key))
    later = exchanges.requests[1:]
    if later:
        yield MetricSeries.build(
            Metric.DREQ_GAP,
            subject,
            nominal,
            times=(request.capture_ns for request in later),
            values=(b.capture_ns - a.capture_ns for a, b in pairwise(exchanges.requests)),
            frames=(request.frame_no for request in later),
        )
    if exchanges.response_times:
        answered = exchanges.answered_requests
        yield MetricSeries.build(
            Metric.DRESP_TURNAROUND,
            subject,
            nominal,
            times=(request.capture_ns for request in answered),
            values=exchanges.response_times,
            frames=(request.frame_no for request in answered),
        )


def _slave_events(port: PortActivity, exchanges: SlaveExchanges) -> Iterator[PointEvent]:
    """One event per unanswered request (unless none is answered), late response and long pause."""
    nominal = exchanges.interval.nominal if exchanges.interval is not None else None
    subject = port_subject("slave", port.key, str(port.stream(MessageType.DELAY_REQ)[0].key))
    if exchanges.answered:
        for request in exchanges.missing:
            yield point_event(
                FindingCode.DRESP_MISSING, subject, request.capture_ns, request.frame_no, nominal_ns=nominal
            )
    if nominal is None:
        return
    for request, elapsed in exchanges.late:
        yield point_event(
            FindingCode.DRESP_LATE, subject, request.capture_ns, request.frame_no, nominal_ns=nominal, value=elapsed
        )
    for before, after in exchanges.pauses:
        yield point_event(
            FindingCode.DREQ_GAP,
            subject,
            after.capture_ns,
            after.frame_no,
            nominal_ns=nominal,
            value=after.capture_ns - before.capture_ns,
            start_ns=before.capture_ns,
        )


def _slave_summary(port: PortActivity, exchanges: SlaveExchanges) -> str:
    count = len(exchanges.requests)
    interval = exchanges.interval
    text = f"Delay_Req {count}"
    if interval is not None:
        if interval.log_interval is not None:
            text += f" (log {interval.log_interval} {interval.source})"
        else:
            text += f" (every {format_duration(interval.nominal)} measured)"
    text += f", {exchanges.answered}/{count} answered"
    if exchanges.response_times:
        ordered = sorted(exchanges.response_times)
        text += f", response p50 {format_duration(median(ordered))} p99 {format_duration(percentile(ordered, 0.99))}"
    if count > 1:
        text += f", longest pause {format_duration(longest_pause(exchanges.requests))}"
    return text


def _master_summary(port: PortActivity) -> str:
    return f"Delay_Resp {port.count(MessageType.DELAY_RESP)} to {plural(len(port.served), 'port')}"
