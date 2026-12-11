"""A2 announce: grandmaster changes and Announce content events with their meaning (design §7.5).

Grandmaster changes are judged per domain: each Announce stream is cut into activity segments (a pause longer
than the receipt timeout, or a new grandmasterIdentity, starts a segment). Segments of different grandmasters
that follow each other are a change; segments that overlap for longer than the receipt timeout mean several
grandmasters announced at once (e.g. a mirror port seeing two masters), which is reported without changes.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from itertools import pairwise
from typing import ClassVar

from ptp_analyzer.analysis.base import AnalysisContext, AnalyzerResult
from ptp_analyzer.analysis.checks import CheckResult
from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.evidence import interval_ns, make_finding, median_step, usable_log
from ptp_analyzer.analysis.subjects import point_event, stream_subject
from ptp_analyzer.codec.enums import Flag, MessageType, describe_clock_class, describe_time_source
from ptp_analyzer.codec.messages import PortIdentity, clock_identity_text
from ptp_analyzer.model.findings import Finding, Severity
from ptp_analyzer.model.series import PointEvent, Subject
from ptp_analyzer.model.time import format_duration
from ptp_analyzer.profiles.builtin import IEEE1588_CLOCK_CLASSES, ClockCategory, ClockClassPolicy, Profile
from ptp_analyzer.streams.sessions import PortActivity
from ptp_analyzer.streams.store import AnnounceChange, AnnounceState, Stream

DEFAULT_RECEIPT_TIMEOUT = 3
EVENTS_IN_MESSAGE = 3
CLASSES_IN_SUMMARY = 6
SILENCE_FACTOR = 1.5
"""A pause before a new grandmaster is worth mentioning when it exceeds 1.5 Announce intervals."""
_TRACEABLE = Flag.TIME_TRACEABLE | Flag.FREQUENCY_TRACEABLE
_LEAP = Flag.LEAP_61 | Flag.LEAP_59
_UNEXPECTED_RANK = 4
_CATEGORY_CODES = {
    ClockCategory.HOLDOVER: FindingCode.ANNOUNCE_CLOCK_CLASS_HOLDOVER,
    ClockCategory.DEGRADED: FindingCode.ANNOUNCE_CLOCK_CLASS_DEGRADED,
    ClockCategory.DEFAULT: FindingCode.ANNOUNCE_CLOCK_CLASS_DEFAULT,
}


@dataclass(frozen=True, slots=True)
class Segment:
    """A run of Announce messages from one stream with one grandmaster and no pause beyond the timeout."""

    stream: Stream
    port: PortIdentity
    grandmaster: bytes
    first_frame: int
    last_frame: int
    start_ns: int
    end_ns: int
    interval_ns: int


@dataclass(slots=True)
class _Event:
    frame_no: int
    capture_ns: int
    text: str


@dataclass(slots=True)
class _Events:
    by_code: dict[FindingCode, list[_Event]] = field(default_factory=dict)

    def add(self, code: FindingCode, change: AnnounceChange, text: str) -> None:
        self.by_code.setdefault(code, []).append(_Event(change.frame_no, change.capture_ns, text))


def _nominal(stream: Stream) -> int | None:
    log = usable_log(stream.dominant_log_interval())
    return interval_ns(log) if log is not None else median_step(stream.capture_ns)


def announce_segments(stream: Stream, receipt_timeout: int) -> list[Segment]:
    """Cut one Announce stream at pauses longer than ``receipt_timeout`` intervals and at grandmaster changes."""
    if not stream.count:
        return []
    nominal = _nominal(stream) or 0
    limit = receipt_timeout * nominal if nominal else None
    grandmasters = {change.frame_no: change.state.grandmaster_identity for change in stream.announce_changes}
    segments: list[Segment] = []
    start = 0
    current = grandmasters[stream.frame_no[0]]

    def close(end: int) -> None:
        segments.append(
            Segment(
                stream,
                stream.key.source,
                current,
                stream.frame_no[start],
                stream.frame_no[end],
                stream.capture_ns[start],
                stream.capture_ns[end],
                nominal,
            )
        )

    for index in range(1, stream.count):
        gm = grandmasters.get(stream.frame_no[index], current)
        pause = stream.capture_ns[index] - stream.capture_ns[index - 1]
        if gm != current or (limit is not None and pause > limit):
            close(index - 1)
            start, current = index, gm
    close(stream.count - 1)
    return segments


def merged_states(streams: Iterable[Stream]) -> list[AnnounceChange]:
    """Announce contents of one port over time, across its (unicast) streams, without consecutive repeats."""
    changes = sorted(
        (change for stream in streams for change in stream.announce_changes),
        key=lambda change: (change.capture_ns, change.frame_no),
    )
    merged: list[AnnounceChange] = []
    for change in changes:
        if not merged or merged[-1].state != change.state:
            merged.append(change)
    return merged


def _class_text(value: int) -> str:
    return f"{value} ({describe_clock_class(value)})"


def _rank(category: ClockCategory | None) -> int:
    return _UNEXPECTED_RANK if category is None else category.rank


class AnnounceAnalyzer:
    name: ClassVar[str] = "announce"
    title: ClassVar[str] = "Grandmaster and Announce content"

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        findings: list[Finding] = []
        point_events: list[PointEvent] = []
        attached: dict[tuple[int, int, PortIdentity], list[Finding]] = {}
        groups: dict[tuple[int, int], list[PortActivity]] = {}
        for port in context.topology.ports:
            if port.stream(MessageType.ANNOUNCE):
                groups.setdefault((port.key.domain, port.key.major_sdo_id), []).append(port)
        for (domain, sdo), ports in groups.items():
            profile = context.profile_for(domain, sdo)
            timeout = profile.receipt_timeout if profile is not None else DEFAULT_RECEIPT_TIMEOUT
            for port_identity, finding in self._grandmaster_changes(domain, ports, timeout):
                findings.append(finding)
                point_events.extend(_finding_events(finding, ports))
                for port in ports if port_identity is None else [p for p in ports if p.key.port == port_identity]:
                    attached.setdefault((domain, sdo, port.key.port), []).append(finding)
        checks: list[CheckResult] = []
        for ports in groups.values():
            for port in ports:
                profile = context.profile_for(port.key.domain, port.key.major_sdo_id)
                states = merged_states(port.stream(MessageType.ANNOUNCE))
                events = self._content_events(states, profile)
                own = list(self._content_findings(port, events))
                findings.extend(own)
                point_events.extend(_content_point_events(port, events))
                point_events.extend(_condition_spans(port, states, profile))
                related = (*attached.get((port.key.domain, port.key.major_sdo_id, port.key.port), []), *own)
                checks.append(CheckResult(self.name, port.key, _summary(port, states), related))
        return AnalyzerResult(tuple(findings), tuple(checks), events=tuple(point_events))

    # -- grandmaster changes per domain ----------------------------------------------------
    def _grandmaster_changes(
        self, domain: int, ports: list[PortActivity], timeout: int
    ) -> Iterator[tuple[PortIdentity | None, Finding]]:
        segments = sorted(
            (
                segment
                for port in ports
                for stream in port.stream(MessageType.ANNOUNCE)
                for segment in announce_segments(stream, timeout)
            ),
            key=lambda segment: (segment.start_ns, segment.first_frame),
        )
        if len({segment.grandmaster for segment in segments}) < 2:
            return
        concurrent = self._concurrent(segments, timeout)
        if concurrent is not None:
            yield None, concurrent
            return
        current = segments[0]
        for segment in segments[1:]:
            if segment.grandmaster == current.grandmaster:
                if segment.end_ns > current.end_ns:
                    current = segment
                continue
            silence = segment.start_ns - current.end_ns
            yield (
                segment.port,
                make_finding(
                    FindingCode.ANNOUNCE_GM_CHANGED,
                    self.name,
                    f"domain {domain}: grandmaster changed {clock_identity_text(current.grandmaster)} -> "
                    f"{clock_identity_text(segment.grandmaster)} (announced by port {segment.port}"
                    + (
                        f", after {format_duration(silence)} without Announce"
                        if silence > SILENCE_FACTOR * segment.interval_ns
                        else ""
                    )
                    + ")",
                    frames=sorted((current.last_frame, segment.first_frame)),
                    start=current.end_ns,
                    end=segment.start_ns,
                    stream_id=str(segment.stream.key),
                    previous=clock_identity_text(current.grandmaster),
                    grandmaster=clock_identity_text(segment.grandmaster),
                ),
            )
            current = segment

    def _concurrent(self, segments: list[Segment], timeout: int) -> Finding | None:
        overlapping: list[tuple[Segment, Segment]] = []
        for index, first in enumerate(segments):
            for second in segments[index + 1 :]:
                if second.start_ns >= first.end_ns:
                    break
                if first.grandmaster == second.grandmaster:
                    continue
                overlap = min(first.end_ns, second.end_ns) - second.start_ns
                if overlap > timeout * max(first.interval_ns, second.interval_ns):
                    overlapping.append((first, second))
        if not overlapping:
            return None
        involved = sorted({(segment.grandmaster, segment.port) for pair in overlapping for segment in pair})
        names = ", ".join(f"{clock_identity_text(gm)} (port {port})" for gm, port in involved)
        first_pair = overlapping[0]
        domain = first_pair[0].stream.key.domain
        return make_finding(
            FindingCode.ANNOUNCE_MULTIPLE_GM,
            self.name,
            f"domain {domain}: {len({gm for gm, _ in involved})} grandmasters announced at the same time: {names}",
            frames=sorted({segment.first_frame for pair in overlapping for segment in pair}),
            start=first_pair[1].start_ns,
            end=min(first_pair[0].end_ns, first_pair[1].end_ns),
            grandmasters=[clock_identity_text(gm) for gm, _ in involved],
        )

    # -- Announce content per port -----------------------------------------------------------
    def _content_events(self, states: list[AnnounceChange], profile: Profile | None) -> _Events:
        policy = profile.clock_classes if profile is not None else IEEE1588_CLOCK_CLASSES
        events = _Events()
        self._initial(states[0], policy, events)
        for previous, change in pairwise(states):
            self._transition(previous.state, change, policy, events)
        if profile is not None and profile.priority1 is not None:
            wrong = [change for change in states if change.state.priority1 != profile.priority1]
            for change in wrong[:1]:
                events.add(
                    FindingCode.ANNOUNCE_PRIORITY1_PROFILE,
                    change,
                    f"priority1 {change.state.priority1} where {profile.name} requires {profile.priority1}",
                )
        return events

    def _content_findings(self, port: PortActivity, events: _Events) -> Iterator[Finding]:
        for code, items in events.by_code.items():
            if len(items) == 1:
                shown = items[0].text
            else:
                shown = "; ".join(f"{item.text} (frame {item.frame_no})" for item in items[:EVENTS_IN_MESSAGE])
            more = f"; and {len(items) - EVENTS_IN_MESSAGE} more" if len(items) > EVENTS_IN_MESSAGE else ""
            yield make_finding(
                code,
                self.name,
                f"port {port.key.port}: {shown}{more}",
                frames=[item.frame_no for item in items],
                start=items[0].capture_ns,
                end=items[-1].capture_ns,
                stream_id=str(port.stream(MessageType.ANNOUNCE)[0].key),
                count=len(items),
            )

    def _initial(self, change: AnnounceChange, policy: ClockClassPolicy, events: _Events) -> None:
        state = change.state
        category = policy.category(state.clock_class)
        if category is None:
            events.add(
                FindingCode.ANNOUNCE_CLOCK_CLASS_UNEXPECTED,
                change,
                f"clockClass {_class_text(state.clock_class)} is not defined for this profile",
            )
        elif category in _CATEGORY_CODES:
            events.add(
                _CATEGORY_CODES[category],
                change,
                f"clockClass {_class_text(state.clock_class)} since capture start",
            )
        if state.flags & Flag.SYNCHRONIZATION_UNCERTAIN:
            events.add(FindingCode.ANNOUNCE_SYNC_UNCERTAIN, change, "synchronizationUncertain set since capture start")
        if state.flags & _LEAP:
            events.add(FindingCode.ANNOUNCE_LEAP_PENDING, change, f"{_leap_text(state.flags)} announced")

    def _transition(
        self, before: AnnounceState, change: AnnounceChange, policy: ClockClassPolicy, events: _Events
    ) -> None:
        after = change.state
        self._clock_class(before, change, policy, events)
        quality = []
        if before.clock_accuracy != after.clock_accuracy:
            quality.append(f"clockAccuracy 0x{before.clock_accuracy:02X} -> 0x{after.clock_accuracy:02X}")
        if before.offset_scaled_log_variance != after.offset_scaled_log_variance:
            quality.append(
                f"offsetScaledLogVariance 0x{before.offset_scaled_log_variance:04X} -> "
                f"0x{after.offset_scaled_log_variance:04X}"
            )
        if quality:
            events.add(FindingCode.ANNOUNCE_CLOCK_QUALITY_CHANGED, change, ", ".join(quality))
        lost = before.flags & _TRACEABLE & ~after.flags
        gained = after.flags & _TRACEABLE & ~before.flags
        if lost:
            events.add(FindingCode.ANNOUNCE_TRACEABILITY_LOST, change, f"{_flag_names(lost)} cleared")
        if gained:
            events.add(FindingCode.ANNOUNCE_TRACEABILITY_RESTORED, change, f"{_flag_names(gained)} set")
        if after.flags & Flag.SYNCHRONIZATION_UNCERTAIN and not before.flags & Flag.SYNCHRONIZATION_UNCERTAIN:
            events.add(FindingCode.ANNOUNCE_SYNC_UNCERTAIN, change, "synchronizationUncertain set")
        if (before.flags ^ after.flags) & Flag.PTP_TIMESCALE:
            scale = "PTP" if after.flags & Flag.PTP_TIMESCALE else "ARB"
            events.add(FindingCode.ANNOUNCE_TIMESCALE_CHANGED, change, f"timescale changed to {scale}")
        if after.flags & _LEAP and not before.flags & _LEAP:
            events.add(FindingCode.ANNOUNCE_LEAP_PENDING, change, f"{_leap_text(after.flags)} announced")
        self._utc_offset(before, change, events)
        if (before.priority1, before.priority2) != (after.priority1, after.priority2):
            events.add(
                FindingCode.ANNOUNCE_PRIORITY_CHANGED,
                change,
                f"priority {before.priority1}/{before.priority2} -> {after.priority1}/{after.priority2}",
            )
        if before.steps_removed != after.steps_removed and before.grandmaster_identity == after.grandmaster_identity:
            events.add(
                FindingCode.ANNOUNCE_STEPS_REMOVED_CHANGED,
                change,
                f"stepsRemoved {before.steps_removed} -> {after.steps_removed}",
            )
        if before.time_source != after.time_source:
            events.add(
                FindingCode.ANNOUNCE_TIME_SOURCE_CHANGED,
                change,
                f"timeSource {describe_time_source(before.time_source)} -> {describe_time_source(after.time_source)}",
            )

    def _clock_class(
        self, before: AnnounceState, change: AnnounceChange, policy: ClockClassPolicy, events: _Events
    ) -> None:
        after = change.state
        if before.clock_class == after.clock_class:
            return
        old, new = policy.category(before.clock_class), policy.category(after.clock_class)
        text = f"clockClass {before.clock_class} -> {_class_text(after.clock_class)}"
        if new is None:
            events.add(FindingCode.ANNOUNCE_CLOCK_CLASS_UNEXPECTED, change, f"{text}, not defined for this profile")
        elif _rank(new) > _rank(old) or (_rank(new) == _rank(old) and new in _CATEGORY_CODES):
            events.add(_CATEGORY_CODES[new], change, text)
        elif _rank(new) < _rank(old):
            if new is ClockCategory.LOCKED:
                events.add(FindingCode.ANNOUNCE_CLOCK_CLASS_RECOVERED, change, text)
            else:
                events.add(_CATEGORY_CODES[new], change, f"{text} (improved)")
        else:
            events.add(FindingCode.ANNOUNCE_CLOCK_QUALITY_CHANGED, change, text)

    def _utc_offset(self, before: AnnounceState, change: AnnounceChange, events: _Events) -> None:
        after = change.state
        delta = after.current_utc_offset - before.current_utc_offset
        if not delta:
            return
        text = f"currentUtcOffset {before.current_utc_offset} -> {after.current_utc_offset}"
        announced = (delta == 1 and before.flags & Flag.LEAP_61) or (delta == -1 and before.flags & Flag.LEAP_59)
        events.add(
            FindingCode.ANNOUNCE_LEAP_SECOND_APPLIED if announced else FindingCode.ANNOUNCE_UTC_OFFSET_CHANGED,
            change,
            text if announced else f"{text} without a leap second announcement",
        )


_TRACEABLE_NAMES = ((Flag.TIME_TRACEABLE, "timeTraceable"), (Flag.FREQUENCY_TRACEABLE, "frequencyTraceable"))


_STATIC_CODES = frozenset({FindingCode.ANNOUNCE_PRIORITY1_PROFILE})
"""Conformance of the content, not an event in time: no point event."""
_CONDITION_CODES = frozenset(
    {
        FindingCode.ANNOUNCE_CLOCK_CLASS_HOLDOVER,
        FindingCode.ANNOUNCE_CLOCK_CLASS_DEGRADED,
        FindingCode.ANNOUNCE_CLOCK_CLASS_UNEXPECTED,
        FindingCode.ANNOUNCE_TRACEABILITY_LOST,
        FindingCode.ANNOUNCE_SYNC_UNCERTAIN,
    }
)
"""Conditions that last: reported as one event spanning the period instead of the moment they began."""


def _content_point_events(port: PortActivity, events: _Events) -> Iterator[PointEvent]:
    """One event per Announce content change at or above warning (clockClass, traceability, ...)."""
    stream = port.stream(MessageType.ANNOUNCE)[0]
    subject = stream_subject(stream.key)
    nominal = _nominal(stream)
    for code, items in events.by_code.items():
        if code.severity < Severity.WARNING or code in _STATIC_CODES or code in _CONDITION_CODES:
            continue
        for item in items:
            yield point_event(code, subject, item.capture_ns, item.frame_no, nominal_ns=nominal)


def _conditions(state: AnnounceState, policy: ClockClassPolicy, traceable_seen: int) -> set[FindingCode]:
    found: set[FindingCode] = set()
    category = policy.category(state.clock_class)
    if category is None:
        found.add(FindingCode.ANNOUNCE_CLOCK_CLASS_UNEXPECTED)
    elif category is ClockCategory.HOLDOVER:
        found.add(FindingCode.ANNOUNCE_CLOCK_CLASS_HOLDOVER)
    elif category is ClockCategory.DEGRADED:
        found.add(FindingCode.ANNOUNCE_CLOCK_CLASS_DEGRADED)
    if traceable_seen & ~state.flags:
        found.add(FindingCode.ANNOUNCE_TRACEABILITY_LOST)
    if state.flags & Flag.SYNCHRONIZATION_UNCERTAIN:
        found.add(FindingCode.ANNOUNCE_SYNC_UNCERTAIN)
    return found


def _condition_spans(port: PortActivity, states: list[AnnounceChange], profile: Profile | None) -> Iterator[PointEvent]:
    """Holdover, degraded or unexpected clockClass, lost traceability and synchronizationUncertain as periods:
    from the Announce that began the condition to the one that ended it (or the last Announce)."""
    streams = port.stream(MessageType.ANNOUNCE)
    stream = streams[0]
    subject = stream_subject(stream.key)
    nominal = _nominal(stream)
    policy = profile.clock_classes if profile is not None else IEEE1588_CLOCK_CLASSES
    last_ns = max(item.last_ns for item in streams)
    open_since: dict[FindingCode, AnnounceChange] = {}
    traceable_seen = 0
    for change in states:
        traceable_seen |= change.state.flags & _TRACEABLE
        active = _conditions(change.state, policy, traceable_seen)
        for code in [code for code in open_since if code not in active]:
            began = open_since.pop(code)
            yield _span(code, subject, began, change.capture_ns, nominal)
        for code in active:
            open_since.setdefault(code, change)
    for code, began in open_since.items():
        yield _span(code, subject, began, last_ns, nominal)


def _span(code: FindingCode, subject: Subject, began: AnnounceChange, end_ns: int, nominal: int | None) -> PointEvent:
    return point_event(
        code,
        subject,
        max(end_ns, began.capture_ns),
        began.frame_no,
        nominal_ns=nominal,
        value=max(end_ns - began.capture_ns, 0),
        start_ns=began.capture_ns,
        lasting=True,
    )


def _finding_events(finding: Finding, ports: list[PortActivity]) -> Iterator[PointEvent]:
    """A grandmaster change (or concurrent grandmasters) as one event when the new grandmaster appears."""
    if finding.severity < Severity.WARNING or finding.capture_ns_end is None or not finding.frame_nos:
        return
    streams = [stream for port in ports for stream in port.stream(MessageType.ANNOUNCE)]
    stream = next((item for item in streams if str(item.key) == finding.stream_id), streams[0])
    yield point_event(
        FindingCode(finding.code),
        stream_subject(stream.key),
        finding.capture_ns_end,
        finding.frame_nos[-1],
        nominal_ns=_nominal(stream),
    )


def _flag_names(flags: int) -> str:
    return " and ".join(name for flag, name in _TRACEABLE_NAMES if flags & flag)


def _leap_text(flags: int) -> str:
    return "leap61 (positive leap second)" if flags & Flag.LEAP_61 else "leap59 (negative leap second)"


def _class_sequence(states: list[AnnounceChange]) -> list[int]:
    sequence: list[int] = []
    for change in states:
        if not sequence or sequence[-1] != change.state.clock_class:
            sequence.append(change.state.clock_class)
    return sequence


def _summary(port: PortActivity, states: list[AnnounceChange]) -> str:
    grandmasters = list(dict.fromkeys(change.state.grandmaster_identity for change in states))
    head = "GM " + ", ".join(clock_identity_text(gm) for gm in grandmasters)
    classes = _class_sequence(states)
    if len(classes) == 1:
        text = f"{head}, clockClass {_class_text(classes[0])}"
    else:
        if len(classes) > CLASSES_IN_SUMMARY:
            shown = [*classes[:3], "...", *classes[-2:]]
            classes_text = " -> ".join(str(value) for value in shown) + f" ({len(classes) - 1} changes)"
        else:
            classes_text = " -> ".join(str(value) for value in classes)
        text = f"{head}, clockClass {classes_text}"
    lost = sum(1 for previous, change in pairwise(states) if previous.state.flags & _TRACEABLE & ~change.state.flags)
    if lost:
        text += f", traceability lost {lost}x"
    return f"{text}, {port.count(MessageType.ANNOUNCE)} Announce"
