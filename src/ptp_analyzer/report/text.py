"""Plain-text console report (design §7.8): header, hypotheses, incidents, inventory, per-session check results,
findings, result.

Output is ASCII apart from ``µ`` so it survives legacy Windows code pages; every string that comes
from the capture passes through :func:`clean`.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from ptp_analyzer import __version__
from ptp_analyzer.analysis.checks import CheckResult, CheckStatus
from ptp_analyzer.analysis.pipeline import AnalysisRun
from ptp_analyzer.capture.records import CaptureInfo, linktype_name
from ptp_analyzer.codec.enums import (
    MessageType,
    describe_clock_accuracy,
    describe_clock_class,
    describe_time_source,
    message_label,
)
from ptp_analyzer.codec.messages import clock_identity_text
from ptp_analyzer.diagnosis import Diagnosis
from ptp_analyzer.episodes import Episode, EpisodeResult, Incident, Source
from ptp_analyzer.model.findings import Finding, Severity
from ptp_analyzer.model.time import NS_PER_SECOND, format_duration, format_utc
from ptp_analyzer.profiles.suggest import ProfileSuggestion
from ptp_analyzer.report import hypotheses
from ptp_analyzer.report.layout import RULE_WIDTH, Verbosity, field, heading, offset, plural
from ptp_analyzer.report.sanitize import clean
from ptp_analyzer.streams.builder import FrameSample
from ptp_analyzer.streams.sessions import PortActivity, PortKey, Role, Topology
from ptp_analyzer.streams.store import AnnounceState, Stream, format_address

FRAMES_SHOWN = 5
SPIKES_SHOWN = 8
_MESSAGE_ORDER = (
    MessageType.ANNOUNCE,
    MessageType.SYNC,
    MessageType.FOLLOW_UP,
    MessageType.DELAY_REQ,
    MessageType.DELAY_RESP,
    MessageType.PDELAY_REQ,
    MessageType.PDELAY_RESP,
    MessageType.PDELAY_RESP_FOLLOW_UP,
    MessageType.SIGNALING,
    MessageType.MANAGEMENT,
)


def _frames(sample: FrameSample | Iterable[int], limit: int | None) -> str:
    numbers = list(sample.frames if isinstance(sample, FrameSample) else sample)
    total = sample.count if isinstance(sample, FrameSample) else len(numbers)
    shown = numbers if limit is None else numbers[:limit]
    text = ", ".join(str(number) for number in shown)
    return f"{text}, ..." if total > len(shown) else text


def _resolution(value: float) -> str:
    if value >= 1000.0:
        return f"{value / 1000:g} µs"
    return f"{value:.3g} ns"


def _duration(nanoseconds: int) -> str:
    return f"{nanoseconds / NS_PER_SECOND:.3f} s"


def _rate(stream: Stream) -> str:
    rate = stream.measured_rate()
    return "" if rate is None else f"{rate:.1f}/s"


def _order(message: int) -> int:
    for index, value in enumerate(_MESSAGE_ORDER):
        if value == message:
            return index
    return len(_MESSAGE_ORDER) + message


class TextReport:
    """Renders one :class:`AnalysisRun` for the console."""

    def __init__(
        self,
        run: AnalysisRun,
        *,
        display_path: str,
        verbosity: Verbosity,
        fail_on: Severity,
        episodes: EpisodeResult | None = None,
        diagnosis: Diagnosis | None = None,
    ) -> None:
        self._run = run
        self._context = run.context
        self._path = display_path
        self._verbosity = verbosity
        self._fail_on = fail_on
        self._episodes = episodes
        self._diagnosis = diagnosis
        self._diagnosed = {} if diagnosis is None else {item.incident: item for item in diagnosis.incidents}

    @property
    def problems(self) -> list[Finding]:
        return [finding for finding in self._run.findings if finding.severity >= self._fail_on]

    @property
    def problem_incidents(self) -> list[Incident]:
        """Incidents at or above ``--fail-on`` (they are at most warnings)."""
        if self._episodes is None:
            return []
        return [incident for incident in self._episodes.incidents if incident.severity >= self._fail_on]

    @property
    def failed(self) -> bool:
        return bool(self.problems or self.problem_incidents)

    def render(self) -> str:
        if self._verbosity is Verbosity.QUIET:
            lines = [
                *(hypotheses.quiet_lines(self._diagnosis) if self._diagnosis is not None else []),
                *self._quiet_incidents(),
                *self._quiet_checks(),
                *self._findings(Severity.WARNING, header=False),
                self._result(),
            ]
            return "\n".join(lines) + "\n"
        diagnosis = hypotheses.section(self._diagnosis, self._verbosity) if self._diagnosis is not None else ""
        blocks = [self._header(), diagnosis, self._incidents()]
        if "inventory" in self._run.results:
            blocks.extend([self._messages(), *self._domains(), self._not_analysed()])
        blocks.extend([self._checks(), self._findings_block(), "=" * RULE_WIDTH + "\n" + self._result()])
        return "\n\n".join(block for block in blocks if block) + "\n"

    # -- header --------------------------------------------------------------------------
    def _header(self) -> str:
        context = self._context
        accounting = context.streams.accounting
        lines = [
            f"PTP Analyzer {__version__}",
            "=" * RULE_WIDTH,
            field("Capture", self._capture_line(context.capture)),
        ]
        if self._verbosity is Verbosity.VERBOSE:
            lines.extend(self._interfaces(context.capture))
        if accounting.first_ns is not None and accounting.last_ns is not None:
            span = accounting.last_ns - accounting.first_ns
            period = f"{format_utc(accounting.first_ns)} -> {format_utc(accounting.last_ns)} ({_duration(span)})"
            lines.append(field("Period", period))
        lines.append(
            field(
                "Frames",
                f"{accounting.packets} total, {accounting.ptp_messages} PTP, {accounting.not_analysed} not analysed",
            )
        )
        lines.extend(self._profiles(context.profiles))
        if self._diagnosis is not None:
            lines.append(field("Taken at", hypotheses.capture_point_text(self._diagnosis)))
        quality = self._run.results.get("capture_quality")
        if quality is not None and quality.summary:
            lines.append(field("Quality", clean(quality.summary)))
        return "\n".join(lines)

    def _capture_line(self, info: CaptureInfo) -> str:
        parts = [clean(self._path), f"{info.format}, {info.byte_order}-endian"]
        resolutions = sorted({item.resolution_ns for item in info.interfaces})
        if resolutions:
            parts.append("resolution " + ", ".join(_resolution(value) for value in resolutions))
        links = sorted({linktype_name(item.linktype) for item in info.interfaces})
        if links:
            parts.append(", ".join(links))
        if len(info.interfaces) > 1:
            parts.append(f"{len(info.interfaces)} interfaces in {plural(info.sections, 'section')}")
        return " - ".join(parts[:1]) + " (" + ", ".join(parts[1:]) + ")"

    def _interfaces(self, info: CaptureInfo) -> list[str]:
        lines = []
        for item in info.interfaces:
            name = f" {clean(item.name)}" if item.name else ""
            snaplen = f", snaplen {item.snaplen}" if item.snaplen else ""
            stats = info.statistics.get(item.interface_id)
            drops = ""
            if stats is not None:
                drops = f", drops: interface {stats.if_drop if stats.if_drop is not None else '-'}"
                drops += f" / OS {stats.os_drop if stats.os_drop is not None else '-'}"
            lines.append(
                field(
                    "",
                    f"if {item.interface_id}{name}: {linktype_name(item.linktype)}, "
                    f"{_resolution(item.resolution_ns)}{snaplen}{drops}",
                )
            )
        return lines

    def _profiles(self, suggestions: tuple[ProfileSuggestion, ...]) -> list[str]:
        grouped: dict[tuple[str, bool], list[ProfileSuggestion]] = {}
        for item in suggestions:
            grouped.setdefault((item.profile.name, item.forced), []).append(item)
        lines = []
        for (name, forced), items in grouped.items():
            domains = ", ".join(str(item.domain) for item in items)
            caveats = list(dict.fromkeys(caveat for item in items for caveat in item.caveats))
            how = "forced" if forced else "assumed"
            text = f"{clean(name)} ({how} for domain{'s' if len(items) > 1 else ''} {domains})"
            if forced:
                if caveats:
                    text += f"; conflicts: {'; '.join(caveats)}"
            else:
                reasons = list(dict.fromkeys(reason for item in items for reason in item.reasons))
                text += f": {', '.join(reasons)}"
                if caveats:
                    text += f"; but {', '.join(caveats)}"
            lines.append(field("Profile", text))
        return lines

    # -- incidents -------------------------------------------------------------------------
    def _incidents(self) -> str:
        result = self._episodes
        if result is None or (not result.incidents and not result.series and not result.events):
            return ""
        verbose = self._verbosity is Verbosity.VERBOSE
        shown = [item for item in result.incidents if verbose or item.severity >= Severity.WARNING]
        hidden = len(result.incidents) - len(shown)
        title = "Incidents" if verbose else "Incidents (>= warning)"
        lines = [heading(title)]
        if not shown:
            lines.append("  none")
        for incident in shown:
            lines.extend(self._incident(incident, verbose))
        if hidden:
            origin = self._context.streams.accounting.first_ns or 0
            spikes = [item for item in result.incidents if item not in shown]
            listed = ", ".join(f"#{item.id} {offset(item.start_ns - origin)}" for item in spikes[:SPIKES_SHOWN])
            more = ", ..." if len(spikes) > SPIKES_SHOWN else ""
            lines.append(f"  short spikes (info, single anomalies, details with -v): {listed}{more}")
        if verbose and result.skipped:
            lines.append(f"  not evaluated: {len(result.skipped)} series (too few samples)")
        return "\n".join(lines)

    def _incident(self, incident: Incident, verbose: bool) -> list[str]:
        origin = self._context.streams.accounting.first_ns or incident.start_ns
        head = (
            f"  #{incident.id} {incident.severity.name:<8}{offset(incident.start_ns - origin)} .. "
            f"{offset(incident.end_ns - origin)} ({format_duration(incident.duration_ns)})  "
            f"{format_utc(incident.start_ns)}"
        )
        lines = [head]
        diagnosed = self._diagnosed.get(incident.id)
        if diagnosed is not None and self._diagnosis is not None:
            lines.extend(hypotheses.incident_lines(diagnosed, self._diagnosis.capture_point, self._verbosity))
        if verbose:
            for episode in incident.episodes:
                lines.append(f"      E{episode.id} {_episode_line(episode, origin)}")
            return lines
        groups: dict[tuple[str, str], list[Episode]] = {}
        for episode in incident.episodes:
            groups.setdefault((episode.metric, episode.subject.label), []).append(episode)
        width = max(len(metric) for metric, _ in groups)
        for (metric, label), episodes in groups.items():
            lines.append(f"      {metric:<{width}}  {clean(label)}: {_group_text(episodes)}")
        return lines

    def _quiet_incidents(self) -> list[str]:
        if self._episodes is None:
            return []
        origin = self._context.streams.accounting.first_ns or 0
        return [
            f"Incident #{incident.id} {incident.severity.name} {offset(incident.start_ns - origin)} .. "
            f"{offset(incident.end_ns - origin)} ({format_duration(incident.duration_ns)}): "
            f"{', '.join(incident.metrics)} ({plural(len(incident.subjects), 'subject')})"
            for incident in self._episodes.incidents
            if incident.severity >= Severity.WARNING
        ]

    # -- inventory -------------------------------------------------------------------------
    def _messages(self) -> str:
        counts = self._context.streams.message_counts
        if not counts:
            return ""
        parts = [f"{message_label(value)} {counts[value]}" for value in sorted(counts, key=_order)]
        return heading("Messages") + "\n  " + ", ".join(parts)

    def _domains(self) -> list[str]:
        topology = self._context.topology
        return [self._domain(topology, domain) for domain in topology.domains()]

    def _domain(self, topology: Topology, domain: int) -> str:
        ports = [item for item in topology.ports if item.key.domain == domain]
        roles = Counter(role for item in ports for role in item.roles)
        summary = ", ".join(plural(roles[role], role.value) for role in Role if roles[role])
        lines = [heading(f"Domain {domain}: {summary}")]
        for item in ports:
            lines.extend(self._port(item))
        for link in topology.peers:
            if link.domain == domain:
                responder = str(link.responder) if link.responder is not None else "no responder seen"
                lines.append(
                    f"  pdelay  {link.requester} <-> {responder}: {link.requests} requests, "
                    f"{link.responses} responses, {link.follow_ups} follow-ups"
                )
        return "\n".join(lines)

    def _port(self, item: PortActivity) -> list[str]:
        role = "/".join(sorted(role.value for role in item.roles))
        addresses = sorted({format_address(raw) for stream in item.streams for raw in stream.src_macs | stream.src_ips})
        head = f"  {role:<11} {item.key.port}"
        if addresses:
            head += "  " + ", ".join(addresses)
        if item.key.major_sdo_id:
            head += f"  majorSdoId {item.key.major_sdo_id}"
        if item.master is not None:
            head += f"  -> master {item.master}"
        elif Role.SLAVE in item.roles:
            head += "  -> master unknown"
        lines = [head]
        announce = item.stream(MessageType.ANNOUNCE)
        if announce:
            lines.append(self._announce(announce))
        by_type: dict[int, list[Stream]] = {}
        for stream in item.streams:
            by_type.setdefault(stream.key.message_type, []).append(stream)
        for message in sorted(by_type, key=_order):
            lines.extend(self._message_line(item, message, by_type[message]))
        return lines

    def _announce(self, streams: list[Stream]) -> str:
        changes = [change for stream in streams for change in stream.announce_changes]
        state = changes[-1].state
        text = f"{'':14}GM {clock_identity_text(state.grandmaster_identity)}, " + _announce_summary(state)
        if len(changes) > 1:
            text += f" ({len(changes)} different Announce contents)"
        lines = [text]
        if self._verbosity is Verbosity.VERBOSE and len(changes) > 1:
            lines.extend(
                f"{'':16}frame {change.frame_no}: GM {clock_identity_text(change.state.grandmaster_identity)}, "
                + _announce_summary(change.state)
                for change in changes
            )
        return "\n".join(lines)

    def _message_line(self, item: PortActivity, message: int, streams: list[Stream]) -> list[str]:
        label = message_label(message)
        total = sum(stream.count for stream in streams)
        if len(streams) == 1:
            stream = streams[0]
            details = [_rate(stream)]
            interval = stream.dominant_log_interval()
            if interval is not None:
                details.append(f"log {interval}")
            if message == MessageType.SYNC and stream.two_step_share() > 0:
                details.append("two-step" if stream.two_step_share() == 1 else "two-step (partly)")
        else:
            details = [f"{len(streams)} unicast streams"]
        if message == MessageType.DELAY_RESP and item.served:
            details.append(f"to {plural(len(item.served), 'slave')}")
        if message == MessageType.DELAY_REQ:
            if item.log_min_delay_req is not None:
                details.append(f"logMinDelayReqInterval {item.log_min_delay_req} (from Delay_Resp)")
            details.append(f"{item.responses_received} answered")
        rate = details.pop(0) if len(streams) == 1 else ""
        line = f"{'':14}{label:<22}{total:>7}  {rate:>7}  " + "  ".join(detail for detail in details if detail)
        lines = [line.rstrip()]
        if self._verbosity is Verbosity.VERBOSE:
            lines.extend(self._stream_detail(stream) for stream in streams)
        return lines

    def _stream_detail(self, stream: Stream) -> str:
        parts = [str(stream.key.transport)]
        vlans = sorted(stream.vlan_stacks - {()})
        if vlans:
            parts.append("VLAN " + "; ".join("/".join(str(vid) for vid in stack) for stack in vlans))
        destinations = sorted(format_address(raw) for raw in stream.dst_ips | stream.dst_macs)
        if destinations:
            parts.append("to " + ", ".join(destinations))
        parts.append(f"seq {stream.sequence_id[0]}..{stream.sequence_id[-1]}")
        parts.append(f"frames {stream.frame_no[0]}..{stream.frame_no[-1]}")
        if stream.tlv_types:
            parts.append(
                "TLVs " + ", ".join(f"0x{tlv:04X} ({count})" for tlv, count in sorted(stream.tlv_types.items()))
            )
        return f"{'':16}" + ", ".join(parts)

    def _not_analysed(self) -> str:
        accounting = self._context.streams.accounting
        if not accounting.not_analysed:
            return ""
        limit = None if self._verbosity is Verbosity.VERBOSE else FRAMES_SHOWN
        rows = [(sample, reason.description) for reason, sample in sorted(accounting.skipped.items())]
        rows += [(sample, reason.description) for reason, sample in sorted(accounting.decode_errors.items())]
        lines = [heading(f"Not analysed: {plural(accounting.not_analysed, 'frame')}")]
        lines.extend(
            f"  {sample.count:>7}  {description:<46} frames {_frames(sample, limit)}" for sample, description in rows
        )
        return "\n".join(lines)

    # -- checks ----------------------------------------------------------------------------
    def _check_groups(self) -> list[tuple[PortActivity, list[CheckResult]]]:
        ports = {item.key: item for item in self._context.topology.ports}
        order = {key: index for index, key in enumerate(ports)}
        grouped: dict[PortKey, list[CheckResult]] = {}
        for check in self._run.checks:
            grouped.setdefault(check.port, []).append(check)
        return [(ports[key], grouped[key]) for key in sorted(grouped, key=lambda key: order.get(key, len(order)))]

    def _session(self, item: PortActivity) -> str:
        role = "/".join(sorted(role.value for role in item.roles))
        text = f"Domain {item.key.domain}  {role} {item.key.port}"
        if item.key.major_sdo_id:
            text += f"  majorSdoId {item.key.major_sdo_id}"
        if item.master is not None:
            text += f" -> master {item.master}"
        return text

    def _checks(self) -> str:
        groups = self._check_groups()
        if not groups:
            return ""
        lines = [heading("Checks")]
        for item, checks in groups:
            lines.append(self._session(item))
            passed = all(check.status is CheckStatus.PASS for check in checks)
            if passed and self._verbosity is not Verbosity.VERBOSE:
                lines.append(f"  all checks PASS ({', '.join(check.check for check in checks)})")
                continue
            lines.extend(f"  {_check_line(check)}" for check in checks)
        return "\n".join(lines)

    def _quiet_checks(self) -> list[str]:
        lines = []
        for item, checks in self._check_groups():
            failing = [check for check in checks if check.status in (CheckStatus.WARN, CheckStatus.FAIL)]
            if failing:
                lines.append(self._session(item))
                lines.extend(f"  {_check_line(check)}" for check in failing)
        return lines

    # -- findings and result ---------------------------------------------------------------
    def _findings(self, minimum: Severity, *, header: bool = True) -> list[str]:
        findings = sorted(
            (finding for finding in self._run.findings if finding.severity >= minimum),
            key=lambda finding: -finding.severity,
        )
        verbose = self._verbosity is Verbosity.VERBOSE
        limit = None if verbose else FRAMES_SHOWN
        title = "Findings" if minimum <= Severity.INFO else f"Findings (>= {minimum.name.lower()})"
        lines = [heading(title)] if header else []
        if not findings and header:
            hidden = sum(1 for finding in self._run.findings if finding.severity < minimum)
            lines.append(f"  none ({plural(hidden, 'info finding')}, shown with -v)" if hidden else "  none")
        for finding in findings:
            lines.append(f"  {finding.severity.name:<8}{finding.code}  {clean(finding.message)}")
            evidence = self._when(finding, verbose)
            if finding.frame_nos:
                total = finding.data.get("frames_total")
                frames = _frames(finding.frame_nos, limit)
                if isinstance(total, int) and total > len(finding.frame_nos):
                    frames = f"{frames.removesuffix(', ...')}, ... ({total} in total)"
                evidence.append(f"frames {frames}")
            if evidence:
                lines.append(f"  {'':8}" + ", ".join(evidence))
            if verbose and finding.stream_id:
                lines.append(f"  {'':8}stream {clean(finding.stream_id)}")
        return lines

    def _when(self, finding: Finding, verbose: bool) -> list[str]:
        origin = self._context.streams.accounting.first_ns
        start, end = finding.capture_ns_start, finding.capture_ns_end
        if origin is None or start is None:
            return []
        text = f"at {offset(start - origin)}"
        if end is not None and end != start:
            text += f" .. {offset(end - origin)}"
        if verbose:
            text += f" ({format_utc(start)})"
        return [text]

    def _findings_block(self) -> str:
        minimum = Severity.INFO if self._verbosity is Verbosity.VERBOSE else Severity.WARNING
        return "\n".join(self._findings(minimum))

    def _result(self) -> str:
        problems = self.problems
        incidents = self.problem_incidents
        threshold = self._fail_on.name.lower()
        if not problems and not incidents:
            return field("Result", f"OK - no findings at or above '{threshold}' (exit 0)")
        counts = Counter(finding.severity for finding in problems)
        parts = [plural(counts[severity], severity.name.lower()) for severity in sorted(counts, reverse=True)]
        if incidents:
            parts.append(plural(len(incidents), "incident"))
        return field("Result", f"PROBLEMS - {', '.join(parts)} at or above '{threshold}' (exit 1)")


def _anomalies(count: int) -> str:
    return "1 anomaly" if count == 1 else f"{count} anomalies"


def _signed(nanoseconds: int) -> str:
    return ("+" if nanoseconds >= 0 else "") + format_duration(nanoseconds)


def _group_text(episodes: list[Episode]) -> str:
    """One line for the episodes of one metric and subject inside an incident."""
    count = sum(episode.anomalies for episode in episodes)
    if episodes[0].lasting:
        held = sum(episode.duration_ns for episode in episodes)
        frame = min(episodes, key=lambda episode: episode.start_ns).worst_frame
        return f"held {format_duration(held)} from frame {frame}"
    if episodes[0].source is Source.EVENTS:
        text = plural(count, "occurrence")
        span = max(episode.end_ns for episode in episodes) - min(episode.start_ns for episode in episodes)
        if span:
            text += f" over {format_duration(span)}"
        first = min(episodes, key=lambda episode: episode.start_ns)
        return text + f", from frame {first.frames[0]}" if first.frames else text
    worst = max(episodes, key=lambda episode: abs(episode.worst_ns))
    text = _anomalies(count)
    if len(episodes) > 1:
        text += f" in {len(episodes)} episodes"
    text += f", worst {_signed(worst.worst_ns)} at frame {worst.worst_frame}"
    if worst.baseline is not None:
        text += f" (threshold {format_duration(worst.baseline.threshold_ns)})"
    return text


def _episode_line(episode: Episode, origin: int) -> str:
    when = f"{offset(episode.start_ns - origin)} .. {offset(episode.end_ns - origin)}"
    edges = " (open)" if episode.open_start or episode.open_end else ""
    head = f"{episode.severity.name:<8}{episode.metric:<20} {clean(episode.subject.label)} {when}{edges}"
    if episode.lasting:
        detail = f"held {format_duration(episode.duration_ns)}"
    elif episode.source is Source.EVENTS:
        detail = plural(episode.anomalies, "occurrence")
    else:
        detail = _anomalies(episode.anomalies)
        detail += f", worst {_signed(episode.worst_ns)} at frame {episode.worst_frame}"
        if episode.baseline is not None:
            detail += (
                f", baseline {_signed(episode.baseline.median_ns)} MAD {format_duration(episode.baseline.mad_ns)}"
                f" threshold {format_duration(episode.baseline.threshold_ns)}"
            )
    related = [code for code in episode.codes if code != episode.metric]
    if related:
        detail += f", with {', '.join(related)}"
    frames = _frames(episode.frames, FRAMES_SHOWN)
    return f"{head}: {detail}; frames {frames}"


def _check_line(check: CheckResult) -> str:
    text = check.not_applicable if check.not_applicable is not None else check.summary
    return f"{check.check:<12} {check.status.value:<5} {clean(text)}".rstrip()


def _announce_summary(state: AnnounceState) -> str:
    return (
        f"clockClass {state.clock_class} ({describe_clock_class(state.clock_class)}), "
        f"accuracy {describe_clock_accuracy(state.clock_accuracy)}, "
        f"timeSource {describe_time_source(state.time_source)}, steps {state.steps_removed}, "
        f"priority {state.priority1}/{state.priority2}"
    )
