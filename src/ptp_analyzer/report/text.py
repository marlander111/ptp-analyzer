"""Plain-text console report (design §7.8). P2 renders the header, the inventory and the findings.

Output is ASCII apart from ``µ`` so it survives legacy Windows code pages; every string that comes
from the capture passes through :func:`clean`.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from enum import IntEnum

from ptp_analyzer import __version__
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
from ptp_analyzer.model.findings import Finding, Severity
from ptp_analyzer.model.time import NS_PER_SECOND, format_utc
from ptp_analyzer.profiles.suggest import ProfileSuggestion
from ptp_analyzer.report.sanitize import clean
from ptp_analyzer.streams.builder import FrameSample
from ptp_analyzer.streams.sessions import PortActivity, Role, Topology
from ptp_analyzer.streams.store import AnnounceState, Stream, format_address

LABEL_WIDTH = 10
RULE_WIDTH = 79
FRAMES_SHOWN = 5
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


class Verbosity(IntEnum):
    QUIET = 0
    NORMAL = 1
    VERBOSE = 2


def _heading(title: str) -> str:
    """Section heading ruled to :data:`RULE_WIDTH`, e.g. ``Findings ----...``."""
    return f"{title} ".ljust(RULE_WIDTH, "-")


def _field(label: str, value: str) -> str:
    return f"{label:<{LABEL_WIDTH}}{value}"


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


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

    def __init__(self, run: AnalysisRun, *, display_path: str, verbosity: Verbosity, fail_on: Severity) -> None:
        self._run = run
        self._context = run.context
        self._path = display_path
        self._verbosity = verbosity
        self._fail_on = fail_on

    @property
    def problems(self) -> list[Finding]:
        return [finding for finding in self._run.findings if finding.severity >= self._fail_on]

    def render(self) -> str:
        if self._verbosity is Verbosity.QUIET:
            return "\n".join([*self._findings(Severity.WARNING, header=False), self._result()]) + "\n"
        blocks = [self._header()]
        if "inventory" in self._run.results:
            blocks.extend([self._messages(), *self._domains(), self._not_analysed()])
        blocks.extend([self._findings_block(), "=" * RULE_WIDTH + "\n" + self._result()])
        return "\n\n".join(block for block in blocks if block) + "\n"

    # -- header --------------------------------------------------------------------------
    def _header(self) -> str:
        context = self._context
        accounting = context.streams.accounting
        lines = [
            f"PTP Analyzer {__version__}",
            "=" * RULE_WIDTH,
            _field("Capture", self._capture_line(context.capture)),
        ]
        if self._verbosity is Verbosity.VERBOSE:
            lines.extend(self._interfaces(context.capture))
        if accounting.first_ns is not None and accounting.last_ns is not None:
            span = accounting.last_ns - accounting.first_ns
            period = f"{format_utc(accounting.first_ns)} -> {format_utc(accounting.last_ns)} ({_duration(span)})"
            lines.append(_field("Period", period))
        lines.append(
            _field(
                "Frames",
                f"{accounting.packets} total, {accounting.ptp_messages} PTP, {accounting.not_analysed} not analysed",
            )
        )
        lines.extend(self._profiles(context.profiles))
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
            parts.append(f"{len(info.interfaces)} interfaces in {_plural(info.sections, 'section')}")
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
                _field(
                    "",
                    f"if {item.interface_id}{name}: {linktype_name(item.linktype)}, "
                    f"{_resolution(item.resolution_ns)}{snaplen}{drops}",
                )
            )
        return lines

    def _profiles(self, suggestions: tuple[ProfileSuggestion, ...]) -> list[str]:
        grouped: dict[str, list[ProfileSuggestion]] = {}
        for item in suggestions:
            grouped.setdefault(item.profile.name, []).append(item)
        lines = []
        for name, items in grouped.items():
            domains = ", ".join(str(item.domain) for item in items)
            reasons = list(dict.fromkeys(reason for item in items for reason in item.reasons))
            caveats = list(dict.fromkeys(caveat for item in items for caveat in item.caveats))
            text = f"{name} (assumed for domain{'s' if len(items) > 1 else ''} {domains}): {', '.join(reasons)}"
            if caveats:
                text += f"; but {', '.join(caveats)}"
            lines.append(_field("Profile", text))
        return lines

    # -- inventory -------------------------------------------------------------------------
    def _messages(self) -> str:
        counts = self._context.streams.message_counts
        if not counts:
            return ""
        parts = [f"{message_label(value)} {counts[value]}" for value in sorted(counts, key=_order)]
        return _heading("Messages") + "\n  " + ", ".join(parts)

    def _domains(self) -> list[str]:
        topology = self._context.topology
        return [self._domain(topology, domain) for domain in topology.domains()]

    def _domain(self, topology: Topology, domain: int) -> str:
        ports = [item for item in topology.ports if item.key.domain == domain]
        roles = Counter(role for item in ports for role in item.roles)
        summary = ", ".join(_plural(roles[role], role.value) for role in Role if roles[role])
        lines = [_heading(f"Domain {domain}: {summary}")]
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
            details.append(f"to {_plural(len(item.served), 'slave')}")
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
        lines = [_heading(f"Not analysed: {_plural(accounting.not_analysed, 'frame')}")]
        lines.extend(
            f"  {sample.count:>7}  {description:<46} frames {_frames(sample, limit)}" for sample, description in rows
        )
        return "\n".join(lines)

    # -- findings and result ---------------------------------------------------------------
    def _findings(self, minimum: Severity, *, header: bool = True) -> list[str]:
        findings = sorted(
            (finding for finding in self._run.findings if finding.severity >= minimum),
            key=lambda finding: -finding.severity,
        )
        limit = None if self._verbosity is Verbosity.VERBOSE else FRAMES_SHOWN
        lines = [_heading("Findings")] if header else []
        if not findings and header:
            lines.append("  none")
        for finding in findings:
            lines.append(f"  {finding.severity.name:<8}{finding.code}  {clean(finding.message)}")
            if finding.frame_nos:
                lines.append(f"  {'':8}frames {_frames(finding.frame_nos, limit)}")
        return lines

    def _findings_block(self) -> str:
        return "\n".join(self._findings(Severity.INFO))

    def _result(self) -> str:
        problems = self.problems
        threshold = self._fail_on.name.lower()
        if not problems:
            return _field("Result", f"OK - no findings at or above '{threshold}' (exit 0)")
        counts = Counter(finding.severity for finding in problems)
        summary = ", ".join(
            _plural(counts[severity], severity.name.lower()) for severity in sorted(counts, reverse=True)
        )
        return _field("Result", f"PROBLEMS - {summary} at or above '{threshold}' (exit 1)")


def _announce_summary(state: AnnounceState) -> str:
    return (
        f"clockClass {state.clock_class} ({describe_clock_class(state.clock_class)}), "
        f"accuracy {describe_clock_accuracy(state.clock_accuracy)}, "
        f"timeSource {describe_time_source(state.time_source)}, steps {state.steps_removed}, "
        f"priority {state.priority1}/{state.priority2}"
    )
