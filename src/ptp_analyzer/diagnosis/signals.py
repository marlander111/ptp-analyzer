"""Signals of an incident: what its episodes show, which are side effects and which dominate (plan P4 §19.2)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.pipeline import AnalysisRun
from ptp_analyzer.codec.enums import MessageType
from ptp_analyzer.codec.messages import clock_identity_text
from ptp_analyzer.diagnosis.model import Evidence, Signal, SignalState, Variant
from ptp_analyzer.episodes.model import Episode, Incident, Source
from ptp_analyzer.model.findings import Finding, Severity
from ptp_analyzer.model.series import Metric, Subject

DOMINANCE_SHARE = 0.2
"""A signal (or a master's share of irregular reception) below this share of the largest one is minor."""

_MASTER_SENT = frozenset(
    {
        MessageType.SYNC,
        MessageType.FOLLOW_UP,
        MessageType.ANNOUNCE,
        MessageType.DELAY_RESP,
        MessageType.PDELAY_RESP,
        MessageType.PDELAY_RESP_FOLLOW_UP,
    }
)
_REQUESTS = frozenset({MessageType.DELAY_REQ, MessageType.PDELAY_REQ})

_METRIC_SIGNALS: dict[str, Signal] = {
    Metric.TX_TIMING: Signal.SOURCE_TIMING,
    Metric.CORRECTION: Signal.SOURCE_TIMING,
    Metric.RX_TIMING: Signal.FORWARD,
    Metric.DELTA_FWD: Signal.FORWARD,
    Metric.FUP_DELAY: Signal.FORWARD,
    Metric.DREQ_GAP: Signal.DREQ_TX,
    Metric.DELTA_REV: Signal.REVERSE,
    Metric.DRESP_TURNAROUND: Signal.RESPONSE,
    Metric.PDELAY_TURNAROUND: Signal.RESPONSE,
    Metric.PDELAY_RESPONDER: Signal.RESPONSE,
}
_CODE_SIGNALS: dict[str, Signal] = {
    FindingCode.INTERVAL_CAPTURE_OUTLIERS: Signal.FORWARD,
    FindingCode.TWO_STEP_FUP_LATE: Signal.FORWARD,
    FindingCode.TWO_STEP_FUP_MISSING: Signal.FORWARD_LOSS,
    FindingCode.DREQ_GAP: Signal.DREQ_TX,
    FindingCode.PDELAY_REQ_GAP: Signal.DREQ_TX,
    FindingCode.DRESP_MISSING: Signal.RESPONSE,
    FindingCode.DRESP_LATE: Signal.RESPONSE,
    FindingCode.PDELAY_RESP_LATE: Signal.RESPONSE,
    FindingCode.PDELAY_TURNAROUND_NEGATIVE: Signal.RESPONSE,
    FindingCode.CAPTURE_SILENCE: Signal.CAPTURE,
}
_LOSS_CODES = frozenset({FindingCode.SEQ_GAP, FindingCode.INTERVAL_GAP_TIMEOUT})
"""Lost messages: forward loss on master streams, transmission pauses on request streams."""
_SENT_BY_MASTER_SIGNALS: dict[str, Signal] = {
    FindingCode.SEQ_GAP: Signal.FORWARD_LOSS,
    FindingCode.INTERVAL_GAP_TIMEOUT: Signal.FORWARD_LOSS,
    FindingCode.SEQ_DUPLICATE: Signal.FORWARD,
    FindingCode.SEQ_REORDERED: Signal.FORWARD,
    FindingCode.SEQ_RESET: Signal.SOURCE_STATE,
}
"""Sequence and interval events of master streams (Sync, Follow_Up, Announce, responses)."""
_SENT_BY_SLAVE_SIGNALS: dict[str, Signal] = {
    FindingCode.SEQ_GAP: Signal.DREQ_TX,
    FindingCode.INTERVAL_GAP_TIMEOUT: Signal.DREQ_TX,
    FindingCode.SEQ_DUPLICATE: Signal.DREQ_TX,
    FindingCode.SEQ_REORDERED: Signal.DREQ_TX,
}
"""The same events of request streams (Delay_Req, Pdelay_Req): the requester's transmission."""
_SOURCE_PREFIX = "ANNOUNCE_"
_CAPTURE_STEP_CODES = frozenset({FindingCode.RELATION_CAPTURE_CLOCK_STEP})
_DROP_CODES = frozenset({FindingCode.CAPTURE_DROPS})

_CATEGORICAL = frozenset({Signal.SOURCE_STATE, Signal.CAPTURE, Signal.CAPTURE_DROPS})
"""Signals that hold whatever their volume (one Announce change, one silence) and never count as minor."""
_EXPLAINS: dict[Signal, frozenset[Signal]] = {
    Signal.CAPTURE: frozenset(Signal) - {Signal.CAPTURE, Signal.CAPTURE_DROPS},
    Signal.SOURCE_STATE: frozenset({Signal.DREQ_TX, Signal.RESPONSE, Signal.FORWARD_LOSS}),
    Signal.FORWARD: frozenset({Signal.RESPONSE}),
    Signal.FORWARD_LOSS: frozenset({Signal.RESPONSE}),
    Signal.REVERSE: frozenset({Signal.RESPONSE}),
    Signal.DREQ_TX: frozenset({Signal.RESPONSE}),
}
"""Side effects: a Delay_Resp is delayed or lost by a forward problem, a reverse delay and a pausing slave alike;
a grandmaster change makes slaves pause and lose responses; a capture artifact distorts everything."""
_EXPLAIN_ORDER: tuple[Signal, ...] = (
    Signal.CAPTURE,
    Signal.SOURCE_STATE,
    Signal.FORWARD,
    Signal.FORWARD_LOSS,
    Signal.REVERSE,
    Signal.DREQ_TX,
)


@dataclass(frozen=True, slots=True)
class DiagnosisContext:
    """What the rules need from an analysis run besides the incidents."""

    message_types: Mapping[str, int]
    """Stream id -> message type."""
    origins: Mapping[tuple[int, str], str]
    """(domain, master port) -> grandmaster identity (the port itself when it sends no Announce)."""
    nominal: Mapping[tuple[str, Subject], int]
    """(metric or code, subject) -> nominal interval of the series or event stream."""
    file_findings: tuple[Finding, ...] = field(default=())
    """Capture-wide findings that point at the capture itself (clock steps, drops)."""

    @property
    def observable_origins(self) -> frozenset[str]:
        return frozenset(self.origins.values())

    def origin(self, subject: Subject) -> str:
        if subject.domain is None or subject.port is None:
            return subject.label
        return self.origins.get((subject.domain, subject.port), f"{subject.port} d{subject.domain}")


def build_context(run: AnalysisRun) -> DiagnosisContext:
    streams = run.context.streams.streams
    message_types = {str(key): key.message_type for key in streams}
    origins: dict[tuple[int, str], str] = {}
    for key, stream in streams.items():
        if key.message_type not in _MASTER_SENT:
            continue
        port = (key.domain, str(key.source))
        if key.message_type == MessageType.ANNOUNCE and stream.announce_changes:
            origins[port] = clock_identity_text(stream.announce_changes[-1].state.grandmaster_identity)
        elif key.message_type in {MessageType.SYNC, MessageType.ANNOUNCE}:
            origins.setdefault(port, str(key.source))
    nominal: dict[tuple[str, Subject], int] = {}
    for result in run.results.values():
        for series in result.series:
            nominal[(series.metric.value, series.subject)] = series.nominal_ns
        for event in result.events:
            nominal.setdefault((event.code, event.subject), event.nominal_ns)
    file_findings = tuple(
        finding
        for result in run.results.values()
        for finding in result.findings
        if finding.code in _CAPTURE_STEP_CODES or finding.code in _DROP_CODES
    )
    return DiagnosisContext(message_types, origins, nominal, file_findings)


def classify(episode: Episode, context: DiagnosisContext) -> Signal | None:
    """The signal an episode belongs to; ``None`` for codes the rules do not use."""
    if episode.source is Source.SERIES:
        return _METRIC_SIGNALS.get(episode.metric)
    code = episode.metric
    if code.startswith(_SOURCE_PREFIX):
        return Signal.SOURCE_STATE
    if code in _CODE_SIGNALS:
        return _CODE_SIGNALS[code]
    message_type = context.message_types.get(episode.subject.stream_id or "")
    if message_type in _REQUESTS:
        return _SENT_BY_SLAVE_SIGNALS.get(code)
    if message_type in _MASTER_SENT:
        return _SENT_BY_MASTER_SIGNALS.get(code)
    return None


def _evidence(signal: Signal, episode: Episode) -> Evidence:
    return Evidence(signal, episode.metric, episode.subject.label, episode.anomalies, episode.id, episode.worst_frame)


def _tolerance(episode: Episode, context: DiagnosisContext) -> int:
    return context.nominal.get((episode.metric, episode.subject), 0)


def _overlap(first: Episode, second: Episode, tolerance: int) -> bool:
    return first.start_ns - tolerance <= second.end_ns and second.start_ns - tolerance <= first.end_ns


def _forward_variant(episodes: list[Episode], context: DiagnosisContext) -> Variant:
    by_origin: dict[str, list[Episode]] = defaultdict(list)
    for episode in episodes:
        by_origin[context.origin(episode.subject)].append(episode)
    volume = {origin: sum(item.anomalies for item in items) for origin, items in by_origin.items()}
    largest = max(volume.values())
    major = [origin for origin, amount in volume.items() if amount >= DOMINANCE_SHARE * largest]
    if len(major) >= 2:
        main, *others = sorted(major, key=lambda origin: (-volume[origin], origin))
        for other in others:
            for first in by_origin[main]:
                for second in by_origin[other]:
                    tolerance = max(_tolerance(first, context), _tolerance(second, context))
                    if _overlap(first, second, tolerance):
                        return Variant.MULTI
    if context.observable_origins - set(major):
        return Variant.ISOLATED
    return Variant.SINGLE


def _file_evidence(incident: Incident, context: DiagnosisContext, losses: bool) -> dict[Signal, list[Evidence]]:
    found: dict[Signal, list[Evidence]] = defaultdict(list)
    for finding in context.file_findings:
        if finding.code in _DROP_CODES:
            if losses:
                found[Signal.CAPTURE_DROPS].append(_finding_evidence(Signal.CAPTURE_DROPS, finding))
            continue
        start = finding.capture_ns_start
        end = finding.capture_ns_end if finding.capture_ns_end is not None else start
        if start is not None and end is not None and start <= incident.end_ns and incident.start_ns <= end:
            found[Signal.CAPTURE].append(_finding_evidence(Signal.CAPTURE, finding))
    return found


def _finding_evidence(signal: Signal, finding: Finding) -> Evidence:
    frame = finding.frame_nos[0] if finding.frame_nos else None
    return Evidence(signal, finding.code, "capture", 1, None, frame)


def incident_signals(incident: Incident, context: DiagnosisContext) -> tuple[SignalState, ...]:
    """Classify the incident's episodes, mark side effects and minor signals, refine forward reception."""
    grouped: dict[Signal, list[Episode]] = defaultdict(list)
    for episode in incident.episodes:
        signal = classify(episode, context)
        if signal is not None:
            grouped[signal].append(episode)
    evidence: dict[Signal, list[Evidence]] = {
        signal: [_evidence(signal, item) for item in items] for signal, items in grouped.items()
    }
    losses = Signal.FORWARD_LOSS in grouped or any(
        item.metric in _LOSS_CODES for item in grouped.get(Signal.DREQ_TX, ())
    )
    for signal, items in _file_evidence(incident, context, losses).items():
        evidence.setdefault(signal, []).extend(items)
    volume = {signal: sum(item.anomalies for item in items) for signal, items in evidence.items()}
    explained = _explained(volume)
    competing = [amount for signal, amount in volume.items() if signal not in explained and signal not in _CATEGORICAL]
    largest = max(competing, default=0)
    states: list[SignalState] = []
    for signal in Signal:
        if signal not in evidence:
            continue
        spikes_only = bool(grouped[signal]) and all(item.severity < Severity.WARNING for item in grouped[signal])
        minor = signal not in _CATEGORICAL and (spikes_only or volume[signal] < DOMINANCE_SHARE * largest)
        variant = _forward_variant(grouped[signal], context) if signal is Signal.FORWARD else Variant.NONE
        states.append(
            SignalState(signal, variant, volume[signal], tuple(evidence[signal]), minor, explained.get(signal))
        )
    return tuple(states)


def _explained(volume: Mapping[Signal, int]) -> dict[Signal, Signal]:
    """Side effects: a signal is explained by a present cause that is categorical or not much smaller."""
    explained: dict[Signal, Signal] = {}
    for cause in _EXPLAIN_ORDER:
        if cause not in volume or cause in explained:
            continue
        for effect in _EXPLAINS.get(cause, frozenset()):
            if effect not in volume or effect in explained or effect == cause:
                continue
            if cause in _CATEGORICAL or volume[cause] >= DOMINANCE_SHARE * volume[effect]:
                explained[effect] = cause
    return explained


def warning_incidents(incidents: Iterable[Incident]) -> list[Incident]:
    return [incident for incident in incidents if incident.severity >= Severity.WARNING]
