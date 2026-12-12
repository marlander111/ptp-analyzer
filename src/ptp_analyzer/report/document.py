"""The JSON report document (design §7.8): the full analysis model in a versioned, schema-checked shape.

Times are integer nanoseconds (``*_ns``) next to ISO 8601 UTC text (``*_utc``); enums are their stable names;
metric series themselves are not included (they can hold millions of samples).
"""

from __future__ import annotations

from collections.abc import Iterable

from ptp_analyzer import __version__
from ptp_analyzer.analysis.checks import CheckResult
from ptp_analyzer.analysis.labels import stream_label
from ptp_analyzer.analysis.pipeline import AnalysisRun
from ptp_analyzer.analysis.registry import ANALYZERS
from ptp_analyzer.capture.records import CaptureInfo, Interface, linktype_name
from ptp_analyzer.codec.enums import describe_clock_accuracy, describe_clock_class, describe_time_source, message_label
from ptp_analyzer.codec.messages import PortIdentity, clock_identity_text
from ptp_analyzer.diagnosis import Diagnosis, Evidence, HypothesisResult, SignalState
from ptp_analyzer.episodes import Episode, EpisodeResult, Incident
from ptp_analyzer.model.findings import Finding, Severity
from ptp_analyzer.model.series import Subject
from ptp_analyzer.model.time import TimestampNs, format_utc
from ptp_analyzer.report.jsonable import JsonValue, to_json
from ptp_analyzer.report.outcome import Outcome
from ptp_analyzer.report.settings import SCHEMA_VERSION, InputFile, ReportSettings
from ptp_analyzer.streams.builder import FrameSample
from ptp_analyzer.streams.sessions import PeerLink, PortActivity
from ptp_analyzer.streams.store import AnnounceChange, Stream, format_address

type Json = dict[str, JsonValue]

TOOL_NAME = "ptp-analyzer"
_TITLES = {cls.name: cls.title for cls in ANALYZERS}


def _utc(value: TimestampNs | None) -> str | None:
    return None if value is None else format_utc(value)


def _span(prefix: str, value: TimestampNs | None) -> Json:
    return {f"{prefix}_ns": value, f"{prefix}_utc": _utc(value)}


def _severity(value: Severity | None) -> str | None:
    return None if value is None else value.name.lower()


def _sample(sample: FrameSample) -> Json:
    return {"count": sample.count, "frames": list(sample.frames)}


def _port(identity: PortIdentity | None) -> str | None:
    return None if identity is None else str(identity)


def _addresses(values: Iterable[bytes]) -> list[JsonValue]:
    return [format_address(raw) for raw in sorted(values)]


class JsonReport:
    """Builds the document for one run; :meth:`document` is pure and deterministic for a given input."""

    def __init__(
        self,
        run: AnalysisRun,
        *,
        source: InputFile,
        settings: ReportSettings,
        fingerprint: str,
        generated_ns: TimestampNs,
        episodes: EpisodeResult | None,
        diagnosis: Diagnosis | None,
        outcome: Outcome,
    ) -> None:
        self._run = run
        self._context = run.context
        self._source = source
        self._settings = settings
        self._fingerprint = fingerprint
        self._generated_ns = generated_ns
        self._episodes = episodes
        self._diagnosis = diagnosis
        self._outcome = outcome
        self._finding_ids = {id(finding): index for index, finding in enumerate(run.findings, start=1)}

    def document(self) -> Json:
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": {"name": TOOL_NAME, "version": __version__},
            "generated_utc": format_utc(self._generated_ns),
            "fingerprint": self._fingerprint,
            "input": self._input(),
            "options": self._settings.to_json(),
            "capture": self._capture(),
            "message_counts": self._message_counts(),
            "profiles": self._profiles(),
            "topology": self._topology(),
            "streams": [self._stream(stream) for stream in self._context.streams.streams.values()],
            "analyzers": self._analyzers(),
            "checks": [self._check(check) for check in self._run.checks],
            "findings": [self._finding(finding) for finding in self._run.findings],
            "episodes": self._episode_section(),
            "diagnosis": None if self._diagnosis is None else self._diagnosis_section(self._diagnosis),
            "result": self._result(),
        }

    # -- input and capture --------------------------------------------------------------------
    def _input(self) -> Json:
        info = self._context.capture
        return {
            "path": self._source.path,
            "name": self._source.name,
            "size": self._source.size,
            "mtime_ns": self._source.mtime_ns,
            "format": info.format.value,
            "byte_order": info.byte_order,
            "sections": info.sections,
            "packets": info.packets,
            "interfaces": [self._interface(info, item) for item in info.interfaces],
            "damage": None
            if info.damage is None
            else {
                "kind": info.damage.kind.value,
                "offset": info.damage.offset,
                "reason": info.damage.reason,
                "last_frame_no": info.damage.last_frame_no,
            },
        }

    @staticmethod
    def _interface(info: CaptureInfo, item: Interface) -> Json:
        stats = info.statistics.get(item.interface_id)
        return {
            "id": item.interface_id,
            "section": item.section,
            "linktype": item.linktype,
            "linktype_name": linktype_name(item.linktype),
            "snaplen": item.snaplen,
            "resolution_ns": to_json(item.resolution_ns),
            "name": item.name,
            "statistics": None
            if stats is None
            else {
                **_span("time", stats.timestamp_ns),
                "received": stats.received,
                "if_drop": stats.if_drop,
                "os_drop": stats.os_drop,
            },
        }

    def _capture(self) -> Json:
        accounting = self._context.streams.accounting
        first, last = accounting.first_ns, accounting.last_ns
        quality = self._run.results.get("capture_quality")
        return {
            **_span("first", first),
            **_span("last", last),
            "duration_ns": None if first is None or last is None else last - first,
            "frames": accounting.packets,
            "ptp_messages": accounting.ptp_messages,
            "not_analysed": accounting.not_analysed,
            "skipped": [{"reason": reason.value, **_sample(sample)} for reason, sample in accounting.skipped.items()],
            "decode_errors": [
                {"reason": reason.value, **_sample(sample)} for reason, sample in accounting.decode_errors.items()
            ],
            "tlv_errors": _sample(accounting.tlv_errors),
            "reserved_message_types": [
                {"message_type": value, **_sample(sample)}
                for value, sample in sorted(accounting.reserved_types.items())
            ],
            "non_monotonic": _sample(accounting.non_monotonic),
            "quality": quality.summary if quality is not None and quality.summary else None,
        }

    def _message_counts(self) -> list[JsonValue]:
        counts = self._context.streams.message_counts
        return [
            {"message_type": value, "name": message_label(value), "count": counts[value]} for value in sorted(counts)
        ]

    def _profiles(self) -> list[JsonValue]:
        return [
            {
                "domain": item.domain,
                "major_sdo_id": item.major_sdo_id,
                "profile": item.profile.name,
                "title": item.profile.title,
                "forced": item.forced,
                "reasons": list(item.reasons),
                "caveats": list(item.caveats),
            }
            for item in self._context.profiles
        ]

    # -- topology and streams -----------------------------------------------------------------
    def _topology(self) -> Json:
        topology = self._context.topology
        return {
            "domains": list(topology.domains()),
            "ports": [self._port_activity(item) for item in topology.ports],
            "peers": [self._peer(link) for link in topology.peers],
        }

    @staticmethod
    def _port_activity(item: PortActivity) -> Json:
        return {
            "domain": item.key.domain,
            "major_sdo_id": item.key.major_sdo_id,
            "port": str(item.key.port),
            "roles": [role.value for role in sorted(item.roles)],
            "master": _port(item.master),
            "link": None if item.link is None else item.link.value,
            "responses_received": item.responses_received,
            "log_min_delay_req": item.log_min_delay_req,
            "served": [{"port": str(port), "count": count} for port, count in item.served.items()],
            "addresses": [
                *sorted({format_address(raw) for stream in item.streams for raw in stream.src_macs | stream.src_ips})
            ],
            "streams": [str(stream.key) for stream in item.streams],
        }

    @staticmethod
    def _peer(link: PeerLink) -> Json:
        return {
            "domain": link.domain,
            "major_sdo_id": link.major_sdo_id,
            "requester": str(link.requester),
            "responder": _port(link.responder),
            "requests": link.requests,
            "responses": link.responses,
            "follow_ups": link.follow_ups,
        }

    def _stream(self, stream: Stream) -> Json:
        key = stream.key
        empty = stream.count == 0
        return {
            "id": str(key),
            "label": stream_label(key),
            "domain": key.domain,
            "major_sdo_id": key.major_sdo_id,
            "transport": key.transport.value,
            "source": str(key.source),
            "message_type": key.message_type,
            "message": message_label(key.message_type),
            "destination": None if key.destination is None else format_address(key.destination),
            "count": stream.count,
            **_span("first", None if empty else stream.first_ns),
            **_span("last", None if empty else stream.last_ns),
            "rate_per_s": to_json(stream.measured_rate()),
            "log_interval": stream.dominant_log_interval(),
            "two_step_share": to_json(stream.two_step_share()),
            "src_macs": _addresses(stream.src_macs),
            "dst_macs": _addresses(stream.dst_macs),
            "src_ips": _addresses(stream.src_ips),
            "dst_ips": _addresses(stream.dst_ips),
            "vlan_stacks": [list(stack) for stack in sorted(stream.vlan_stacks)],
            "invalid_timestamp_frames": list(stream.invalid_timestamp_frames),
            "tlv_types": [{"type": value, "count": count} for value, count in sorted(stream.tlv_types.items())],
            "announce_changes": [self._announce(change) for change in stream.announce_changes],
        }

    @staticmethod
    def _announce(change: AnnounceChange) -> Json:
        state = change.state
        return {
            "frame": change.frame_no,
            **_span("time", change.capture_ns),
            "grandmaster_identity": clock_identity_text(state.grandmaster_identity),
            "priority1": state.priority1,
            "priority2": state.priority2,
            "clock_class": state.clock_class,
            "clock_class_text": describe_clock_class(state.clock_class),
            "clock_accuracy": state.clock_accuracy,
            "clock_accuracy_text": describe_clock_accuracy(state.clock_accuracy),
            "offset_scaled_log_variance": state.offset_scaled_log_variance,
            "steps_removed": state.steps_removed,
            "time_source": state.time_source,
            "time_source_text": describe_time_source(state.time_source),
            "current_utc_offset": state.current_utc_offset,
            "flags": state.flags,
        }

    # -- checks and findings ------------------------------------------------------------------
    def _analyzers(self) -> list[JsonValue]:
        return [
            {"name": name, "title": _TITLES.get(name, name), "summary": result.summary or None}
            for name, result in self._run.results.items()
        ]

    def _check(self, check: CheckResult) -> Json:
        return {
            "check": check.check,
            "domain": check.port.domain,
            "major_sdo_id": check.port.major_sdo_id,
            "port": str(check.port.port),
            "status": check.status.value,
            "summary": check.summary,
            "not_applicable": check.not_applicable,
            "findings": [self._finding_ids[id(item)] for item in check.findings if id(item) in self._finding_ids],
        }

    def _finding(self, finding: Finding) -> Json:
        data = to_json(dict(finding.data))
        frames_total = finding.data.get("frames_total")
        return {
            "id": self._finding_ids[id(finding)],
            "code": finding.code,
            "severity": _severity(finding.severity),
            "analyzer": finding.analyzer,
            "stream_id": finding.stream_id,
            "frames": list(finding.frame_nos),
            "frames_total": frames_total if isinstance(frames_total, int) else len(finding.frame_nos),
            **_span("start", finding.capture_ns_start),
            **_span("end", finding.capture_ns_end),
            "message": finding.message,
            "data": data,
        }

    # -- episodes, incidents, diagnosis -------------------------------------------------------
    def _episode_section(self) -> Json | None:
        result = self._episodes
        if result is None:
            return None
        return {
            "series_evaluated": result.series,
            "event_streams": result.events,
            "episodes": [self._episode(item) for item in result.episodes],
            "incidents": [self._incident(item) for item in result.incidents],
            "skipped_series": [
                {"metric": item.metric, "subject": self._subject(item.subject), "reason": item.reason}
                for item in result.skipped
            ],
        }

    @staticmethod
    def _subject(subject: Subject) -> Json:
        return {"label": subject.label, "stream_id": subject.stream_id, "domain": subject.domain, "port": subject.port}

    def _episode(self, episode: Episode) -> Json:
        baseline = episode.baseline
        return {
            "id": episode.id,
            "source": episode.source.value,
            "metric": episode.metric,
            "subject": self._subject(episode.subject),
            "severity": _severity(episode.severity),
            **_span("start", episode.start_ns),
            **_span("end", episode.end_ns),
            "duration_ns": episode.duration_ns,
            "anomalies": episode.anomalies,
            "worst_ns": episode.worst_ns,
            "worst_frame": episode.worst_frame,
            **_span("worst_time", episode.worst_time_ns),
            "frames": list(episode.frames),
            "frames_total": episode.frames_total,
            "codes": list(episode.codes),
            "open_start": episode.open_start,
            "open_end": episode.open_end,
            "lasting": episode.lasting,
            "baseline": None
            if baseline is None
            else {
                "median_ns": baseline.median_ns,
                "mad_ns": baseline.mad_ns,
                "threshold_ns": baseline.threshold_ns,
                "samples": baseline.samples,
            },
        }

    @staticmethod
    def _incident(incident: Incident) -> Json:
        return {
            "id": incident.id,
            "severity": _severity(incident.severity),
            **_span("start", incident.start_ns),
            **_span("end", incident.end_ns),
            "duration_ns": incident.duration_ns,
            "subjects": list(incident.subjects),
            "metrics": list(incident.metrics),
            "episodes": [episode.id for episode in incident.episodes],
        }

    def _diagnosis_section(self, diagnosis: Diagnosis) -> Json:
        return {
            "capture_point": diagnosis.capture_point.value,
            "summary": [self._hypothesis(item) for item in diagnosis.summary],
            "incidents": [
                {
                    "incident": item.incident,
                    "signals": [self._signal(signal) for signal in item.signals],
                    "hypotheses": [self._hypothesis(result) for result in item.hypotheses],
                }
                for item in diagnosis.incidents
            ],
        }

    @staticmethod
    def _evidence(items: Iterable[Evidence]) -> list[JsonValue]:
        return [
            {
                "signal": item.signal.value,
                "name": item.name,
                "subject": item.subject,
                "anomalies": item.anomalies,
                "episode": item.episode,
                "frame": item.frame,
            }
            for item in items
        ]

    def _signal(self, signal: SignalState) -> Json:
        return {
            "signal": signal.signal.value,
            "variant": signal.variant.value or None,
            "volume": signal.volume,
            "minor": signal.minor,
            "explained_by": None if signal.explained_by is None else signal.explained_by.value,
            "evidence": self._evidence(signal.evidence),
        }

    def _hypothesis(self, result: HypothesisResult) -> Json:
        return {
            "hypothesis": result.hypothesis.value,
            "description": result.hypothesis.description,
            "strength": result.strength.label,
            "capture_points": [point.value for point in result.capture_points],
            "volume": result.volume,
            "incidents": list(result.incidents),
            "evidence": self._evidence(result.evidence),
        }

    def _result(self) -> Json:
        outcome = self._outcome
        return {
            "highest_severity": _severity(outcome.highest),
            "fail_on": _severity(outcome.fail_on),
            "problem_findings": len(outcome.problems),
            "problem_incidents": len(outcome.problem_incidents),
            "failed": outcome.failed,
            "exit_code": 1 if outcome.failed else 0,
        }


__all__ = ["TOOL_NAME", "JsonReport"]
