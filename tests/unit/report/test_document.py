"""JSON report document: schema conformance on every synthetic case and fidelity to the analysis model."""

import dataclasses
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ptp_analyzer.analysis import AnalysisOptions, run_analysis
from ptp_analyzer.analysis.base import AnalyzerResult
from ptp_analyzer.analysis.pipeline import AnalysisRun
from ptp_analyzer.diagnosis import CapturePoint, diagnose
from ptp_analyzer.episodes import find_episodes
from ptp_analyzer.model.findings import Finding, Severity
from ptp_analyzer.report.document import TOOL_NAME, JsonReport
from ptp_analyzer.report.outcome import Outcome
from ptp_analyzer.report.settings import SCHEMA_VERSION, Format, InputFile, ReportSettings
from ptp_analyzer.streams.store import Stream
from tests.builders import cases
from tests.builders.cases import AUDIT_CASES, EDGE_CASES, BuiltCase
from tests.helpers import schema_errors, write

GENERATED = 1_796_212_800_123_456_789
KEY = "c" * 64


def settings(capture_point: str = "unknown", fail_on: str = "error") -> ReportSettings:
    return ReportSettings(
        only=(),
        skip=(),
        profile=None,
        profile_file=None,
        profile_file_sha256=None,
        capture_point=capture_point,
        fail_on=fail_on,
        udp_ports=(319, 320),
        max_block_size=262144,
        formats=Format.ALL,
    )


def build(
    path: Path,
    run: AnalysisRun | None = None,
    *,
    capture_point: CapturePoint = CapturePoint.UNKNOWN,
    fail_on: Severity = Severity.ERROR,
    with_episodes: bool = True,
) -> Any:
    """The document after a strict JSON round trip (proves it serialises; typed loosely for inspection)."""
    run = run if run is not None else run_analysis(path, AnalysisOptions())
    episodes = find_episodes(run) if with_episodes else None
    diagnosis = diagnose(run, episodes, capture_point) if episodes is not None else None
    document = JsonReport(
        run,
        source=InputFile.stat(path),
        settings=settings(capture_point.value, fail_on.name.lower()),
        fingerprint=KEY,
        generated_ns=GENERATED,
        episodes=episodes,
        diagnosis=diagnosis,
        outcome=Outcome.evaluate(run, episodes, fail_on),
    ).document()
    return json.loads(json.dumps(document, allow_nan=False))


def from_case(tmp_path: Path, factory: Callable[[], BuiltCase]) -> tuple[Path, Any]:
    case = factory()
    path = write(tmp_path, case.content, case.name + case.suffix)
    return path, build(path)


@pytest.mark.parametrize(
    "factory",
    [factory for factory in AUDIT_CASES + EDGE_CASES if factory is not cases.large_200k],
    ids=lambda factory: factory.__name__,
)
def test_every_case_conforms_to_the_schema(tmp_path: Path, factory: Callable[[], BuiltCase]) -> None:
    _, document = from_case(tmp_path, factory)
    assert schema_errors(document) == []


def test_header_fields(tmp_path: Path) -> None:
    path, document = from_case(tmp_path, cases.two_masters_three_slaves)
    assert document["schema_version"] == SCHEMA_VERSION
    assert document["tool"]["name"] == TOOL_NAME
    assert document["generated_utc"] == "2026-12-02T12:00:00.123456789Z"
    assert document["fingerprint"] == KEY
    assert document["input"]["name"] == path.name
    assert document["options"] == settings().to_json()


def test_document_mirrors_the_model(tmp_path: Path) -> None:
    case = cases.two_masters_three_slaves()
    path = write(tmp_path, case.content, "c.pcap")
    run = run_analysis(path, AnalysisOptions())
    document = build(path, run)
    accounting = run.context.streams.accounting
    capture = document["capture"]
    assert isinstance(capture, dict)
    assert capture["frames"] == accounting.packets
    assert capture["ptp_messages"] == accounting.ptp_messages
    assert accounting.first_ns is not None
    assert accounting.last_ns is not None
    assert capture["duration_ns"] == accounting.last_ns - accounting.first_ns
    assert len(document["streams"]) == len(run.context.streams.streams)
    assert len(document["findings"]) == len(run.findings)
    assert len(document["checks"]) == len(run.checks)
    assert [item["name"] for item in document["analyzers"]] == list(run.results)
    assert sum(item["count"] for item in document["message_counts"]) == accounting.ptp_messages
    ports = document["topology"]["ports"]
    assert {tuple(item["roles"]) for item in ports} >= {("master",), ("slave",)}


def test_check_references_point_at_findings(tmp_path: Path) -> None:
    _, document = from_case(tmp_path, cases.unusual_values)
    findings = document["findings"]
    assert isinstance(findings, list)
    ids = {item["id"] for item in findings}
    assert ids == set(range(1, len(findings) + 1))
    referenced = {ref for check in document["checks"] for ref in check["findings"]}
    assert referenced
    assert referenced <= ids


def test_episodes_incidents_and_diagnosis(tmp_path: Path) -> None:
    path, document = from_case(tmp_path, cases.episode_1pct)
    episodes = document["episodes"]
    assert isinstance(episodes, dict)
    incidents = episodes["incidents"]
    assert isinstance(incidents, list)
    assert incidents
    episode_ids = {item["id"] for item in episodes["episodes"]}
    for incident in incidents:
        assert isinstance(incident, dict)
        assert set(incident["episodes"]) <= episode_ids
        assert incident["start_ns"] <= incident["end_ns"]
    diagnosis = document["diagnosis"]
    assert isinstance(diagnosis, dict)
    assert diagnosis["capture_point"] == "unknown"
    slave = build(path, capture_point=CapturePoint.SLAVE)
    assert slave["diagnosis"]["capture_point"] == "slave"
    assert schema_errors(slave) == []


def test_without_episodes_the_sections_are_null(tmp_path: Path) -> None:
    case = cases.udp_ipv4()
    path = write(tmp_path, case.content, "c.pcap")
    document = build(path, with_episodes=False)
    assert document["episodes"] is None
    assert document["diagnosis"] is None
    assert schema_errors(document) == []


def test_damage_and_interfaces(tmp_path: Path) -> None:
    _, damaged = from_case(tmp_path, cases.truncated_file)
    damage = damaged["input"]["damage"]
    assert damage["kind"] in {"truncated", "corrupt"}
    _, multi = from_case(tmp_path, cases.pcapng_multi)
    interfaces = multi["input"]["interfaces"]
    assert len(interfaces) > 1
    assert multi["input"]["format"] == "pcapng"


def test_announce_changes_have_descriptions(tmp_path: Path) -> None:
    _, document = from_case(tmp_path, cases.two_masters_three_slaves)
    changes = [change for stream in document["streams"] for change in stream["announce_changes"]]
    assert changes
    first = changes[0]
    assert isinstance(first, dict)
    assert len(str(first["grandmaster_identity"])) == len("001b19.fffe.000001")
    assert first["clock_class_text"]


def _with_finding(run: AnalysisRun, finding: Finding) -> AnalysisRun:
    results = dict(run.results)
    results["extra"] = AnalyzerResult(findings=(finding,))
    return dataclasses.replace(run, results=results)


def test_free_form_finding_data_is_converted(tmp_path: Path) -> None:
    case = cases.udp_ipv4()
    path = write(tmp_path, case.content, "c.pcap")
    finding = Finding(
        "ODD_DATA",
        Severity.WARNING,
        "extra",
        None,
        (1, 2),
        None,
        None,
        "odd",
        {"raw": b"\x01\x02", "nan": float("nan"), "set": frozenset({2, 1}), "nested": {"severity": Severity.ERROR}},
    )
    document = build(path, _with_finding(run_analysis(path, AnalysisOptions()), finding))
    extra = document["findings"][-1]
    assert extra["data"] == {"raw": "0102", "nan": None, "set": [1, 2], "nested": {"severity": 30}}
    assert extra["frames_total"] == 2
    assert extra["severity"] == "warning"
    analyzers = {item["name"]: item for item in document["analyzers"]}
    assert analyzers["extra"]["title"] == "extra"
    assert schema_errors(document) == []


def test_truncated_evidence_keeps_the_total(tmp_path: Path) -> None:
    case = cases.udp_ipv4()
    path = write(tmp_path, case.content, "c.pcap")
    finding = Finding("MANY", Severity.INFO, "extra", None, tuple(range(1, 21)), None, None, "m", {"frames_total": 500})
    document = build(path, _with_finding(run_analysis(path, AnalysisOptions()), finding))
    extra = document["findings"][-1]
    assert len(extra["frames"]) == 20
    assert extra["frames_total"] == 500


def test_result_follows_fail_on(tmp_path: Path) -> None:
    case = cases.unusual_values()
    path = write(tmp_path, case.content, "c.pcap")
    run = run_analysis(path, AnalysisOptions())
    strict = build(path, run, fail_on=Severity.WARNING)["result"]
    lenient = build(path, run, fail_on=Severity.ERROR)["result"]
    assert isinstance(strict, dict)
    assert isinstance(lenient, dict)
    assert strict["fail_on"] == "warning"
    assert strict["highest_severity"] == lenient["highest_severity"]
    assert strict["exit_code"] == (1 if strict["failed"] else 0)
    assert strict["problem_findings"] >= lenient["problem_findings"]


def test_no_ptp_traffic(tmp_path: Path) -> None:
    path = write(tmp_path, cases.udp_ipv4().content, "c.pcap")
    run = run_analysis(path, AnalysisOptions(udp_ports=frozenset({9})))
    document = build(path, run)
    assert document["streams"] == []
    assert document["capture"]["ptp_messages"] == 0
    assert schema_errors(document) == []


def test_port_links_and_summaries(tmp_path: Path) -> None:
    case = cases.two_masters_three_slaves()
    path = write(tmp_path, case.content, "c.pcap")
    run = run_analysis(path, AnalysisOptions())
    document = build(path, run)
    ports = {item["port"]: item for item in document["topology"]["ports"]}
    for item in run.context.topology.ports:
        expected = None if item.master is None else str(item.master)
        assert ports[str(item.key.port)]["master"] == expected
    assert any(item["master"] is None for item in ports.values())
    assert any(item["master"] is not None for item in ports.values())
    quality = run.results["capture_quality"].summary
    assert quality
    assert document["capture"]["quality"] == quality
    summaries = {item["name"]: item["summary"] for item in document["analyzers"]}
    assert summaries["capture_quality"] == quality
    assert summaries["sequence"] is None


def test_peer_links(tmp_path: Path) -> None:
    case = cases.peer_delay_gptp()
    path = write(tmp_path, case.content, "c.pcap")
    run = run_analysis(path, AnalysisOptions())
    peers = build(path, run)["topology"]["peers"]
    assert len(peers) == len(run.context.topology.peers) > 0
    for item, link in zip(peers, run.context.topology.peers, strict=True):
        assert item["requester"] == str(link.requester)
        assert item["responder"] == (None if link.responder is None else str(link.responder))
        assert item["requests"] == link.requests


def test_stream_times(tmp_path: Path) -> None:
    case = cases.udp_ipv4()
    path = write(tmp_path, case.content, "c.pcap")
    run = run_analysis(path, AnalysisOptions())
    streams = build(path, run)["streams"]
    for item, stream in zip(streams, run.context.streams.streams.values(), strict=True):
        assert (item["first_ns"], item["last_ns"]) == (stream.first_ns, stream.last_ns)
        assert item["first_utc"].endswith("Z")


def test_empty_stream_has_no_times(tmp_path: Path) -> None:
    case = cases.udp_ipv4()
    path = write(tmp_path, case.content, "c.pcap")
    run = run_analysis(path, AnalysisOptions())
    key, stream = next(iter(run.context.streams.streams.items()))
    run.context.streams.streams[key] = Stream(stream.key)
    item = build(path, run)["streams"][0]
    assert (item["count"], item["first_ns"], item["last_ns"], item["first_utc"]) == (0, None, None, None)
    assert item["rate_per_s"] is None
