"""Profile conformance of the traffic and the forced/suggested profile per domain."""

from pathlib import Path

from ptp_analyzer.analysis import AnalysisOptions, load_capture
from ptp_analyzer.profiles import (
    DEFAULT_E2E,
    G8275_1,
    GPTP,
    ConflictKind,
    profile_conflicts,
    resolve_profiles,
)
from ptp_analyzer.streams import StreamSet
from tests.builders import cases
from tests.builders.capture_files import pcap_bytes
from tests.builders.scenarios import master, slave
from tests.helpers import write


def streams_of(tmp_path: Path, content: bytes) -> StreamSet:
    return load_capture(write(tmp_path, content), AnalysisOptions()).streams


def test_conforming_traffic_has_no_conflicts(tmp_path: Path) -> None:
    streams = streams_of(tmp_path, pcap_bytes(master(20) + slave(20)))
    assert profile_conflicts(G8275_1, streams, 24, 0) == []


def test_every_contradiction_with_frames(tmp_path: Path) -> None:
    streams = streams_of(tmp_path, pcap_bytes(master(20) + slave(20)))
    conflicts = {conflict.kind: conflict for conflict in profile_conflicts(GPTP, streams, 24, 0)}
    assert set(conflicts) == {ConflictKind.DELAY_MECHANISM, ConflictKind.MAJOR_SDO_ID}
    mechanism = conflicts[ConflictKind.DELAY_MECHANISM]
    assert mechanism.message == "end-to-end delay messages where gptp uses peer-to-peer"
    assert mechanism.frames
    assert mechanism.first_ns <= mechanism.last_ns
    assert conflicts[ConflictKind.MAJOR_SDO_ID].message == "majorSdoId 0 where gptp uses 1"


def test_transport_and_domain_conflicts(tmp_path: Path) -> None:
    streams = streams_of(tmp_path, cases.udp_ipv4().content)
    conflicts = {conflict.kind: conflict.message for conflict in profile_conflicts(G8275_1, streams, 0, 0)}
    assert conflicts == {
        ConflictKind.TRANSPORT: "UDPv4 transport where g8275.1 allows L2",
        ConflictKind.DOMAIN: "domain 0 outside 24-43 of g8275.1",
    }


def test_an_empty_group_has_no_conflicts(tmp_path: Path) -> None:
    streams = streams_of(tmp_path, pcap_bytes(master(5)))
    assert profile_conflicts(G8275_1, streams, 99, 0) == []


def test_forced_profile_applies_to_every_domain(tmp_path: Path) -> None:
    streams = streams_of(tmp_path, cases.udp_ipv4().content)
    (resolved,) = resolve_profiles(streams, G8275_1)
    assert resolved.forced is True
    assert resolved.profile is G8275_1
    assert resolved.reasons == ("selected by the user",)
    assert resolved.caveats == (
        "UDPv4 transport where g8275.1 allows L2",
        "domain 0 outside 24-43 of g8275.1",
    )


def test_without_a_forced_profile_the_suggestion_is_used(tmp_path: Path) -> None:
    streams = streams_of(tmp_path, cases.udp_ipv4().content)
    (resolved,) = resolve_profiles(streams)
    assert resolved.forced is False
    assert resolved.profile is DEFAULT_E2E
