"""P2 end to end on real data: the lab corpus against ground truth, public samples against tcpdump and
tshark, and every synthetic builder case against its manifest."""

import json
import re
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from ptp_analyzer.analysis import AnalysisContext, AnalysisOptions, load_capture, run_analysis
from ptp_analyzer.capture import CaptureReader, Frame, SkipReason, decapsulate
from ptp_analyzer.codec import DecodeError, MessageType, decode
from ptp_analyzer.model import Severity
from ptp_analyzer.streams import Role
from ptp_analyzer.streams.store import event_timestamp
from tests.builders.cases import AUDIT_CASES, EDGE_CASES, BuiltCase
from tests.helpers import write
from tests.paths import LAB_DIR, PUBLIC_DIR

GROUND_TRUTH = sorted(LAB_DIR.glob("*.json"))
TCPDUMP = sorted((PUBLIC_DIR / "tcpdump").glob("*.pcap"))
ALL_CASES: tuple[Callable[[], BuiltCase], ...] = AUDIT_CASES + EDGE_CASES


def _context(path: Path) -> AnalysisContext:
    return load_capture(path, AnalysisOptions())


@pytest.mark.parametrize("gt_path", GROUND_TRUTH, ids=lambda path: path.stem)
def test_lab_topology_matches_ground_truth(gt_path: Path) -> None:
    truth: dict[str, Any] = json.loads(gt_path.read_text(encoding="utf-8"))
    context = _context(LAB_DIR / truth["pcap"]["file"])
    nodes = [node for node in truth["nodes"] if node["port_identity"]]
    grandmasters = {(node["port_identity"], node["domain"]) for node in nodes if node["role"] == "grandmaster"}
    slaves = {(node["port_identity"], node["domain"]) for node in nodes if node["role"] == "slave"}
    topology = context.topology
    assert {(str(item.key.port), item.key.domain) for item in topology.with_role(Role.MASTER)} == grandmasters
    if truth["profile"] == "gptp":  # the gPTP slave is a peer-delay partner, not a Delay_Req sender
        peers = {(str(link.requester), link.domain) for link in topology.peers}
        assert peers == grandmasters | slaves
    else:
        found = {(str(item.key.port), item.key.domain): item for item in topology.with_role(Role.SLAVE)}
        assert set(found) == slaves
        for (_port, domain), item in found.items():
            assert (str(item.master), domain) in grandmasters
            assert item.responses_received > 0
    assert {item.profile.name for item in context.profiles} == {truth["profile"]}
    accounting = context.streams.accounting
    assert accounting.packets == truth["pcap"]["frames"]
    assert accounting.ptp_messages + accounting.not_analysed == accounting.packets
    assert set(accounting.skipped) <= {SkipReason.NON_PTP}
    assert accounting.decode_errors == {}


@pytest.mark.parametrize("gt_path", GROUND_TRUTH, ids=lambda path: path.stem)
def test_lab_inventory_has_no_warnings(gt_path: Path) -> None:
    run = run_analysis(gt_path.with_suffix(".pcap"), AnalysisOptions(only=("inventory",)))
    assert [finding for finding in run.findings if finding.severity >= Severity.WARNING] == []


@pytest.mark.parametrize("path", TCPDUMP, ids=lambda path: path.stem)
def test_decoder_agrees_with_tcpdump(path: Path) -> None:
    lines = path.with_suffix(".out").read_text(encoding="utf-8").splitlines()
    with CaptureReader(path) as reader:
        packets = list(reader)
    assert len(packets) == len(lines)
    for packet, line in zip(packets, lines, strict=True):
        frame = decapsulate(packet)
        assert isinstance(frame, Frame)
        message = decode(frame.payload)
        header, body = message.header, message.body
        expected = {"seq id": header.sequence_id, "domain": header.domain, "length": header.message_length}
        for name, value in expected.items():
            match = re.search(rf"{name}: (\d+)", line)
            assert match is not None
            assert int(match.group(1)) == value, (packet.frame_no, name)
        identity = re.search(r"clock identity: 0x([0-9a-f]+)", line)
        assert identity is not None
        assert int(identity.group(1), 16) == int.from_bytes(header.source.clock_identity)
        correction = re.search(r"NS correction: (-?\d+), sub NS correction: (\d+)", line)
        assert correction is not None
        assert (int(correction.group(1)), int(correction.group(2))) == (
            header.correction_scaled >> 16,
            header.correction_scaled & 0xFFFF,
        )
        stamp = re.search(r"[A-Za-z]+TimeStamp: (\d+)\.(\d+) seconds", line)
        if stamp is not None:  # tcpdump names the Pdelay_Req timestamp "preciseOriginTimeStamp"
            timestamp = event_timestamp(body)
            assert timestamp is not None
            assert (int(stamp.group(1)), int(stamp.group(2))) == (timestamp.seconds, timestamp.nanoseconds)
        announce = re.search(r"gm clock class: (\d+), gm clock accuracy: (\d+), gm clock variance: (\d+)", line)
        if announce is not None:
            values = tuple(int(group) for group in announce.groups())
            assert values == (body.clock_class, body.clock_accuracy, body.offset_scaled_log_variance)  # type: ignore[union-attr]


def test_v1_example_is_pcapng_gptp() -> None:
    context = _context(PUBLIC_DIR / "v1" / "ptp_example.pcap")
    assert context.capture.format == "pcapng"
    assert [item.profile.name for item in context.profiles] == ["gptp"]
    assert context.streams.message_counts[MessageType.SYNC] == 55
    (link,) = context.topology.peers
    assert (link.requests, link.responses, link.follow_ups) == (6, 6, 6)


@pytest.fixture(scope="module", params=ALL_CASES, ids=lambda factory: factory.__name__)
def case(request: pytest.FixtureRequest) -> BuiltCase:
    factory: Callable[[], BuiltCase] = request.param
    return factory()


def test_builder_case_decodes_as_manifest(case: BuiltCase, tmp_path: Path) -> None:
    path = write(tmp_path, case.content, case.name + case.suffix)
    with CaptureReader(path) as reader:
        packets = list(reader)
    assert len(packets) == case.frames
    for packet, expected in zip(packets, case.manifest, strict=True):
        frame = decapsulate(packet)
        if packet.capture_ns is None:  # pcapng simple packet block: counted, not analysed
            assert frame is SkipReason.NO_TIMESTAMP
            continue
        if expected is None:
            assert not isinstance(frame, Frame) or _fails_to_decode(frame)
            continue
        assert isinstance(frame, Frame), (packet.frame_no, frame)
        header = decode(frame.payload).header
        assert (header.message_type, header.domain, header.sequence_id, str(header.source)) == (
            expected.message_type,
            expected.domain,
            expected.sequence_id,
            expected.source,
        )
        assert header.correction_scaled == expected.correction_scaled


def _fails_to_decode(frame: Frame) -> bool:
    try:
        decode(frame.payload)
    except DecodeError:
        return True
    return False


def test_audit_regressions(tmp_path: Path) -> None:
    contexts = {
        factory.__name__: _context(write(tmp_path, built.content, built.name + built.suffix))
        for factory in AUDIT_CASES
        for built in (factory(),)
    }
    vlan = contexts["vlan_unpadded"].streams.accounting  # C7: unpadded VLAN frames are not lost
    assert vlan.ptp_messages == vlan.packets
    assert len(contexts["two_masters_three_slaves"].topology.with_role(Role.SLAVE)) == 3  # C9
    assert contexts["master_only"].topology.with_role(Role.SLAVE) == []  # C6
    (unanswered,) = contexts["no_delay_resp"].topology.with_role(Role.SLAVE)  # R6
    assert unanswered.responses_received == 0
    single = contexts["single_exchange"].streams.message_counts  # R4: one Sync, minimal exchanges
    assert single[MessageType.SYNC] == 1
    assert single[MessageType.DELAY_REQ] == single[MessageType.DELAY_RESP] == 2
    sync = contexts["seq_wrap"].streams.by_type(MessageType.SYNC)[0]  # C4
    assert 65535 in sync.sequence_id
    assert 0 in sync.sequence_id
    multicast = contexts["multicast_classes"].streams.accounting  # C10
    assert multicast.skipped[SkipReason.NON_PTP].count == 1
    management = contexts["signaling_management"].streams.message_counts  # C5
    assert management[MessageType.SIGNALING] == management[MessageType.MANAGEMENT] == 1


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
@pytest.mark.parametrize("path", [*sorted(LAB_DIR.glob("*.pcap")), *TCPDUMP], ids=lambda path: path.stem)
def test_frame_count_matches_tshark(path: Path) -> None:
    """Informational cross-check; the pcap goes on stdin because AppArmor blocks tshark on the CI checkout."""
    tshark = shutil.which("tshark")
    assert tshark is not None
    result = subprocess.run(
        [tshark, "-n", "-r", "-", "-T", "fields", "-e", "frame.number"],
        input=path.read_bytes(),
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert len(result.stdout.splitlines()) == _context(path).streams.accounting.packets
