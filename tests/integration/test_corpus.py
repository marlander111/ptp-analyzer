"""The committed corpus: integrity (SHA-256), ground-truth schema and fault visibility."""

import hashlib
import json
import re
from pathlib import Path

import pytest

from ptplab.groundtruth import GroundTruth
from ptplab.pcap import read_pcap
from ptplab.ptp import parse_frame
from ptplab.verify import verify_scenario
from tests.paths import LAB_DIR, LAB_VALIDATION_DIR, PUBLIC_DIR

EXPECTED_SCENARIOS = {
    "healthy",
    "slave_freeze",
    "slave_cpu_overload",
    "slave_host_rx_jitter",
    "path_forward_congestion",
    "path_reverse",
    "gm_degraded",
    "gm_change",
    "seq_loss",
    "mirror_multi_slave",
    "udp_e2e",
    "udp6_e2e",
    "udp_g8275_2",
    "p2p_gptp",
}
HYPOTHESES = {
    "source",
    "path_forward",
    "path_reverse",
    "master_overload",
    "slave_ptp_app",
    "slave_host",
    "capture_artifact",
}
VALIDATION_SCENARIOS = EXPECTED_SCENARIOS - {"udp_e2e", "udp6_e2e", "udp_g8275_2", "p2p_gptp"}
"""The held-out corpus repeats the healthy and every fault scenario with another generator seed."""
GT_FILES = sorted(LAB_DIR.glob("*.json"))
VALIDATION_FILES = sorted(LAB_VALIDATION_DIR.glob("*.json"))


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_corpus_is_complete() -> None:
    assert {path.stem for path in GT_FILES} == EXPECTED_SCENARIOS
    assert {path.stem for path in LAB_DIR.glob("*.pcap")} == EXPECTED_SCENARIOS
    assert {path.stem for path in VALIDATION_FILES} == VALIDATION_SCENARIOS
    assert {path.stem for path in LAB_VALIDATION_DIR.glob("*.pcap")} == VALIDATION_SCENARIOS


def test_corpora_differ_in_seed_only() -> None:
    seeds = {GroundTruth.read(path).generator["seed"] for path in GT_FILES}
    validation = {GroundTruth.read(path).generator["seed"] for path in VALIDATION_FILES}
    assert len(seeds) == 1
    assert len(validation) == 1
    assert seeds != validation


@pytest.mark.parametrize("gt_path", GT_FILES + VALIDATION_FILES, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_ground_truth_consistency(gt_path: Path) -> None:
    gt = GroundTruth.read(gt_path)
    pcap = gt_path.parent / gt.pcap["file"]
    assert gt.scenario == gt_path.stem
    assert sha256(pcap) == gt.pcap["sha256"]
    packets = read_pcap(pcap).packets
    assert len(packets) == gt.pcap["frames"]
    assert packets[0].ts_ns == gt.pcap["first_ns"]
    assert set(gt.expected.hypotheses + gt.expected.acceptable) <= HYPOTHESES
    for event in gt.events:
        assert event.start_ns <= event.end_ns
        assert gt.pcap["first_ns"] <= event.start_ns <= gt.pcap["last_ns"]
        assert set(event.expected_hypotheses) <= HYPOTHESES
    ports = {node.port_identity for node in gt.nodes}
    assert set(gt.expected.affected_streams + gt.expected.unaffected_streams) <= ports
    assert gt.verification["passed"] is True


@pytest.mark.parametrize("gt_path", GT_FILES + VALIDATION_FILES, ids=lambda p: f"{p.parent.name}/{p.stem}")
def test_faults_visible_only_in_their_windows(gt_path: Path) -> None:
    report = verify_scenario(gt_path)
    failed = [f"{c.name}: {c.detail}" for c in report.checks if not c.passed]
    assert not failed


def test_public_sources_checksums() -> None:
    text = (PUBLIC_DIR / "SOURCES.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| (\S+) \| [^|]* \| [^|]* \| ([0-9a-f]{64}) \|$", text, flags=re.MULTILINE)
    assert len(rows) >= 11
    for name, digest in rows:
        matches = [p for p in PUBLIC_DIR.rglob(name) if p.is_file()]
        assert len(matches) == 1, name
        assert sha256(matches[0]) == digest, name


PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
# Real-world quirk kept on purpose: the v1 example is pcapng despite its .pcap extension.
PCAPNG_DESPITE_EXTENSION = {"ptp_example.pcap"}


@pytest.mark.parametrize("pcap", sorted(PUBLIC_DIR.rglob("*.pcap")), ids=lambda p: p.name)
def test_public_samples_contain_ptp(pcap: Path) -> None:
    is_pcapng = pcap.read_bytes()[:4] == PCAPNG_SHB
    assert is_pcapng == (pcap.name in PCAPNG_DESPITE_EXTENSION)
    if is_pcapng:
        return
    decoded = [parse_frame(p.data) for p in read_pcap(pcap).packets]
    assert any(frame is not None for frame in decoded)


def test_ground_truth_is_valid_json_utf8() -> None:
    for path in GT_FILES:
        json.loads(path.read_text(encoding="utf-8"))
