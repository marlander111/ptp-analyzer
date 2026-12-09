"""P3 acceptance on the laboratory corpus: protocol checks agree with the ground truth of every scenario."""

import functools
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from ptp_analyzer.analysis import AnalysisOptions, AnalysisRun, CheckStatus, run_analysis
from ptp_analyzer.model import Severity
from tests.paths import LAB_DIR

HEALTHY = ("healthy", "udp_e2e", "udp6_e2e", "udp_g8275_2", "p2p_gptp")
GROUND_TRUTH = sorted(LAB_DIR.glob("*.json"))
FAULTY = [path for path in GROUND_TRUTH if path.stem not in HEALTHY]
ANNOUNCE_INTERVAL = 125_000_000
CONSEQUENCE_MARGIN = 500_000_000
"""How far after an event its consequence may still show: announceReceiptTimeout (3 x 125 ms) + 1 interval, e.g.
the former grandmaster announcing again after the new one stopped."""
PTP_TYPES = {"0": "Sync", "8": "Follow_Up", "11": "Announce", "9": "Delay_Resp"}


@functools.cache
def analysed(name: str) -> AnalysisRun:
    return run_analysis(LAB_DIR / f"{name}.pcap", AnalysisOptions())


@functools.cache
def ground_truth(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((LAB_DIR / f"{name}.json").read_text(encoding="utf-8"))
    return data


def problems(run: AnalysisRun) -> list[Any]:
    return [finding for finding in run.findings if finding.severity >= Severity.WARNING]


@pytest.mark.parametrize("name", HEALTHY)
def test_healthy_scenarios_pass_every_check(name: str) -> None:
    run = analysed(name)
    assert problems(run) == []
    assert run.checks
    assert {check.status for check in run.checks} == {CheckStatus.PASS}


@pytest.mark.parametrize("gt_path", FAULTY, ids=lambda path: path.stem)
def test_evidence_lies_inside_ground_truth_events(gt_path: Path) -> None:
    run = analysed(gt_path.stem)
    windows = [(event["start_ns"], event["end_ns"]) for event in ground_truth(gt_path.stem)["events"]]
    times = {
        frame: capture
        for stream in run.context.streams.streams.values()
        for frame, capture in zip(stream.frame_no, stream.capture_ns, strict=True)
    }
    outside = [
        (str(finding.code), frame)
        for finding in problems(run)
        for frame in finding.frame_nos
        if min(max(start - times[frame], times[frame] - end, 0) for start, end in windows) > CONSEQUENCE_MARGIN
    ]
    assert outside == []


def test_grandmaster_degradation() -> None:
    run = analysed("gm_degraded")
    classes = sorted(
        (finding for finding in run.findings if finding.code.startswith("ANNOUNCE_CLOCK_CLASS")),
        key=lambda finding: finding.capture_ns_start or 0,
    )
    assert [(str(item.code), item.severity) for item in classes] == [
        ("ANNOUNCE_CLOCK_CLASS_HOLDOVER", Severity.WARNING),
        ("ANNOUNCE_CLOCK_CLASS_DEGRADED", Severity.ERROR),
        ("ANNOUNCE_CLOCK_CLASS_RECOVERED", Severity.INFO),
    ]
    events = sorted(event["start_ns"] for event in ground_truth("gm_degraded")["events"])
    for finding, event in zip(classes, events, strict=True):
        assert 0 <= (finding.capture_ns_start or 0) - event <= ANNOUNCE_INTERVAL
    traceability = sorted(
        (finding for finding in run.findings if "TRACEABILITY" in finding.code),
        key=lambda finding: finding.capture_ns_start or 0,
    )
    assert [str(item.code) for item in traceability] == ["ANNOUNCE_TRACEABILITY_LOST", "ANNOUNCE_TRACEABILITY_RESTORED"]
    announce = next(check for check in run.checks if check.check == "announce")
    assert announce.status is CheckStatus.FAIL
    assert "clockClass 6 -> 7 -> 140 -> 6" in announce.summary


def test_grandmaster_change_and_return() -> None:
    run = analysed("gm_change")
    changes = sorted(
        (finding for finding in run.findings if finding.code == "ANNOUNCE_GM_CHANGED"),
        key=lambda finding: finding.capture_ns_end or 0,
    )
    first, second = sorted(ground_truth("gm_change")["events"], key=lambda event: event["start_ns"])
    assert len(changes) == 2
    first_seen = (changes[0].capture_ns_end or 0) - first["start_ns"]
    assert -ANNOUNCE_INTERVAL <= first_seen <= first["end_ns"] - first["start_ns"] + ANNOUNCE_INTERVAL
    back = (changes[1].capture_ns_end or 0) - second["start_ns"]
    assert 0 <= back <= second["end_ns"] - second["start_ns"] + CONSEQUENCE_MARGIN
    hand_over = [finding for finding in run.findings if finding.code == "INTERVAL_PAUSE_OTHER_MASTER"]
    assert hand_over
    assert "INTERVAL_GAP_TIMEOUT" not in {str(finding.code) for finding in run.findings}


def test_sequence_loss_matches_the_removed_frames() -> None:
    run = analysed("seq_loss")
    events = ground_truth("seq_loss")["events"]
    removed: Counter[str] = Counter()
    for event in events:
        for message_type, count in event["params"].get("removed_by_message_type", {}).items():
            removed[PTP_TYPES[message_type]] += count
    lost = {
        finding.message.split(" ")[0]: finding.data["lost"] for finding in run.findings if finding.code == "SEQ_GAP"
    }
    assert lost == {"Sync": removed["Sync"], "Follow_Up": removed["Follow_Up"], "Announce": removed["Announce"]}
    random_loss = next(event for event in events if event["kind"] == "frame_removal_random")["params"]
    sync_only = random_loss["removed_by_message_type"].get("0", 0) - random_loss["removed_by_message_type"].get("8", 0)
    orphans = [finding.data["count"] for finding in run.findings if finding.code == "TWO_STEP_FUP_ORPHAN"]
    assert orphans == [sync_only]
    missing = [finding.data["count"] for finding in run.findings if finding.code == "DRESP_MISSING"]
    assert missing == [removed["Delay_Resp"]]
    outage = next(event for event in events if event["kind"] == "frame_removal_outage")
    timeouts = [finding for finding in run.findings if finding.code == "INTERVAL_GAP_TIMEOUT"]
    assert {finding.message.split(" ")[0] for finding in timeouts} == {"Sync", "Announce"}
    for finding in timeouts:
        assert outage["start_ns"] - ANNOUNCE_INTERVAL <= (finding.capture_ns_start or 0)
        assert (finding.capture_ns_end or 0) <= outage["end_ns"] + 2 * ANNOUNCE_INTERVAL
    assert not [finding for finding in run.findings if finding.code.startswith(("INTERVAL_CAPTURE", "INTERVAL_PTP"))]


def test_delay_request_pauses_only_where_the_slave_was_starved() -> None:
    with_gaps = {path.stem for path in GROUND_TRUTH if any(f.code == "DREQ_GAP" for f in analysed(path.stem).findings)}
    assert with_gaps == {"slave_freeze", "slave_cpu_overload", "mirror_multi_slave", "gm_change"}
    affected = set(ground_truth("mirror_multi_slave")["expected"]["affected_streams"])
    gaps = [finding for finding in analysed("mirror_multi_slave").findings if finding.code == "DREQ_GAP"]
    assert {finding.message.split(":")[0].removeprefix("slave ") for finding in gaps} == affected


def test_mirror_keeps_three_slave_sessions_apart() -> None:
    run = analysed("mirror_multi_slave")
    delay = [check for check in run.checks if check.check == "delay_e2e"]
    assert len(delay) == 4
    statuses = Counter(check.status for check in delay)
    assert statuses == Counter({CheckStatus.PASS: 3, CheckStatus.WARN: 1})
