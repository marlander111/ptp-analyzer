"""P4a acceptance on the lab corpus and the held-out corpus: episodes agree with the ground truth.

Criterion 1 (decision 2026-12-11): every ground-truth event has a warning episode on an affected stream; the
warning episodes start no later than one interval after the first trace of the event in the data and end no
earlier than one interval before the last one, and stay inside the event window. A trace is a sample of an
affected stream beyond its anomaly threshold, or an occurrence behind a protocol finding at or above warning.
Pulses that left no trace in the capture (a freeze after which ptp4l would have waited anyway, a stall with no
frame in it) cannot be seen by any detector and do not count. Instant events (shorter than 1 s: a grandmaster
appearing, a clockClass change) need a warning episode starting or ending within the consequence margin.
Criterion 2: no warning episode outside the windows, none in healthy scenarios.
"""

import functools
import json
import random
from pathlib import Path
from typing import Any

import pytest

from ptp_analyzer.analysis import AnalysisOptions, AnalysisRun, run_analysis
from ptp_analyzer.analysis.evidence import median
from ptp_analyzer.analysis.robust import mad
from ptp_analyzer.episodes import Episode, EpisodeResult, find_episodes
from ptp_analyzer.episodes.detect import RESOLUTION_FACTOR
from ptp_analyzer.model import Severity
from ptp_analyzer.model.series import Side
from ptp_analyzer.profiles.episode_policy import DEFAULT_EPISODE_POLICY
from tests.builders.capture_files import pcap_bytes
from tests.builders.cases import T0
from tests.builders.synth import Endpoint, MasterSpec, Scenario, SlaveSpec, synthesize
from tests.helpers import write
from tests.paths import LAB_DIR, LAB_VALIDATION_DIR

HEALTHY = ("healthy", "udp_e2e", "udp6_e2e", "udp_g8275_2", "p2p_gptp")
CORPORA = [*sorted(LAB_DIR.glob("*.json")), *sorted(LAB_VALIDATION_DIR.glob("*.json"))]
FAULTY = [path for path in CORPORA if path.stem not in HEALTHY]
SECOND = 1_000_000_000
INSTANT = SECOND
"""Events shorter than this are instants (a change), longer ones are periods with traces."""
CONSEQUENCE_MARGIN = 2 * SECOND
"""Reactions to an instant event: announceReceiptTimeout, BMCA and the slave's next requests."""
SIDE_EFFECTS = {"dresp_turnaround", "dreq_gap", "DREQ_GAP", "DRESP_MISSING"}
"""Warning episodes allowed on streams the ground truth calls unaffected (decision 2026-12-11): Delay_Resp
travels the congested forward path or hits the slave's receive stall; the slave pauses and misses responses
while the grandmaster changes or is away."""


def ids(path: Path) -> str:
    return f"{path.parent.name}/{path.stem}"


@functools.cache
def analysed(path: Path) -> tuple[AnalysisRun, EpisodeResult]:
    run = run_analysis(path.with_suffix(".pcap"), AnalysisOptions())
    return run, find_episodes(run)


@functools.cache
def ground_truth(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def interval(path: Path) -> int:
    milliseconds: float = ground_truth(path)["nominal"].get("sync_ms", 62.5)
    return round(milliseconds * 1_000_000)


def windows(path: Path) -> list[tuple[int, int]]:
    """Event windows widened by two intervals (periods) or the consequence margin (instants)."""
    margin = 2 * interval(path)
    return [
        (
            event["start_ns"] - (margin if long else CONSEQUENCE_MARGIN),
            event["end_ns"] + (margin if long else CONSEQUENCE_MARGIN),
        )
        for event in ground_truth(path)["events"]
        for long in [event["end_ns"] - event["start_ns"] >= INSTANT]
    ]


def warnings(result: EpisodeResult) -> list[Episode]:
    return [episode for episode in result.episodes if episode.severity >= Severity.WARNING]


def traces(path: Path, run: AnalysisRun, start: int, end: int) -> list[int]:
    affected = set(ground_truth(path)["expected"]["affected_streams"])
    resolution = max(item.resolution_ns for item in run.context.capture.interfaces)
    found: list[int] = []
    for result in run.results.values():
        for series in result.series:
            if series.subject.port not in affected:
                continue
            center = median(series.value)
            policy = DEFAULT_EPISODE_POLICY.metric(series.metric)
            threshold = max(
                policy.threshold(mad(series.value, center), series.nominal_ns), round(RESOLUTION_FACTOR * resolution)
            )
            upper = series.metric.info.side is Side.UPPER
            found.extend(
                time
                for time, value in zip(series.time_ns, series.value, strict=True)
                if start <= time <= end and ((value - center) if upper else abs(value - center)) > threshold
            )
        for event in result.events:
            if event.subject.port in affected and event.severity >= Severity.WARNING and not event.lasting:
                found.extend(time for time in (event.begin_ns, event.time_ns) if start <= time <= end)
    return sorted(found)


@pytest.mark.parametrize("path", FAULTY, ids=ids)
def test_every_event_has_a_warning_episode_at_its_traces(path: Path) -> None:
    run, result = analysed(path)
    affected = set(ground_truth(path)["expected"]["affected_streams"])
    step = interval(path)
    for event, (low, high) in zip(ground_truth(path)["events"], windows(path), strict=True):
        hits = [
            episode
            for episode in warnings(result)
            if episode.subject.port in affected and episode.start_ns <= high and episode.end_ns >= low
        ]
        assert hits, f"{event['kind']}: no warning episode on an affected stream"
        if event["end_ns"] - event["start_ns"] < INSTANT:
            edges = [time for episode in hits for time in (episode.start_ns, episode.end_ns)]
            assert any(abs(time - event["start_ns"]) <= CONSEQUENCE_MARGIN for time in edges), event["kind"]
            continue
        seen = traces(path, run, low, high)
        assert seen, f"{event['kind']}: no trace in the data"
        assert min(episode.start_ns for episode in hits) <= seen[0] + step, event["kind"]
        assert max(episode.end_ns for episode in hits) >= seen[-1] - step, event["kind"]
        assert all(low <= episode.start_ns and episode.end_ns <= high for episode in hits if not episode.lasting), (
            event["kind"]
        )


@pytest.mark.parametrize("path", CORPORA, ids=ids)
def test_no_warning_episode_outside_the_event_windows(path: Path) -> None:
    _, result = analysed(path)
    spans = windows(path)
    outside = [
        f"{episode.metric} {episode.subject.label}"
        for episode in warnings(result)
        if not any(episode.start_ns <= high and episode.end_ns >= low for low, high in spans)
    ]
    assert outside == []
    if path.stem in HEALTHY:
        assert warnings(result) == []
        assert [incident for incident in result.incidents if incident.severity >= Severity.WARNING] == []


@pytest.mark.parametrize("path", FAULTY, ids=ids)
def test_unaffected_streams_show_only_known_side_effects(path: Path) -> None:
    _, result = analysed(path)
    affected = set(ground_truth(path)["expected"]["affected_streams"])
    side = {
        episode.metric
        for episode in warnings(result)
        if episode.subject.port is not None and episode.subject.port not in affected
    }
    assert side <= SIDE_EFFECTS


@pytest.mark.parametrize("path", CORPORA, ids=ids)
def test_no_steps_in_the_corpus(path: Path) -> None:
    run, _ = analysed(path)
    steps = {
        str(finding.code)
        for finding in run.findings
        if str(finding.code).endswith("_STEP") and "TWO_STEP" not in str(finding.code)
    }
    assert steps == set()


def test_one_percent_episode(tmp_path: Path) -> None:
    """Design criterion 3: 3 s of queueing in a 10-minute capture, start and end within one interval."""
    start, end = T0 + 300 * SECOND, T0 + 303 * SECOND
    rng = random.Random(7)

    def queueing(ts_ns: int, message_type: int) -> int:
        if start <= ts_ns <= end and message_type in (0, 8, 9, 11):
            return rng.randint(2_000_000, 8_000_000)
        return rng.randint(0, 20_000)

    gm, receiver = Endpoint("00:1b:19:00:00:01"), Endpoint("02:00:00:00:00:11")
    scenario = Scenario(
        start_ns=T0,
        duration_ns=600 * SECOND,
        masters=[MasterSpec(gm)],
        slaves=[SlaveSpec(receiver, gm)],
        rx_delay=queueing,
    )
    path = write(tmp_path, pcap_bytes(synthesize(scenario).records), "one_percent.pcap")
    result = find_episodes(run_analysis(path, AnalysisOptions()))
    sync = 62_500_000
    (delta,) = [episode for episode in warnings(result) if episode.metric == "delta_fwd"]
    assert abs(delta.start_ns - start) <= sync
    assert abs(delta.end_ns - end) <= sync
    assert all(
        start - sync <= incident.start_ns and incident.end_ns <= end + sync
        for incident in result.incidents
        if incident.severity >= Severity.WARNING
    )
