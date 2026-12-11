"""find_episodes on whole analysis runs: series and events in, episodes and incidents out."""

from dataclasses import replace
from pathlib import Path

from ptp_analyzer.episodes import find_episodes
from ptp_analyzer.model import Severity
from ptp_analyzer.model.series import Metric
from ptp_analyzer.profiles import G8275_1
from ptp_analyzer.profiles.episode_policy import MetricPolicy
from tests.builders.scenarios import SYNC_INTERVAL, T0, master, slave
from tests.helpers import analyze_records

MS = 1_000_000


def test_healthy_capture_has_series_but_no_episodes(tmp_path: Path) -> None:
    result = find_episodes(analyze_records(tmp_path, master(200) + slave(190)))
    assert result.series >= 5
    assert result.events == 0
    assert result.episodes == ()
    assert result.incidents == ()
    assert result.skipped == ()


def test_queueing_burst_is_one_warning_incident(tmp_path: Path) -> None:
    burst = range(100, 112)
    run = analyze_records(tmp_path, master(240, delay=lambda index: 3 * MS if index in burst else 0) + slave(230))
    result = find_episodes(run)
    (incident,) = [item for item in result.incidents if item.severity is Severity.WARNING]
    delta = [episode for episode in incident.episodes if episode.metric == "delta_fwd"]
    assert len(delta) == 1
    assert delta[0].start_ns == T0 + 100 * SYNC_INTERVAL + 3 * MS
    assert delta[0].end_ns == T0 + 111 * SYNC_INTERVAL + 3 * MS
    assert delta[0].anomalies == 12
    assert [episode.id for episode in result.episodes] == list(range(1, len(result.episodes) + 1))


def test_outage_becomes_event_episodes_with_their_codes(tmp_path: Path) -> None:
    result = find_episodes(analyze_records(tmp_path, master(240, skip=set(range(100, 110)))))
    codes = {episode.metric for episode in result.episodes}
    assert {"SEQ_GAP", "INTERVAL_GAP_TIMEOUT"} <= codes
    gap = next(
        episode
        for episode in result.episodes
        if episode.metric == "SEQ_GAP" and episode.subject.label.startswith("Sync")
    )
    assert gap.start_ns == T0 + 99 * SYNC_INTERVAL
    assert gap.severity is Severity.WARNING


def test_short_series_are_listed_as_skipped(tmp_path: Path) -> None:
    result = find_episodes(analyze_records(tmp_path, master(20)))
    assert result.episodes == ()
    assert {item.metric for item in result.skipped} == {"tx_timing", "rx_timing", "fup_delay"}
    assert all("at least 30 needed" in item.reason for item in result.skipped)


def test_profile_policy_applies(tmp_path: Path) -> None:
    records = master(240, delay=lambda index: 600_000 if index in (100, 101) else 0)
    assert find_episodes(analyze_records(tmp_path, records)).episodes == ()
    sensitive = replace(G8275_1, episodes=G8275_1.episodes.with_metric(Metric.DELTA_FWD, MetricPolicy(10, 300_000)))
    result = find_episodes(analyze_records(tmp_path, records, profile=sensitive))
    (episode,) = result.episodes
    assert episode.metric == "delta_fwd"
    assert episode.severity is Severity.WARNING


def test_analyzer_selection_limits_the_inputs(tmp_path: Path) -> None:
    run = analyze_records(
        tmp_path, master(240, delay=lambda index: 3 * MS if index in (100, 101) else 0), only=("inventory",)
    )
    result = find_episodes(run)
    assert (result.series, result.events, result.episodes) == (0, 0, ())
