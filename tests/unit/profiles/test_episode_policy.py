"""Episode detection parameters: built-in values, validation and TOML overrides."""

from dataclasses import replace
from pathlib import Path

import pytest

from ptp_analyzer.model.series import Metric
from ptp_analyzer.profiles import BUILTIN_PROFILES, ProfileFileError, load_profile_file
from ptp_analyzer.profiles.episode_policy import DEFAULT_EPISODE_POLICY, EpisodePolicy, MetricPolicy

MS = 1_000_000


def test_every_profile_has_a_policy_for_every_metric() -> None:
    for profile in BUILTIN_PROFILES:
        assert profile.episodes is DEFAULT_EPISODE_POLICY
    assert {metric for metric, _ in DEFAULT_EPISODE_POLICY.metrics} == set(Metric)
    assert DEFAULT_EPISODE_POLICY.metric(Metric.DELTA_FWD) == MetricPolicy(10, 1 * MS)


def test_threshold_and_merge_gap() -> None:
    policy = MetricPolicy(10, 1 * MS, 0.1)
    assert policy.threshold(mad_ns=2_000, nominal_ns=62_500_000) == 6_250_000
    assert policy.threshold(mad_ns=900_000, nominal_ns=62_500_000) == 9_000_000
    assert MetricPolicy(10, 1 * MS).threshold(mad_ns=0, nominal_ns=62_500_000) == 1 * MS
    assert DEFAULT_EPISODE_POLICY.merge_gap(62_500_000) == 2_000 * MS
    assert DEFAULT_EPISODE_POLICY.merge_gap(1_000 * MS) == 16_000 * MS


def test_with_metric_replaces_one_entry() -> None:
    changed = DEFAULT_EPISODE_POLICY.with_metric(Metric.RX_TIMING, MetricPolicy(3, 7))
    assert changed.metric(Metric.RX_TIMING) == MetricPolicy(3, 7)
    assert changed.metric(Metric.TX_TIMING) == DEFAULT_EPISODE_POLICY.metric(Metric.TX_TIMING)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"metrics": DEFAULT_EPISODE_POLICY.metrics[1:]}, "exactly one entry per metric"),
        ({"metrics": (*DEFAULT_EPISODE_POLICY.metrics, DEFAULT_EPISODE_POLICY.metrics[0])}, "exactly one entry"),
        ({"min_samples": 2}, "min_samples"),
        ({"merge_intervals": 0}, "must not be negative"),
        ({"incident_gap_ns": -1}, "must not be negative"),
        ({"release": 0.0}, "release"),
        ({"release": 1.5}, "release"),
    ],
)
def test_policy_validation(change: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        replace(DEFAULT_EPISODE_POLICY, **change)  # type: ignore[arg-type]


@pytest.mark.parametrize(("k", "floor", "intervals"), [(0, 0, 0.0), (1, -1, 0.0), (1, 0, -0.5)])
def test_metric_policy_validation(k: float, floor: int, intervals: float) -> None:
    with pytest.raises(ValueError, match=r"positive|negative"):
        MetricPolicy(k, floor, intervals)


def test_lookup_of_a_missing_metric_raises() -> None:
    incomplete = object.__new__(EpisodePolicy)
    object.__setattr__(incomplete, "metrics", ())
    with pytest.raises(KeyError):
        incomplete.metric(Metric.DELTA_FWD)


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "custom.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_toml_overrides(tmp_path: Path) -> None:
    text = """
base = "g8275.1"
[episodes]
min_samples = 50
merge_intervals = 32
merge_min_ms = 500
release = 0.25
incident_gap_ms = 5000
[episodes.delta_fwd]
floor_us = 300
[episodes.dreq_gap]
k = 3.5
floor_intervals = 1.5
"""
    policy = load_profile_file(_write(tmp_path, text)).episodes
    assert (policy.min_samples, policy.merge_intervals, policy.merge_min_ns) == (50, 32, 500 * MS)
    assert (policy.release, policy.incident_gap_ns) == (0.25, 5_000 * MS)
    assert policy.metric(Metric.DELTA_FWD) == MetricPolicy(10, 300_000)
    assert policy.metric(Metric.DREQ_GAP) == MetricPolicy(3.5, 0, 1.5)
    assert policy.metric(Metric.DELTA_REV) == DEFAULT_EPISODE_POLICY.metric(Metric.DELTA_REV)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("episodes = 1\n", "episodes: expected a table, got integer"),
        ("[episodes]\nmerge = 3\n", "episodes.merge: unknown key"),
        ("[episodes]\nmin_samples = 2\n", "episodes.min_samples: 2 is outside 3..1000000"),
        ("[episodes]\nmerge_intervals = 0\n", "episodes.merge_intervals: 0 is outside 1..100000"),
        ("[episodes]\nmerge_min_ms = -1\n", "episodes.merge_min_ms: -1 is outside 0..3600000"),
        ("[episodes]\nrelease = 0\n", "episodes.release: 0 must be above 0 and at most 1"),
        ("[episodes]\nincident_gap_ms = 4000000\n", "episodes.incident_gap_ms: 4000000 is outside"),
        ("[episodes.delta_fwd]\nfloor_ms = 3\n", "episodes.delta_fwd.floor_ms: unknown key"),
        ("[episodes.delta_fwd]\nk = 0\n", "episodes.delta_fwd.k: must be above 0"),
        ("[episodes.delta_fwd]\nk = true\n", "episodes.delta_fwd.k: expected a number, got boolean"),
        ("[episodes.delta_fwd]\nk = 2000\n", "episodes.delta_fwd.k: 2000 is outside 0..1000"),
        ("[episodes.delta_fwd]\nfloor_us = 1.5\n", "episodes.delta_fwd.floor_us: expected an integer"),
        ("[episodes.delta_fwd]\nfloor_intervals = -1\n", "episodes.delta_fwd.floor_intervals: -1 is outside"),
        ("[episodes]\ndelta_fwd = 5\n", "episodes.delta_fwd: expected a table, got integer"),
    ],
)
def test_toml_errors(tmp_path: Path, text: str, message: str) -> None:
    path = _write(tmp_path, 'base = "g8275.1"\n' + text)
    with pytest.raises(ProfileFileError) as raised:
        load_profile_file(path)
    assert message in str(raised.value)
