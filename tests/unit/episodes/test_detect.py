"""Episode detection on hand-made series and events: baseline, threshold, merging, hysteresis, severity."""

from array import array
from dataclasses import replace

import pytest

from ptp_analyzer.episodes import Baseline, Episode, SkippedSeries, Source
from ptp_analyzer.episodes.detect import Marker, event_episodes, markers, series_episodes
from ptp_analyzer.model import Severity
from ptp_analyzer.model.series import Metric, MetricSeries, PointEvent, Subject
from ptp_analyzer.profiles.episode_policy import DEFAULT_EPISODE_POLICY, MetricPolicy

T = 62_500_000
MS = 1_000_000
PORT = "001b19.fffe.000001-1"
SYNC = Subject(f"Sync from {PORT} d24", "sync-stream", 24, PORT)
OTHER = Subject("slave 020000.fffe.000011-1 d24", "req-stream", 24, "020000.fffe.000011-1")
POLICY = DEFAULT_EPISODE_POLICY


def make_series(values: list[int], metric: Metric = Metric.DELTA_FWD, subject: Subject = SYNC) -> MetricSeries:
    count = len(values)
    return MetricSeries(
        metric,
        subject,
        T,
        array("q", (i * T for i in range(count))),
        array("q", values),
        array("Q", range(1, count + 1)),
    )


def detect(
    values: list[int],
    *,
    metric: Metric = Metric.DELTA_FWD,
    upgrades: list[Marker] | None = None,
    resolution: float = 0.0,
) -> list[Episode]:
    outcome = series_episodes(make_series(values, metric), POLICY, resolution, upgrades or [])
    assert isinstance(outcome, list)
    return outcome


def quiet(count: int = 200) -> list[int]:
    return [(i % 5) * 1_000 for i in range(count)]


def test_short_series_are_skipped() -> None:
    outcome = series_episodes(make_series([0] * 29), POLICY, 0.0, [])
    assert outcome == SkippedSeries("delta_fwd", SYNC, "29 samples, at least 30 needed for a baseline")


def test_quiet_series_has_no_episode() -> None:
    assert detect(quiet()) == []


def test_single_spike_is_info() -> None:
    values = quiet()
    values[100] = 6 * MS
    (episode,) = detect(values)
    assert episode.severity is Severity.INFO
    assert episode.source is Source.SERIES
    assert (episode.start_ns, episode.end_ns, episode.anomalies) == (100 * T, 100 * T, 1)
    assert (episode.worst_ns, episode.worst_frame, episode.worst_time_ns) == (6 * MS - 2_000, 101, 100 * T)
    assert episode.baseline == Baseline(2_000, 1_000, 1 * MS, 200)
    assert episode.frames == (101,)
    assert (episode.open_start, episode.open_end) == (False, False)


def test_two_anomalies_within_the_merge_gap_are_a_warning() -> None:
    values = quiet()
    values[100] = values[130] = 3 * MS
    (episode,) = detect(values)
    assert episode.severity is Severity.WARNING
    assert (episode.start_ns, episode.end_ns, episode.anomalies) == (100 * T, 130 * T, 2)


def test_anomalies_beyond_the_merge_gap_stay_apart() -> None:
    values = quiet()
    values[50] = values[150] = 3 * MS
    assert [episode.severity for episode in detect(values)] == [Severity.INFO, Severity.INFO]


def test_hysteresis_extends_over_samples_above_the_release_level() -> None:
    values = quiet()
    values[98:103] = [100_000, 700_000, 3 * MS, 800_000, 600_000]
    (episode,) = detect(values)
    assert (episode.start_ns, episode.end_ns) == (99 * T, 102 * T)
    assert episode.anomalies == 1


def test_side_of_the_metric() -> None:
    values = quiet()
    values[100] = -5 * MS
    assert len(detect(values, metric=Metric.DELTA_FWD)) == 1
    assert detect(values, metric=Metric.FUP_DELAY) == []


def test_capture_edges_are_open() -> None:
    values = quiet()
    values[0] = values[-1] = 3 * MS
    first, last = detect(values)
    assert (first.open_start, first.open_end) == (True, False)
    assert (last.open_start, last.open_end) == (False, True)


def test_threshold_never_below_four_resolution_steps() -> None:
    values = quiet()
    values[100] = 3 * MS
    assert detect(values, resolution=1_000_000.0) == []


def test_k_times_mad_when_noise_is_large() -> None:
    values = [(i % 2) * 600_000 for i in range(200)]
    values[100] = 3 * MS
    (episode,) = detect(values)
    assert episode.baseline is not None
    assert episode.baseline.threshold_ns == 1 * MS
    noisy = [(i % 3) * 400_000 for i in range(200)]
    noisy[100] = 3 * MS
    assert detect(noisy) == []


def test_a_coinciding_protocol_event_upgrades_a_spike() -> None:
    values = quiet()
    values[100] = 3 * MS
    marker = Marker(24, PORT, 100 * T - 5 * MS, 100 * T + T // 2, "SEQ_GAP")
    (episode,) = detect(values, upgrades=[marker])
    assert episode.severity is Severity.WARNING
    assert episode.codes == ("SEQ_GAP",)
    elsewhere = [
        replace(marker, port="020000.fffe.000011-1"),
        replace(marker, domain=25),
        replace(marker, start_ns=110 * T, end_ns=111 * T),
    ]
    for other in elsewhere:
        assert detect(values, upgrades=[other])[0].severity is Severity.INFO


def event(
    code: str,
    time: int,
    *,
    start: int | None = None,
    severity: Severity = Severity.WARNING,
    value: int = 1,
    lasting: bool = False,
    subject: Subject = SYNC,
) -> PointEvent:
    return PointEvent(code, severity, subject, time, time // T + 1, T, value, start, lasting)


def test_markers_keep_occurrences_at_or_above_warning_only() -> None:
    kept = markers(
        [
            event("SEQ_GAP", 5 * T, start=2 * T),
            event("DRESP_ORPHAN", 6 * T, severity=Severity.INFO),
            event("ANNOUNCE_CLOCK_CLASS_HOLDOVER", 9 * T, start=1 * T, lasting=True),
            event("CAPTURE_SILENCE", 4 * T, subject=Subject("capture", None, None, None)),
        ]
    )
    assert kept == [Marker(24, PORT, 2 * T, 5 * T, "SEQ_GAP")]


def test_event_episodes_merge_per_code_and_subject() -> None:
    items = [
        event("SEQ_GAP", 10 * T, start=8 * T, value=2),
        event("SEQ_GAP", 20 * T, start=19 * T, value=5),
        event("SEQ_GAP", 200 * T, start=199 * T),
        event("DRESP_MISSING", 20 * T, subject=OTHER),
    ]
    episodes = sorted(event_episodes(items, POLICY), key=lambda item: (item.metric, item.start_ns))
    assert [(item.metric, item.start_ns, item.end_ns, item.anomalies, item.worst_ns) for item in episodes] == [
        ("DRESP_MISSING", 20 * T, 20 * T, 1, 1),
        ("SEQ_GAP", 8 * T, 20 * T, 2, 5),
        ("SEQ_GAP", 199 * T, 200 * T, 1, 1),
    ]
    assert all(item.source is Source.EVENTS and item.severity is Severity.WARNING for item in episodes)
    assert episodes[1].codes == ("SEQ_GAP",)


def test_event_episode_severity_is_capped_and_lasting_is_kept() -> None:
    (degraded,) = event_episodes(
        [event("ANNOUNCE_CLOCK_CLASS_DEGRADED", 90 * T, start=10 * T, severity=Severity.ERROR, lasting=True)], POLICY
    )
    assert degraded.severity is Severity.WARNING
    assert degraded.lasting
    assert degraded.duration_ns == 80 * T
    (info,) = event_episodes([event("X", 5 * T, severity=Severity.INFO)], POLICY)
    assert info.severity is Severity.INFO
    assert info.codes == ()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"end_ns": -1}, "ends before"),
        ({"anomalies": 0}, "at least one"),
        ({"severity": Severity.ERROR}, "at most warnings"),
    ],
)
def test_episode_validation(change: dict[str, object], message: str) -> None:
    base = Episode(1, Source.SERIES, "delta_fwd", SYNC, 0, 0, 1, 0, 1, 0, (1,), 1, Severity.INFO)
    with pytest.raises(ValueError, match=message):
        replace(base, **change)  # type: ignore[arg-type]


def test_custom_metric_policy_is_used() -> None:
    values = quiet()
    values[100] = 700_000
    policy = POLICY.with_metric(Metric.DELTA_FWD, MetricPolicy(10, 500_000))
    outcome = series_episodes(make_series(values), policy, 0.0, [])
    assert isinstance(outcome, list)
    assert len(outcome) == 1
