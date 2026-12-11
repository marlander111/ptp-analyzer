"""Episodes and incidents from the metric series and point events of an analysis run (design §7.6)."""

from __future__ import annotations

from ptp_analyzer.analysis.pipeline import AnalysisRun
from ptp_analyzer.episodes.detect import event_episodes, markers, series_episodes
from ptp_analyzer.episodes.incidents import group_incidents, number_episodes
from ptp_analyzer.episodes.model import Baseline, Episode, EpisodeResult, Incident, SkippedSeries, Source
from ptp_analyzer.model.series import PointEvent
from ptp_analyzer.profiles.episode_policy import DEFAULT_EPISODE_POLICY, EpisodePolicy


def _policy(run: AnalysisRun, domain: int | None) -> EpisodePolicy:
    for item in run.context.profiles:
        if item.domain == domain:
            return item.profile.episodes
    return DEFAULT_EPISODE_POLICY


def find_episodes(run: AnalysisRun) -> EpisodeResult:
    """Detect episodes in every series and event stream of ``run`` and group them into incidents."""
    series = [item for result in run.results.values() for item in result.series]
    events = [item for result in run.results.values() for item in result.events]
    resolution = max((item.resolution_ns for item in run.context.capture.interfaces), default=0.0)
    upgrades = markers(events)
    found: list[Episode] = []
    skipped: list[SkippedSeries] = []
    for item in series:
        outcome = series_episodes(item, _policy(run, item.subject.domain), resolution, upgrades)
        if isinstance(outcome, SkippedSeries):
            skipped.append(outcome)
        else:
            found.extend(outcome)
    by_domain: dict[int | None, list[PointEvent]] = {}
    for event in events:
        by_domain.setdefault(event.subject.domain, []).append(event)
    for domain, items in by_domain.items():
        found.extend(event_episodes(items, _policy(run, domain)))
    numbered = number_episodes(found)
    gap = max((_policy(run, item.subject.domain).incident_gap_ns for item in numbered), default=0)
    incidents = group_incidents(numbered, gap)
    return EpisodeResult(tuple(numbered), tuple(incidents), tuple(skipped), len(series), len(events))


__all__ = [
    "Baseline",
    "Episode",
    "EpisodeResult",
    "Incident",
    "SkippedSeries",
    "Source",
    "find_episodes",
]
