"""Grouping of episodes into incidents: the unit a diagnostician compares with external logs."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

from ptp_analyzer.episodes.model import Episode, Incident
from ptp_analyzer.model.findings import Severity


def number_episodes(episodes: Sequence[Episode]) -> list[Episode]:
    """Episode ids 1..n in order of start time (then subject and metric, for a stable report)."""
    ordered = sorted(episodes, key=lambda episode: (episode.start_ns, episode.subject.label, episode.metric))
    return [replace(episode, id=index) for index, episode in enumerate(ordered, start=1)]


def group_incidents(episodes: Sequence[Episode], gap_ns: int) -> list[Incident]:
    """Warning episodes closer than ``gap_ns`` form one incident; an info episode (a single anomaly) joins an
    incident only if it falls inside its time span, so spikes never stretch an incident. The remaining info
    episodes form info incidents in the same way. Incidents are numbered by start time."""
    warnings = [episode for episode in episodes if episode.severity >= Severity.WARNING]
    groups = _chain(warnings, gap_ns)
    spans = [(min(item.start_ns for item in group), max(item.end_ns for item in group)) for group in groups]
    loose: list[Episode] = []
    for episode in episodes:
        if episode.severity >= Severity.WARNING:
            continue
        home = next(
            (index for index, (start, end) in enumerate(spans) if start <= episode.start_ns and episode.end_ns <= end),
            None,
        )
        if home is None:
            loose.append(episode)
        else:
            groups[home].append(episode)
    groups.extend(_chain(loose, gap_ns))
    ordered = sorted(groups, key=lambda group: min((item.start_ns, item.id) for item in group))
    return [
        Incident(index, tuple(sorted(group, key=lambda item: (item.start_ns, item.id))))
        for index, group in enumerate(ordered, start=1)
    ]


def _chain(episodes: Sequence[Episode], gap_ns: int) -> list[list[Episode]]:
    """Episodes that overlap or start within ``gap_ns`` after the running end of a group."""
    groups: list[list[Episode]] = []
    end = 0
    for episode in sorted(episodes, key=lambda item: (item.start_ns, item.id)):
        if groups and episode.start_ns <= end + gap_ns:
            groups[-1].append(episode)
            end = max(end, episode.end_ns)
        else:
            groups.append([episode])
            end = episode.end_ns
    return groups
