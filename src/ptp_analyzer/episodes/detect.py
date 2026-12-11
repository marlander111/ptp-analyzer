"""Episode detection: baseline per series, anomalies, merging with hysteresis, severity (design §7.6).

Severity (user decision 2026-12-09): an episode with a single anomaly is INFO (a one-off spike); it becomes a
WARNING with two or more anomalies, or when a protocol finding at or above warning of the same port session
falls inside it. Episodes are never errors: failing verdicts stay with the protocol checks.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from ptp_analyzer.analysis.evidence import EVIDENCE_LIMIT, median
from ptp_analyzer.analysis.robust import mad
from ptp_analyzer.episodes.model import Baseline, Episode, SkippedSeries, Source
from ptp_analyzer.model.findings import Severity
from ptp_analyzer.model.series import MetricSeries, PointEvent, Side, Subject
from ptp_analyzer.profiles.episode_policy import EpisodePolicy

RESOLUTION_FACTOR = 4
"""No threshold below 4 timestamp resolution steps."""


@dataclass(frozen=True, slots=True)
class Marker:
    """A protocol finding occurrence at or above warning that upgrades coinciding episodes (lasting conditions
    such as a grandmaster in holdover do not: they say nothing about the timing of single messages)."""

    domain: int | None
    port: str | None
    start_ns: int
    end_ns: int
    code: str


def markers(events: Iterable[PointEvent]) -> list[Marker]:
    return sorted(
        (
            Marker(event.subject.domain, event.subject.port, event.begin_ns, event.time_ns, event.code)
            for event in events
            if event.severity >= Severity.WARNING and event.subject.port is not None and not event.lasting
        ),
        key=lambda marker: marker.start_ns,
    )


def series_episodes(
    series: MetricSeries, policy: EpisodePolicy, resolution_ns: float, upgrades: Sequence[Marker]
) -> list[Episode] | SkippedSeries:
    """Episodes of one series, or why it was not evaluated."""
    if series.count < policy.min_samples:
        return SkippedSeries(
            str(series.metric),
            series.subject,
            f"{series.count} samples, at least {policy.min_samples} needed for a baseline",
        )
    values = series.value
    center = median(values)
    spread = mad(values, center)
    threshold = max(
        policy.metric(series.metric).threshold(spread, series.nominal_ns), round(RESOLUTION_FACTOR * resolution_ns)
    )
    baseline = Baseline(center, spread, threshold, series.count)
    upper = series.metric.info.side is Side.UPPER
    scores = [(value - center) if upper else abs(value - center) for value in values]
    anomalous = [index for index, score in enumerate(scores) if score > threshold]
    if not anomalous:
        return []
    gap = policy.merge_gap(series.nominal_ns)
    release = policy.release * threshold
    groups = _groups(anomalous, series.time_ns, gap)
    spans = _merge_spans([_extend(group, scores, release) for group in groups])
    episodes = []
    last = series.count - 1
    for low, high in spans:
        inside = [index for index in anomalous if low <= index <= high]
        worst = max(range(low, high + 1), key=lambda index: scores[index])
        start, end = series.time_ns[low], series.time_ns[high]
        codes = _coinciding(series.subject, start - series.nominal_ns, end + series.nominal_ns, upgrades)
        severity = Severity.WARNING if len(inside) >= 2 or codes else Severity.INFO
        frames = [series.frame_no[index] for index in inside]
        episodes.append(
            Episode(
                0,
                Source.SERIES,
                str(series.metric),
                series.subject,
                start,
                end,
                len(inside),
                values[worst] - center,
                series.frame_no[worst],
                series.time_ns[worst],
                tuple(frames[:EVIDENCE_LIMIT]),
                len(frames),
                severity,
                baseline,
                codes,
                low == 0,
                high == last,
            )
        )
    return episodes


def event_episodes(events: Sequence[PointEvent], policy: EpisodePolicy) -> list[Episode]:
    """Occurrences of one finding code for one subject, merged like series anomalies."""
    groups: dict[tuple[str, Subject], list[PointEvent]] = {}
    for event in events:
        groups.setdefault((event.code, event.subject), []).append(event)
    episodes = []
    for (code, subject), items in groups.items():
        ordered = sorted(items, key=lambda event: (event.begin_ns, event.time_ns))
        gap = policy.merge_gap(ordered[0].nominal_ns)
        run = [ordered[0]]
        end = ordered[0].time_ns
        for event in ordered[1:]:
            if event.begin_ns - end <= gap:
                run.append(event)
            else:
                episodes.append(_event_episode(code, subject, run))
                run = [event]
            end = max(end, event.time_ns) if len(run) > 1 else event.time_ns
        episodes.append(_event_episode(code, subject, run))
    return episodes


def _event_episode(code: str, subject: Subject, run: list[PointEvent]) -> Episode:
    worst = max(run, key=lambda event: event.value)
    severity = min(max(event.severity for event in run), Severity.WARNING)
    frames = [event.frame_no for event in run]
    return Episode(
        0,
        Source.EVENTS,
        code,
        subject,
        min(event.begin_ns for event in run),
        max(event.time_ns for event in run),
        len(run),
        worst.value,
        worst.frame_no,
        worst.time_ns,
        tuple(frames[:EVIDENCE_LIMIT]),
        len(frames),
        severity,
        codes=(code,) if severity >= Severity.WARNING else (),
        lasting=any(event.lasting for event in run),
    )


def _groups(anomalous: list[int], times: Sequence[int], gap: int) -> list[tuple[int, int]]:
    groups: list[tuple[int, int]] = []
    first = previous = anomalous[0]
    for index in anomalous[1:]:
        if times[index] - times[previous] > gap:
            groups.append((first, previous))
            first = index
        previous = index
    groups.append((first, previous))
    return groups


def _extend(group: tuple[int, int], scores: Sequence[int], release: float) -> tuple[int, int]:
    """Hysteresis: grow the group over neighbouring samples still above the release level."""
    low, high = group
    while low > 0 and scores[low - 1] > release:
        low -= 1
    while high < len(scores) - 1 and scores[high + 1] > release:
        high += 1
    return low, high


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    merged: list[tuple[int, int]] = []
    for low, high in spans:
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return merged


def _coinciding(subject: Subject, start: int, end: int, upgrades: Sequence[Marker]) -> tuple[str, ...]:
    """Finding codes of the same port session inside ``[start, end]``."""
    codes = [
        marker.code
        for marker in upgrades
        if marker.start_ns <= end
        and marker.end_ns >= start
        and marker.port == subject.port
        and marker.domain == subject.domain
    ]
    return tuple(dict.fromkeys(codes))
