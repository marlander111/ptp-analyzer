"""Episodes and incidents (design §7.6): where, when and for how long something deviated from the norm."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ptp_analyzer.model.findings import Severity
from ptp_analyzer.model.series import Subject
from ptp_analyzer.model.time import TimestampNs


class Source(StrEnum):
    SERIES = "series"
    """Deviations of a metric series from its baseline."""
    EVENTS = "events"
    """Occurrences behind a protocol-check finding (sequence gaps, missing responses, ...)."""


@dataclass(frozen=True, slots=True)
class Baseline:
    """The norm of one series: median and median absolute deviation, and the resulting anomaly threshold."""

    median_ns: int
    mad_ns: int
    threshold_ns: int
    samples: int


@dataclass(frozen=True, slots=True)
class Episode:
    """A run of anomalies of one metric (or one finding code) of one subject.

    ``worst_ns`` is the largest deviation from the baseline (series) or the largest event value (lost messages,
    pause length). ``codes`` names the protocol findings at or above warning that coincide with the episode.
    ``open_start``/``open_end`` mark episodes cut by the capture edges.
    """

    id: int
    source: Source
    metric: str
    subject: Subject
    start_ns: TimestampNs
    end_ns: TimestampNs
    anomalies: int
    worst_ns: int
    worst_frame: int
    worst_time_ns: TimestampNs
    frames: tuple[int, ...]
    frames_total: int
    severity: Severity
    baseline: Baseline | None = None
    codes: tuple[str, ...] = ()
    open_start: bool = False
    open_end: bool = False
    lasting: bool = False
    """A condition that held from ``start_ns`` to ``end_ns`` (e.g. grandmaster in holdover)."""

    def __post_init__(self) -> None:
        if self.end_ns < self.start_ns:
            raise ValueError("episode ends before it starts")
        if self.anomalies < 1:
            raise ValueError("an episode has at least one anomaly")
        if self.severity > Severity.WARNING:
            raise ValueError("episodes are at most warnings")

    @property
    def duration_ns(self) -> int:
        return self.end_ns - self.start_ns


@dataclass(frozen=True, slots=True)
class Incident:
    """Episodes of any metrics and subjects that overlap or follow each other closely in time."""

    id: int
    episodes: tuple[Episode, ...]

    def __post_init__(self) -> None:
        if not self.episodes:
            raise ValueError("an incident has at least one episode")

    @property
    def start_ns(self) -> TimestampNs:
        return min(episode.start_ns for episode in self.episodes)

    @property
    def end_ns(self) -> TimestampNs:
        return max(episode.end_ns for episode in self.episodes)

    @property
    def duration_ns(self) -> int:
        return self.end_ns - self.start_ns

    @property
    def severity(self) -> Severity:
        return max(episode.severity for episode in self.episodes)

    @property
    def subjects(self) -> list[str]:
        return list(dict.fromkeys(episode.subject.label for episode in self.episodes))

    @property
    def metrics(self) -> list[str]:
        return list(dict.fromkeys(episode.metric for episode in self.episodes))


@dataclass(frozen=True, slots=True)
class SkippedSeries:
    """A series that got no baseline (too few samples)."""

    metric: str
    subject: Subject
    reason: str


@dataclass(frozen=True, slots=True)
class EpisodeResult:
    episodes: tuple[Episode, ...]
    incidents: tuple[Incident, ...]
    skipped: tuple[SkippedSeries, ...]
    series: int
    """Number of series evaluated."""
    events: int
    """Number of point events considered."""
