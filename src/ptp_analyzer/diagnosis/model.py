"""Diagnosis results (design §7.7): ranked localisation hypotheses for incidents, with evidence."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, StrEnum


class Hypothesis(StrEnum):
    """Where the problem most likely is. Values are part of the report API; never rename one.

    Declaration order is the tie-break order of the ranking.
    """

    SOURCE = "source"
    PATH_FORWARD = "path_forward"
    PATH_REVERSE = "path_reverse"
    MASTER_OVERLOAD = "master_overload"
    SLAVE_PTP_APP = "slave_ptp_app"
    SLAVE_HOST = "slave_host"
    CAPTURE_ARTIFACT = "capture_artifact"

    @property
    def description(self) -> str:
        return _DESCRIPTIONS[self]


_DESCRIPTIONS: dict[Hypothesis, str] = {
    Hypothesis.SOURCE: "time source (grandmaster or master clock)",
    Hypothesis.PATH_FORWARD: "network path master -> slave",
    Hypothesis.PATH_REVERSE: "network path slave -> master",
    Hypothesis.MASTER_OVERLOAD: "master or boundary clock overloaded",
    Hypothesis.SLAVE_PTP_APP: "PTP application on the slave",
    Hypothesis.SLAVE_HOST: "slave host (CPU, interrupts, network stack)",
    Hypothesis.CAPTURE_ARTIFACT: "artifact of the capture itself",
}


class Strength(IntEnum):
    """How firmly the evidence supports a hypothesis; comparisons follow the numeric value."""

    WEAK = 1
    """Only side effects or minor evidence point here."""
    MODERATE = 2
    """The signature fits, but an alternative cannot be excluded from this capture."""
    STRONG = 3
    """The full signature is present and nothing in the incident contradicts it."""

    @property
    def label(self) -> str:
        return self.name.lower()


class CapturePoint(StrEnum):
    """Where the capture was taken (``--capture-point``); decides which hypotheses a signature supports."""

    SLAVE = "slave"
    MIRROR = "mirror"
    MASTER = "master"
    UNKNOWN = "unknown"
    """Every known capture point is considered; each hypothesis names the points at which it holds."""


KNOWN_CAPTURE_POINTS: tuple[CapturePoint, ...] = (CapturePoint.SLAVE, CapturePoint.MIRROR, CapturePoint.MASTER)


class Signal(StrEnum):
    """What an incident shows, independent of where the capture was taken."""

    SOURCE_STATE = "source_state"
    """Announce: grandmaster change, clockClass holdover/degraded, traceability lost, timescale change."""
    SOURCE_TIMING = "source_timing"
    """L1: transmit intervals or correctionField of the master's own timestamps."""
    FORWARD = "forward"
    """L3: irregular reception of master messages (Δ_fwd, reception intervals, Follow_Up delay)."""
    FORWARD_LOSS = "forward_loss"
    """Master messages lost: sequence gaps, timeouts, missing Follow_Up."""
    DREQ_TX = "dreq_tx"
    """Pauses and bursts in the slave's Delay_Req (Pdelay_Req) transmission."""
    REVERSE = "reverse"
    """L3: irregular reverse delay (Δ_rev)."""
    RESPONSE = "response"
    """Late or missing Delay_Resp/Pdelay_Resp, longer response times."""
    CAPTURE = "capture"
    """Silence in every stream, a step of the capture clock."""
    CAPTURE_DROPS = "capture_drops"
    """The capture reports dropped packets (pcapng statistics) and the incident shows losses."""


class Variant(StrEnum):
    """Refinement of :attr:`Signal.FORWARD` by how many independent masters it affects."""

    NONE = ""
    ISOLATED = "isolated"
    """One master affected; another independent master is visible and unaffected."""
    SINGLE = "single"
    """One master affected and no other independent master is visible."""
    MULTI = "multi"
    """Independent masters (different grandmasters) affected at the same time."""


@dataclass(frozen=True, slots=True)
class Evidence:
    """One episode (or file-level finding) behind a signal: what, where and the frames to look at."""

    signal: Signal
    name: str
    """Metric or finding code."""
    subject: str
    anomalies: int
    episode: int | None
    """Episode number in the report; ``None`` for file-level findings."""
    frame: int | None
    """The most telling frame (worst sample or first occurrence)."""


@dataclass(frozen=True, slots=True)
class SignalState:
    """A signal of one incident with its volume and whether it may support more than a weak hypothesis."""

    signal: Signal
    variant: Variant
    volume: int
    evidence: tuple[Evidence, ...]
    minor: bool = False
    """Volume below the dominance share of the incident's main signal, or only single spikes (info episodes)."""
    explained_by: Signal | None = None
    """A side effect of another signal of the same incident."""

    @property
    def capped(self) -> bool:
        return self.minor or self.explained_by is not None


@dataclass(frozen=True, slots=True)
class HypothesisResult:
    """A hypothesis with its strength; ``capture_points`` lists where it holds with that strength."""

    hypothesis: Hypothesis
    strength: Strength
    capture_points: tuple[CapturePoint, ...]
    volume: int
    """Anomalies and occurrences behind it (ranking tie-break)."""
    evidence: tuple[Evidence, ...]
    incidents: tuple[int, ...] = ()


@dataclass(frozen=True, slots=True)
class IncidentDiagnosis:
    incident: int
    signals: tuple[SignalState, ...]
    hypotheses: tuple[HypothesisResult, ...]
    """Ranked; empty when no rule matches (the incident is unexplained)."""


@dataclass(frozen=True, slots=True)
class Diagnosis:
    capture_point: CapturePoint
    incidents: tuple[IncidentDiagnosis, ...]
    """Incidents at or above warning, in incident order."""
    summary: tuple[HypothesisResult, ...]
    """One line per hypothesis over all incidents, ranked."""
