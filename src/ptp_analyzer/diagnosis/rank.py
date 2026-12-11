"""Hypotheses of an incident and of the whole capture, ranked (plan P4 §20-21)."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from ptp_analyzer.diagnosis.model import (
    KNOWN_CAPTURE_POINTS,
    CapturePoint,
    Evidence,
    Hypothesis,
    HypothesisResult,
    SignalState,
    Strength,
)
from ptp_analyzer.diagnosis.rules import outcomes

_ORDER = {hypothesis: index for index, hypothesis in enumerate(Hypothesis)}


@dataclass(slots=True)
class _Tally:
    strength: Strength = Strength.WEAK
    volume: int = 0
    evidence: list[Evidence] = field(default_factory=list)
    points: set[CapturePoint] = field(default_factory=set)
    incidents: set[int] = field(default_factory=set)


def _at_point(signals: Sequence[SignalState], capture_point: CapturePoint) -> dict[Hypothesis, _Tally]:
    found: dict[Hypothesis, _Tally] = {}
    for state in signals:
        for outcome in outcomes(state.signal, state.variant, capture_point):
            strength = Strength.WEAK if state.capped else outcome.strength
            tally = found.get(outcome.hypothesis)
            if tally is None:
                tally = found[outcome.hypothesis] = _Tally(strength)
            tally.strength = max(tally.strength, strength)
            tally.volume += state.volume
            tally.evidence.extend(state.evidence)
            tally.points = {capture_point}
    return found


def _points(capture_point: CapturePoint) -> tuple[CapturePoint, ...]:
    return KNOWN_CAPTURE_POINTS if capture_point is CapturePoint.UNKNOWN else (capture_point,)


def _key(result: HypothesisResult, unknown: bool) -> tuple[int, int, int, int, int]:
    """Strength, then (``UNKNOWN`` only) the number of capture points where it holds and the most typical of
    them (slave first: tcpdump on the slave is the usual capture), then the volume of evidence."""
    breadth = len(result.capture_points) if unknown else 0
    typical = min((KNOWN_CAPTURE_POINTS.index(point) for point in result.capture_points), default=0)
    return (-result.strength, -breadth, typical if unknown else 0, -result.volume, _ORDER[result.hypothesis])


def _ranked(results: Iterable[HypothesisResult], capture_point: CapturePoint) -> tuple[HypothesisResult, ...]:
    unknown = capture_point is CapturePoint.UNKNOWN
    return tuple(sorted(results, key=lambda item: _key(item, unknown)))


def _result(hypothesis: Hypothesis, tally: _Tally) -> HypothesisResult:
    points = tuple(point for point in KNOWN_CAPTURE_POINTS if point in tally.points)
    return HypothesisResult(
        hypothesis, tally.strength, points, tally.volume, tuple(tally.evidence), tuple(sorted(tally.incidents))
    )


def incident_hypotheses(
    signals: Sequence[SignalState], capture_point: CapturePoint, incident: int
) -> tuple[HypothesisResult, ...]:
    """Every hypothesis the signals support at ``capture_point``; with ``UNKNOWN`` the strongest support over
    the known capture points and the points at which it holds."""
    merged: dict[Hypothesis, _Tally] = {}
    for point in _points(capture_point):
        for hypothesis, tally in _at_point(signals, point).items():
            current = merged.get(hypothesis)
            if current is None or tally.strength > current.strength:
                merged[hypothesis] = tally
            elif tally.strength == current.strength:
                current.points |= tally.points
                current.volume = max(current.volume, tally.volume)
    for tally in merged.values():
        tally.incidents = {incident}
    return _ranked((_result(hypothesis, tally) for hypothesis, tally in merged.items()), capture_point)


def summarise(
    per_incident: Iterable[Sequence[HypothesisResult]], capture_point: CapturePoint
) -> tuple[HypothesisResult, ...]:
    """One line per hypothesis: its strongest support over all incidents, the incidents it appears in, and the
    evidence and capture points of its strongest incidents."""
    merged: dict[Hypothesis, _Tally] = {}
    for results in per_incident:
        for result in results:
            tally = merged.get(result.hypothesis)
            if tally is None:
                tally = merged[result.hypothesis] = _Tally(result.strength)
            if result.strength > tally.strength:
                tally.strength = result.strength
                tally.evidence = []
                tally.points = set()
            if result.strength == tally.strength:
                tally.evidence.extend(result.evidence)
                tally.points |= set(result.capture_points)
            tally.volume += result.volume
            tally.incidents |= set(result.incidents)
    return _ranked((_result(hypothesis, tally) for hypothesis, tally in merged.items()), capture_point)
