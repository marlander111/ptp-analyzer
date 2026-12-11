"""Localisation hypotheses for incidents (design §7.7): where a synchronisation problem most likely is."""

from __future__ import annotations

from ptp_analyzer.analysis.pipeline import AnalysisRun
from ptp_analyzer.diagnosis.model import (
    KNOWN_CAPTURE_POINTS,
    CapturePoint,
    Diagnosis,
    Evidence,
    Hypothesis,
    HypothesisResult,
    IncidentDiagnosis,
    Signal,
    SignalState,
    Strength,
    Variant,
)
from ptp_analyzer.diagnosis.rank import incident_hypotheses, summarise
from ptp_analyzer.diagnosis.signals import build_context, incident_signals, warning_incidents
from ptp_analyzer.episodes.model import EpisodeResult


def diagnose(run: AnalysisRun, episodes: EpisodeResult, capture_point: CapturePoint) -> Diagnosis:
    """Hypotheses for every incident at or above warning and a ranked summary over the capture."""
    context = build_context(run)
    diagnosed: list[IncidentDiagnosis] = []
    for incident in warning_incidents(episodes.incidents):
        signals = incident_signals(incident, context)
        diagnosed.append(
            IncidentDiagnosis(incident.id, signals, incident_hypotheses(signals, capture_point, incident.id))
        )
    summary = summarise((item.hypotheses for item in diagnosed), capture_point)
    return Diagnosis(capture_point, tuple(diagnosed), summary)


__all__ = [
    "KNOWN_CAPTURE_POINTS",
    "CapturePoint",
    "Diagnosis",
    "Evidence",
    "Hypothesis",
    "HypothesisResult",
    "IncidentDiagnosis",
    "Signal",
    "SignalState",
    "Strength",
    "Variant",
    "diagnose",
]
