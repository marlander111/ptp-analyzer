"""Text of the diagnosis (design §7.8, plan P4 §21): the "Hypotheses" section and per-incident lines."""

from __future__ import annotations

from collections.abc import Iterable

from ptp_analyzer.diagnosis import (
    CapturePoint,
    Diagnosis,
    Evidence,
    HypothesisResult,
    IncidentDiagnosis,
    SignalState,
    Strength,
)
from ptp_analyzer.report.layout import Verbosity, heading
from ptp_analyzer.report.sanitize import clean

EVIDENCE_SHOWN = 4
"""Evidence items per hypothesis in verbose mode before "..."."""


def capture_point_text(diagnosis: Diagnosis) -> str:
    """Header value: the capture point and how it shapes the hypotheses."""
    if diagnosis.capture_point is CapturePoint.UNKNOWN:
        return "unknown (each hypothesis names where it holds; set --capture-point slave|mirror|master)"
    return diagnosis.capture_point.value


def _points(result: HypothesisResult, capture_point: CapturePoint) -> str:
    if capture_point is not CapturePoint.UNKNOWN:
        return ""
    names = [point.value for point in result.capture_points]
    joined = names[0] if len(names) == 1 else ", ".join(names[:-1]) + f" or {names[-1]}"
    return f"if captured on {joined}"


def _incidents(result: HypothesisResult) -> str:
    numbers = ", ".join(f"#{number}" for number in result.incidents)
    return f"incident{'s' if len(result.incidents) > 1 else ''} {numbers}"


def _visible(results: Iterable[HypothesisResult], verbose: bool) -> list[HypothesisResult]:
    """All hypotheses with ``-v``; otherwise moderate and strong ones, or the weak ones when nothing else."""
    items = list(results)
    if verbose:
        return items
    firm = [item for item in items if item.strength >= Strength.MODERATE]
    return firm or items


def _count(number: int, singular: str, plural_form: str) -> str:
    return f"{number} {singular if number == 1 else plural_form}"


def _evidence_lines(result: HypothesisResult) -> list[str]:
    """Evidence grouped by metric (or code) and subject: anomalies, episodes and the first telling frame."""
    groups: dict[tuple[str, str], list[Evidence]] = {}
    for item in dict.fromkeys(result.evidence):
        groups.setdefault((item.name, item.subject), []).append(item)
    lines = []
    for (name, subject), items in list(groups.items())[:EVIDENCE_SHOWN]:
        anomalies = sum(item.anomalies for item in items)
        episodes = [f"E{item.episode}" for item in items if item.episode is not None]
        where = ", ".join(episodes) if episodes else "capture"
        frames = [item.frame for item in items if item.frame is not None]
        frame = f", frame {frames[0]}" if frames else ""
        lines.append(f"       {name} {clean(subject)}: {_count(anomalies, 'anomaly', 'anomalies')} ({where}{frame})")
    if len(groups) > EVIDENCE_SHOWN:
        lines.append(f"       ... ({len(groups) - EVIDENCE_SHOWN} more)")
    return lines


def section(diagnosis: Diagnosis, verbosity: Verbosity) -> str:
    """The "Hypotheses" section placed before "Incidents"."""
    verbose = verbosity is Verbosity.VERBOSE
    lines = [heading("Hypotheses")]
    summary = diagnosis.summary
    if not diagnosis.incidents:
        lines.append("  none (no incident at or above warning)")
        return "\n".join(lines)
    shown = _visible(summary, verbose)
    for rank, result in enumerate(shown, start=1):
        points = _points(result, diagnosis.capture_point)
        head = f"  {rank}. {result.hypothesis.value:<17}{result.strength.label:<10}"
        where = f"; {points}" if points else ""
        lines.append(f"{head}{result.hypothesis.description}")
        lines.append(f"     {_incidents(result)}{where}")
        if verbose:
            lines.extend(_evidence_lines(result))
    hidden = len(summary) - len(shown)
    if hidden:
        lines.append(f"  + {_count(hidden, 'weak hypothesis', 'weak hypotheses')} (side effects), shown with -v")
    unexplained = [item.incident for item in diagnosis.incidents if not item.hypotheses]
    if unexplained:
        numbers = ", ".join(f"#{number}" for number in unexplained)
        lines.append(f"  unexplained: incident{'s' if len(unexplained) > 1 else ''} {numbers} (no rule matches)")
    return "\n".join(lines)


def _strength_list(results: Iterable[HypothesisResult], capture_point: CapturePoint) -> str:
    parts = []
    for result in results:
        points = ""
        if capture_point is CapturePoint.UNKNOWN:
            points = " @" + "/".join(point.value for point in result.capture_points)
        parts.append(f"{result.hypothesis.value} ({result.strength.label}{points})")
    return ", ".join(parts)


def _signal_text(state: SignalState) -> str:
    name = state.signal.value + (f"/{state.variant.value}" if state.variant.value else "")
    notes = []
    if state.explained_by is not None:
        notes.append(f"side effect of {state.explained_by.value}")
    elif state.minor:
        notes.append("minor")
    return f"{name} {state.volume}" + (f" ({', '.join(notes)})" if notes else "")


def incident_lines(item: IncidentDiagnosis, capture_point: CapturePoint, verbosity: Verbosity) -> list[str]:
    """The ``hypotheses:`` line under an incident (``signals:`` too with ``-v``)."""
    verbose = verbosity is Verbosity.VERBOSE
    shown = _visible(item.hypotheses, verbose)
    text = _strength_list(shown, capture_point) if shown else "none (no rule matches)"
    lines = [f"      hypotheses: {text}"]
    if verbose:
        lines.append(f"      signals: {', '.join(_signal_text(state) for state in item.signals) or 'none'}")
    return lines


def quiet_lines(diagnosis: Diagnosis) -> list[str]:
    """One line per moderate or strong hypothesis (``-q``)."""
    lines = []
    for result in diagnosis.summary:
        if result.strength < Strength.MODERATE:
            continue
        points = _points(result, diagnosis.capture_point)
        where = f", {points}" if points else ""
        lines.append(
            f"Hypothesis {result.hypothesis.value} {result.strength.label}: {result.hypothesis.description} "
            f"({_incidents(result)}{where})"
        )
    return lines
