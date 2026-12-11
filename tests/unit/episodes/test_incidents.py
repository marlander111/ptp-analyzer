"""Incidents: numbering, grouping of warnings and how single spikes join or stay apart."""

import pytest

from ptp_analyzer.episodes import Episode, Incident, Source
from ptp_analyzer.episodes.incidents import group_incidents, number_episodes
from ptp_analyzer.model import Severity
from ptp_analyzer.model.series import Subject

S = 1_000_000_000
A = Subject("Sync from a d24", "a", 24, "a")
B = Subject("slave b d24", "b", 24, "b")


def episode(
    start: float,
    end: float,
    severity: Severity = Severity.WARNING,
    *,
    subject: Subject = A,
    metric: str = "delta_fwd",
    number: int = 0,
) -> Episode:
    anomalies = 2 if severity is Severity.WARNING else 1
    return Episode(
        number,
        Source.SERIES,
        metric,
        subject,
        round(start * S),
        round(end * S),
        anomalies,
        0,
        1,
        round(start * S),
        (1,),
        1,
        severity,
    )


def test_episodes_are_numbered_by_start_then_subject_and_metric() -> None:
    numbered = number_episodes([episode(5, 6), episode(1, 2, subject=B), episode(1, 3, metric="dreq_gap", subject=B)])
    assert [(item.id, item.start_ns // S, item.metric) for item in numbered] == [
        (1, 1, "delta_fwd"),
        (2, 1, "dreq_gap"),
        (3, 5, "delta_fwd"),
    ]


def test_warnings_chain_within_the_gap() -> None:
    items = number_episodes([episode(10, 12), episode(13, 15, subject=B), episode(30, 31)])
    first, second = group_incidents(items, 2 * S)
    assert (first.id, first.start_ns, first.end_ns, first.duration_ns) == (1, 10 * S, 15 * S, 5 * S)
    assert first.subjects == ["Sync from a d24", "slave b d24"]
    assert first.metrics == ["delta_fwd"]
    assert first.severity is Severity.WARNING
    assert second.start_ns == 30 * S


def test_spikes_join_only_inside_a_warning_span() -> None:
    items = number_episodes(
        [
            episode(10, 20),
            episode(15, 15, Severity.INFO),
            episode(21, 21, Severity.INFO),
            episode(40, 40, Severity.INFO),
            episode(41, 41, Severity.INFO, subject=B),
        ]
    )
    incidents = group_incidents(items, 2 * S)
    assert [
        (item.id, item.start_ns // S, item.end_ns // S, item.severity, len(item.episodes)) for item in incidents
    ] == [
        (1, 10, 20, Severity.WARNING, 2),
        (2, 21, 21, Severity.INFO, 1),
        (3, 40, 41, Severity.INFO, 2),
    ]


def test_no_episodes_no_incidents() -> None:
    assert group_incidents([], S) == []


def test_incident_needs_episodes() -> None:
    with pytest.raises(ValueError, match="at least one episode"):
        Incident(1, ())
