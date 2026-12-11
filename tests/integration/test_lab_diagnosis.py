"""P4b acceptance on the lab corpus and the held-out corpus: hypotheses agree with the ground truth.

Criterion 8: at the ground-truth capture point the first summary line names an expected (or acceptable)
hypothesis with at least moderate strength; healthy scenarios have no hypothesis; with ``unknown`` an expected
hypothesis is listed together with the ground-truth capture point.
"""

from pathlib import Path

import pytest

from ptp_analyzer.diagnosis import CapturePoint, Diagnosis, Strength, diagnose
from tests.integration.test_lab_episodes import CORPORA, analysed, ground_truth, ids


def diagnosis(path: Path, point: CapturePoint) -> Diagnosis:
    run, episodes = analysed(path)
    return diagnose(run, episodes, point)


def expected(path: Path) -> tuple[CapturePoint, set[str]]:
    truth = ground_truth(path)
    names = set(truth["expected"].get("hypotheses") or []) | set(truth["expected"].get("acceptable") or [])
    return CapturePoint(truth["capture_point"]), names


@pytest.mark.parametrize("path", CORPORA, ids=ids)
def test_first_hypothesis_at_the_ground_truth_capture_point(path: Path) -> None:
    point, names = expected(path)
    summary = diagnosis(path, point).summary
    if not names:
        assert summary == ()
        return
    first = summary[0]
    assert first.hypothesis.value in names, [item.hypothesis.value for item in summary]
    assert first.strength >= Strength.MODERATE
    assert first.capture_points == (point,)


@pytest.mark.parametrize("path", CORPORA, ids=ids)
def test_unknown_lists_the_expected_hypothesis_where_it_holds(path: Path) -> None:
    point, names = expected(path)
    summary = diagnosis(path, CapturePoint.UNKNOWN).summary
    if not names:
        assert summary == ()
        return
    assert any(item.hypothesis.value in names and point in item.capture_points for item in summary)


@pytest.mark.parametrize("path", CORPORA, ids=ids)
def test_every_warning_incident_is_diagnosed(path: Path) -> None:
    run, episodes = analysed(path)
    result = diagnose(run, episodes, CapturePoint.SLAVE)
    warnings = [incident.id for incident in episodes.incidents if incident.severity.name == "WARNING"]
    assert [item.incident for item in result.incidents] == warnings
    assert all(item.hypotheses for item in result.incidents)
