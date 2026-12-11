"""Ranking per incident and over the capture: strength caps, unknown capture point, tie-breaks, summary."""

from ptp_analyzer.diagnosis import CapturePoint, Evidence, Hypothesis, HypothesisResult, Signal, SignalState, Strength
from ptp_analyzer.diagnosis.model import Variant
from ptp_analyzer.diagnosis.rank import incident_hypotheses, summarise

H, S = Hypothesis, Strength
SLAVE, MIRROR, MASTER, UNKNOWN = (
    CapturePoint.SLAVE,
    CapturePoint.MIRROR,
    CapturePoint.MASTER,
    CapturePoint.UNKNOWN,
)


def state(
    signal: Signal,
    volume: int = 10,
    variant: Variant = Variant.NONE,
    *,
    minor: bool = False,
    explained_by: Signal | None = None,
) -> SignalState:
    evidence = (Evidence(signal, signal.value, "subject", volume, 1, 100),)
    return SignalState(signal, variant, volume, evidence, minor, explained_by)


def ranked(results: tuple[HypothesisResult, ...]) -> list[tuple[Hypothesis, Strength, tuple[CapturePoint, ...]]]:
    return [(item.hypothesis, item.strength, item.capture_points) for item in results]


def test_known_capture_point() -> None:
    results = incident_hypotheses([state(Signal.REVERSE, 48)], SLAVE, 2)
    assert ranked(results) == [(H.PATH_REVERSE, S.STRONG, (SLAVE,)), (H.MASTER_OVERLOAD, S.WEAK, (SLAVE,))]
    assert all(item.incidents == (2,) and item.volume == 48 for item in results)
    assert results[0].evidence[0].name == "reverse"


def test_capped_signals_give_weak_hypotheses() -> None:
    results = incident_hypotheses([state(Signal.DREQ_TX, 16), state(Signal.SOURCE_TIMING, 1, minor=True)], SLAVE, 1)
    assert ranked(results) == [
        (H.SLAVE_PTP_APP, S.STRONG, (SLAVE,)),
        (H.SLAVE_HOST, S.WEAK, (SLAVE,)),
        (H.SOURCE, S.WEAK, (SLAVE,)),
    ]
    explained = incident_hypotheses([state(Signal.RESPONSE, 40, explained_by=Signal.REVERSE)], MASTER, 1)
    assert ranked(explained) == [(H.MASTER_OVERLOAD, S.WEAK, (MASTER,))]


def test_one_hypothesis_from_two_signals_keeps_the_strongest_and_adds_volumes() -> None:
    results = incident_hypotheses([state(Signal.SOURCE_STATE, 1), state(Signal.FORWARD_LOSS, 6)], SLAVE, 1)
    source = next(item for item in results if item.hypothesis is H.SOURCE)
    assert (source.strength, source.volume, len(source.evidence)) == (S.STRONG, 7, 2)


def test_ties_follow_the_hypothesis_order() -> None:
    results = incident_hypotheses([state(Signal.FORWARD, 9, Variant.SINGLE)], SLAVE, 1)
    assert ranked(results) == [(H.PATH_FORWARD, S.MODERATE, (SLAVE,)), (H.SLAVE_HOST, S.MODERATE, (SLAVE,))]


def test_volume_breaks_ties_of_equal_strength() -> None:
    results = incident_hypotheses([state(Signal.DREQ_TX, 3), state(Signal.REVERSE, 30)], SLAVE, 1)
    assert [item.hypothesis for item in results][:2] == [H.PATH_REVERSE, H.SLAVE_PTP_APP]


def test_unknown_lists_strongest_support_and_where_it_holds() -> None:
    results = incident_hypotheses([state(Signal.REVERSE, 48)], UNKNOWN, 2)
    assert ranked(results) == [
        (H.PATH_REVERSE, S.STRONG, (SLAVE, MIRROR)),
        (H.SLAVE_PTP_APP, S.MODERATE, (MASTER,)),
        (H.SLAVE_HOST, S.MODERATE, (MASTER,)),
        (H.MASTER_OVERLOAD, S.WEAK, (SLAVE, MIRROR)),
    ]


def test_unknown_prefers_more_capture_points_then_the_slave() -> None:
    isolated = incident_hypotheses([state(Signal.FORWARD, 40, Variant.ISOLATED)], UNKNOWN, 1)
    assert ranked(isolated)[:2] == [
        (H.PATH_FORWARD, S.STRONG, (SLAVE, MIRROR)),
        (H.MASTER_OVERLOAD, S.STRONG, (MASTER,)),
    ]
    multi = incident_hypotheses([state(Signal.FORWARD, 40, Variant.MULTI)], UNKNOWN, 1)
    assert ranked(multi) == [
        (H.SLAVE_HOST, S.STRONG, (SLAVE,)),
        (H.PATH_FORWARD, S.STRONG, (MIRROR,)),
    ]


def test_unknown_volume_is_the_largest_of_equal_points() -> None:
    results = incident_hypotheses([state(Signal.CAPTURE, 1), state(Signal.CAPTURE_DROPS, 1)], UNKNOWN, 1)
    (artifact,) = results
    assert (artifact.strength, artifact.capture_points, artifact.volume) == (S.STRONG, (SLAVE, MIRROR, MASTER), 2)


def test_no_signals_no_hypotheses() -> None:
    assert incident_hypotheses([], SLAVE, 1) == ()
    assert summarise([(), ()], SLAVE) == ()


def test_summary_keeps_the_strongest_incident_and_lists_all() -> None:
    first = incident_hypotheses([state(Signal.DREQ_TX, 2, minor=True), state(Signal.REVERSE, 20)], SLAVE, 3)
    second = incident_hypotheses([state(Signal.DREQ_TX, 7)], SLAVE, 5)
    summary = summarise([first, second], SLAVE)
    app = next(item for item in summary if item.hypothesis is H.SLAVE_PTP_APP)
    assert (app.strength, app.incidents, app.volume) == (S.STRONG, (3, 5), 9)
    assert [item.anomalies for item in app.evidence] == [7]
    assert ranked(summary)[0] == (H.PATH_REVERSE, S.STRONG, (SLAVE,))


def test_summary_under_unknown_merges_capture_points_of_equal_strength() -> None:
    first = incident_hypotheses([state(Signal.FORWARD, 30, Variant.MULTI)], UNKNOWN, 1)
    second = incident_hypotheses([state(Signal.FORWARD, 30, Variant.ISOLATED)], UNKNOWN, 2)
    summary = summarise([first, second], UNKNOWN)
    forward = next(item for item in summary if item.hypothesis is H.PATH_FORWARD)
    assert (forward.strength, forward.capture_points, forward.incidents) == (S.STRONG, (SLAVE, MIRROR), (1, 2))
