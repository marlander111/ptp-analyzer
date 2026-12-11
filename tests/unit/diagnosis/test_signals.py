"""Signals of an incident: classification, side effects, dominance, forward variants and file-level findings."""

import pytest

from ptp_analyzer.diagnosis import Signal, SignalState, Variant
from ptp_analyzer.diagnosis.signals import DOMINANCE_SHARE, classify, incident_signals, warning_incidents
from ptp_analyzer.episodes import Episode
from ptp_analyzer.model import Severity
from ptp_analyzer.model.series import Subject
from tests.unit.diagnosis.factory import (
    ANNOUNCE1,
    CAPTURE,
    GM1,
    MASTER1,
    SLAVE,
    SYNC1,
    SYNC2,
    context,
    episode,
    finding,
    incident,
)

UNKNOWN_STREAM = Subject("Sync from x d3", "x Sync d3 L2", 3, "x")


def states(*episodes: Episode, **options: object) -> dict[Signal, SignalState]:
    found = incident_signals(incident(*episodes), context(**options))  # type: ignore[arg-type]
    return {state.signal: state for state in found}


@pytest.mark.parametrize(
    ("metric", "subject", "expected"),
    [
        ("tx_timing", SYNC1, Signal.SOURCE_TIMING),
        ("correction", SYNC1, Signal.SOURCE_TIMING),
        ("rx_timing", ANNOUNCE1, Signal.FORWARD),
        ("delta_fwd", SYNC1, Signal.FORWARD),
        ("fup_delay", SYNC1, Signal.FORWARD),
        ("dreq_gap", SLAVE, Signal.DREQ_TX),
        ("delta_rev", SLAVE, Signal.REVERSE),
        ("dresp_turnaround", SLAVE, Signal.RESPONSE),
        ("pdelay_turnaround", SLAVE, Signal.RESPONSE),
        ("pdelay_responder", SLAVE, Signal.RESPONSE),
        ("ANNOUNCE_GM_CHANGED", ANNOUNCE1, Signal.SOURCE_STATE),
        ("ANNOUNCE_CLOCK_CLASS_HOLDOVER", ANNOUNCE1, Signal.SOURCE_STATE),
        ("INTERVAL_CAPTURE_OUTLIERS", SYNC1, Signal.FORWARD),
        ("TWO_STEP_FUP_LATE", SYNC1, Signal.FORWARD),
        ("TWO_STEP_FUP_MISSING", SYNC1, Signal.FORWARD_LOSS),
        ("DREQ_GAP", SLAVE, Signal.DREQ_TX),
        ("PDELAY_REQ_GAP", SLAVE, Signal.DREQ_TX),
        ("DRESP_MISSING", SLAVE, Signal.RESPONSE),
        ("DRESP_LATE", SLAVE, Signal.RESPONSE),
        ("PDELAY_RESP_LATE", SLAVE, Signal.RESPONSE),
        ("CAPTURE_SILENCE", CAPTURE, Signal.CAPTURE),
        ("SEQ_GAP", SYNC1, Signal.FORWARD_LOSS),
        ("INTERVAL_GAP_TIMEOUT", ANNOUNCE1, Signal.FORWARD_LOSS),
        ("SEQ_REORDERED", SYNC1, Signal.FORWARD),
        ("SEQ_DUPLICATE", SYNC1, Signal.FORWARD),
        ("SEQ_RESET", SYNC1, Signal.SOURCE_STATE),
        ("SEQ_GAP", SLAVE, Signal.DREQ_TX),
        ("INTERVAL_GAP_TIMEOUT", SLAVE, Signal.DREQ_TX),
        ("SEQ_RESET", SLAVE, None),
        ("SEQ_GAP", UNKNOWN_STREAM, None),
        ("SEQ_GAP", CAPTURE, None),
        ("DRESP_ORPHAN", SLAVE, None),
        ("unknown_metric", SYNC1, None),
    ],
)
def test_classification(metric: str, subject: Subject, expected: Signal | None) -> None:
    assert classify(episode(metric, subject), context()) is expected


def test_only_warning_incidents_are_diagnosed() -> None:
    info = incident(episode("delta_fwd", SYNC1, 1), number=1)
    warning = incident(episode("delta_fwd", SYNC1, 3), number=2)
    assert warning_incidents([info, warning]) == [warning]


def test_unclassified_episodes_give_no_signal() -> None:
    assert incident_signals(incident(episode("DRESP_ORPHAN", SLAVE, 3)), context()) == ()


def test_volume_sums_anomalies_and_keeps_evidence() -> None:
    found = states(episode("delta_rev", SLAVE, 5, number=3), episode("delta_rev", SLAVE, 4, number=4))
    reverse = found[Signal.REVERSE]
    assert reverse.volume == 9
    assert [(item.episode, item.anomalies, item.frame, item.name) for item in reverse.evidence] == [
        (3, 5, 103, "delta_rev"),
        (4, 4, 104, "delta_rev"),
    ]
    assert not reverse.capped


@pytest.mark.parametrize(
    ("cause", "effect"),
    [
        (episode("delta_fwd", SYNC1, 10), episode("dresp_turnaround", SLAVE, 30)),
        (episode("SEQ_GAP", SYNC1, 10), episode("DRESP_MISSING", SLAVE, 30)),
        (episode("delta_rev", SLAVE, 10), episode("dresp_turnaround", SLAVE, 30)),
        (episode("DREQ_GAP", SLAVE, 10), episode("dresp_turnaround", SLAVE, 30)),
    ],
)
def test_response_is_a_side_effect_of_a_present_cause(cause: Episode, effect: Episode) -> None:
    response = states(cause, effect)[Signal.RESPONSE]
    assert response.explained_by is classify(cause, context())
    assert response.capped


def test_a_cause_much_smaller_than_the_effect_explains_nothing() -> None:
    cause_volume = 5
    effect_volume = int(cause_volume / DOMINANCE_SHARE) + 1
    found = states(episode("delta_rev", SLAVE, cause_volume), episode("dresp_turnaround", SLAVE, effect_volume))
    assert found[Signal.RESPONSE].explained_by is None
    assert found[Signal.REVERSE].minor
    assert not found[Signal.RESPONSE].capped


def test_cause_exactly_at_the_share_still_explains() -> None:
    found = states(episode("delta_rev", SLAVE, 2), episode("dresp_turnaround", SLAVE, 10))
    assert found[Signal.RESPONSE].explained_by is Signal.REVERSE


def test_grandmaster_change_explains_slave_reactions_whatever_their_volume() -> None:
    found = states(
        episode("ANNOUNCE_GM_CHANGED", ANNOUNCE1, 1, severity=Severity.WARNING),
        episode("DRESP_MISSING", SLAVE, 40),
        episode("DREQ_GAP", SLAVE, 20),
        episode("SEQ_GAP", SYNC1, 3),
    )
    assert found[Signal.SOURCE_STATE].volume == 1
    assert not found[Signal.SOURCE_STATE].capped
    assert {signal: state.explained_by for signal, state in found.items() if signal is not Signal.SOURCE_STATE} == {
        Signal.FORWARD_LOSS: Signal.SOURCE_STATE,
        Signal.DREQ_TX: Signal.SOURCE_STATE,
        Signal.RESPONSE: Signal.SOURCE_STATE,
    }


def test_capture_silence_explains_everything_else() -> None:
    found = states(
        episode("CAPTURE_SILENCE", CAPTURE, 1, severity=Severity.WARNING),
        episode("SEQ_GAP", SYNC1, 30),
        episode("SEQ_GAP", SLAVE, 30),
        episode("delta_fwd", SYNC1, 30),
    )
    assert not found[Signal.CAPTURE].capped
    assert all(state.explained_by is Signal.CAPTURE for signal, state in found.items() if signal is not Signal.CAPTURE)


def test_dominance_boundary() -> None:
    at_share = states(episode("DREQ_GAP", SLAVE, 50), episode("tx_timing", SYNC1, 10))
    assert not at_share[Signal.SOURCE_TIMING].minor
    below = states(episode("DREQ_GAP", SLAVE, 50), episode("tx_timing", SYNC1, 9))
    assert below[Signal.SOURCE_TIMING].minor
    assert not below[Signal.DREQ_TX].minor


def test_explained_signals_do_not_set_the_dominant_volume() -> None:
    found = states(
        episode("delta_fwd", SYNC1, 10), episode("dresp_turnaround", SLAVE, 45), episode("tx_timing", SYNC1, 3)
    )
    assert found[Signal.RESPONSE].explained_by is Signal.FORWARD
    assert not found[Signal.SOURCE_TIMING].minor


def test_categorical_signals_are_never_minor() -> None:
    found = states(episode("ANNOUNCE_CLOCK_CLASS_DEGRADED", ANNOUNCE1, 1, severity=Severity.WARNING))
    assert not found[Signal.SOURCE_STATE].minor


def test_single_spikes_only_are_minor() -> None:
    found = states(
        episode("ANNOUNCE_CLOCK_CLASS_HOLDOVER", ANNOUNCE1, 1, severity=Severity.WARNING),
        episode("delta_fwd", SYNC1, 1, severity=Severity.INFO),
    )
    assert found[Signal.FORWARD].minor


def test_forward_on_one_master_with_another_visible_is_isolated() -> None:
    found = states(episode("delta_fwd", SYNC1, 40), episode("delta_fwd", SYNC2, 1, severity=Severity.INFO))
    assert found[Signal.FORWARD].variant is Variant.ISOLATED


def test_forward_with_no_other_master_is_single() -> None:
    found = states(episode("delta_fwd", SYNC1, 40), origins={(24, MASTER1): GM1})
    assert found[Signal.FORWARD].variant is Variant.SINGLE


def test_forward_on_two_grandmasters_at_once_is_multi() -> None:
    found = states(
        episode("delta_fwd", SYNC1, 10, start=10.0, end=11.0, number=1),
        episode("delta_fwd", SYNC2, 8, start=11.05, end=12.0, number=2),
    )
    assert found[Signal.FORWARD].variant is Variant.MULTI


def test_forward_on_two_grandmasters_apart_in_time_is_not_multi() -> None:
    found = states(
        episode("delta_fwd", SYNC1, 10, start=10.0, end=11.0, number=1),
        episode("delta_fwd", SYNC2, 8, start=11.5, end=12.0, number=2),
    )
    assert found[Signal.FORWARD].variant is Variant.SINGLE


def test_a_minor_second_master_does_not_make_it_multi() -> None:
    found = states(episode("delta_fwd", SYNC1, 50), episode("delta_fwd", SYNC2, 9))
    assert found[Signal.FORWARD].variant is Variant.ISOLATED


def test_two_masters_of_one_grandmaster_are_not_independent() -> None:
    same = {(24, MASTER1): GM1, (25, "bbbbbb.fffe.000002-1"): GM1}
    found = states(episode("delta_fwd", SYNC1, 10, number=1), episode("delta_fwd", SYNC2, 10, number=2), origins=same)
    assert found[Signal.FORWARD].variant is Variant.SINGLE


def test_subject_without_a_known_master_is_its_own_origin() -> None:
    found = states(episode("delta_fwd", UNKNOWN_STREAM, 10), origins={})
    assert found[Signal.FORWARD].variant is Variant.SINGLE


def test_capture_clock_step_inside_the_incident_is_a_capture_signal() -> None:
    step = finding("RELATION_CAPTURE_CLOCK_STEP", 11.0, 11.0)
    found = states(episode("delta_fwd", SYNC1, 10), findings=(step,))
    assert found[Signal.CAPTURE].evidence[0].name == "RELATION_CAPTURE_CLOCK_STEP"
    assert found[Signal.CAPTURE].evidence[0].frame == 7
    assert found[Signal.FORWARD].explained_by is Signal.CAPTURE


def test_capture_clock_step_elsewhere_is_ignored() -> None:
    step = finding("RELATION_CAPTURE_CLOCK_STEP", 40.0, 40.0)
    assert Signal.CAPTURE not in states(episode("delta_fwd", SYNC1, 10), findings=(step,))


def test_drops_count_only_where_messages_were_lost() -> None:
    drops = finding("CAPTURE_DROPS", 0.0, 60.0)
    assert Signal.CAPTURE_DROPS in states(episode("SEQ_GAP", SYNC1, 3), findings=(drops,))
    assert Signal.CAPTURE_DROPS in states(episode("SEQ_GAP", SLAVE, 3), findings=(drops,))
    assert Signal.CAPTURE_DROPS not in states(episode("DREQ_GAP", SLAVE, 3), findings=(drops,))
    assert Signal.CAPTURE_DROPS not in states(episode("delta_fwd", SYNC1, 3), findings=(drops,))


def test_finding_without_times_is_ignored() -> None:
    step = finding("RELATION_CAPTURE_CLOCK_STEP", 11.0, 11.0)
    timeless = type(step)(step.code, step.severity, step.analyzer, None, (), None, None, step.message)
    assert Signal.CAPTURE not in states(episode("delta_fwd", SYNC1, 10), findings=(timeless,))


def test_origin_of_subjects_without_a_port() -> None:
    assert context().origin(CAPTURE) == "capture"
    assert context().origin(SYNC1) == GM1
    assert context(origins={}).origin(SYNC1) == f"{MASTER1} d24"
