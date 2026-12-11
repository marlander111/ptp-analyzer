"""Design table 7.7 with the plan's refinements (P4 §20) as parametrised cases: signal x capture point."""

import pytest

from ptp_analyzer.diagnosis import KNOWN_CAPTURE_POINTS, CapturePoint, Hypothesis, Signal, Strength, Variant
from ptp_analyzer.diagnosis.rules import RULES, outcomes

H, S = Hypothesis, Strength
SLAVE, MIRROR, MASTER = CapturePoint.SLAVE, CapturePoint.MIRROR, CapturePoint.MASTER
REQUESTS_AT_MASTER = [(H.SLAVE_PTP_APP, S.MODERATE), (H.SLAVE_HOST, S.MODERATE), (H.PATH_REVERSE, S.MODERATE)]

TABLE: list[tuple[Signal, Variant, CapturePoint, list[tuple[Hypothesis, Strength]]]] = [
    # clockClass / traceability degraded, grandmaster change: source everywhere
    (Signal.SOURCE_STATE, Variant.NONE, SLAVE, [(H.SOURCE, S.STRONG)]),
    (Signal.SOURCE_STATE, Variant.NONE, MIRROR, [(H.SOURCE, S.STRONG)]),
    (Signal.SOURCE_STATE, Variant.NONE, MASTER, [(H.SOURCE, S.STRONG)]),
    # L1 irregular (PTP timestamps)
    (Signal.SOURCE_TIMING, Variant.NONE, SLAVE, [(H.SOURCE, S.STRONG)]),
    (Signal.SOURCE_TIMING, Variant.NONE, MIRROR, [(H.SOURCE, S.STRONG)]),
    (Signal.SOURCE_TIMING, Variant.NONE, MASTER, [(H.SOURCE, S.STRONG)]),
    # L1 OK, L3 reception irregular on one stream, other independent masters clean
    (Signal.FORWARD, Variant.ISOLATED, SLAVE, [(H.PATH_FORWARD, S.STRONG), (H.SLAVE_HOST, S.WEAK)]),
    (Signal.FORWARD, Variant.ISOLATED, MIRROR, [(H.PATH_FORWARD, S.STRONG)]),
    (Signal.FORWARD, Variant.ISOLATED, MASTER, [(H.MASTER_OVERLOAD, S.STRONG)]),
    # same with a single grandmaster: path_forward and slave_host cannot be told apart at the slave
    (Signal.FORWARD, Variant.SINGLE, SLAVE, [(H.PATH_FORWARD, S.MODERATE), (H.SLAVE_HOST, S.MODERATE)]),
    (Signal.FORWARD, Variant.SINGLE, MIRROR, [(H.PATH_FORWARD, S.STRONG)]),
    (Signal.FORWARD, Variant.SINGLE, MASTER, [(H.MASTER_OVERLOAD, S.STRONG)]),
    # L3 reception irregular in independent streams at once
    (Signal.FORWARD, Variant.MULTI, SLAVE, [(H.SLAVE_HOST, S.STRONG), (H.PATH_FORWARD, S.WEAK)]),
    (Signal.FORWARD, Variant.MULTI, MIRROR, [(H.PATH_FORWARD, S.STRONG)]),
    (Signal.FORWARD, Variant.MULTI, MASTER, [(H.PATH_FORWARD, S.MODERATE)]),
    # master messages lost
    (Signal.FORWARD_LOSS, Variant.NONE, SLAVE, [(H.PATH_FORWARD, S.MODERATE), (H.SOURCE, S.WEAK)]),
    (Signal.FORWARD_LOSS, Variant.NONE, MIRROR, [(H.PATH_FORWARD, S.MODERATE), (H.SOURCE, S.WEAK)]),
    (Signal.FORWARD_LOSS, Variant.NONE, MASTER, [(H.SOURCE, S.MODERATE)]),
    # Delay_Req transmission irregular, reception OK; the mirror cannot separate app from host
    (Signal.DREQ_TX, Variant.NONE, SLAVE, [(H.SLAVE_PTP_APP, S.STRONG), (H.SLAVE_HOST, S.WEAK)]),
    (Signal.DREQ_TX, Variant.NONE, MIRROR, [(H.SLAVE_PTP_APP, S.MODERATE), (H.SLAVE_HOST, S.MODERATE)]),
    (Signal.DREQ_TX, Variant.NONE, MASTER, REQUESTS_AT_MASTER),
    # Δ_rev irregular with Δ_fwd OK
    (Signal.REVERSE, Variant.NONE, SLAVE, [(H.PATH_REVERSE, S.STRONG), (H.MASTER_OVERLOAD, S.WEAK)]),
    (Signal.REVERSE, Variant.NONE, MIRROR, [(H.PATH_REVERSE, S.STRONG), (H.MASTER_OVERLOAD, S.WEAK)]),
    (Signal.REVERSE, Variant.NONE, MASTER, REQUESTS_AT_MASTER),
    # Delay_Resp missing or late, Delay_Req OK
    (Signal.RESPONSE, Variant.NONE, SLAVE, [(H.MASTER_OVERLOAD, S.MODERATE), (H.PATH_REVERSE, S.MODERATE)]),
    (Signal.RESPONSE, Variant.NONE, MIRROR, [(H.MASTER_OVERLOAD, S.MODERATE), (H.PATH_REVERSE, S.MODERATE)]),
    (Signal.RESPONSE, Variant.NONE, MASTER, [(H.MASTER_OVERLOAD, S.STRONG)]),
    # capture gaps, capture clock steps, drops
    (Signal.CAPTURE, Variant.NONE, SLAVE, [(H.CAPTURE_ARTIFACT, S.STRONG)]),
    (Signal.CAPTURE, Variant.NONE, MIRROR, [(H.CAPTURE_ARTIFACT, S.STRONG)]),
    (Signal.CAPTURE, Variant.NONE, MASTER, [(H.CAPTURE_ARTIFACT, S.STRONG)]),
    (Signal.CAPTURE_DROPS, Variant.NONE, SLAVE, [(H.CAPTURE_ARTIFACT, S.MODERATE)]),
    (Signal.CAPTURE_DROPS, Variant.NONE, MIRROR, [(H.CAPTURE_ARTIFACT, S.MODERATE)]),
    (Signal.CAPTURE_DROPS, Variant.NONE, MASTER, [(H.CAPTURE_ARTIFACT, S.MODERATE)]),
]


def rule_id(signal: Signal, variant: Variant, point: CapturePoint) -> str:
    return f"{signal.value}{'/' + variant.value if variant.value else ''}@{point.value}"


@pytest.mark.parametrize(
    ("signal", "variant", "point", "expected"),
    TABLE,
    ids=[rule_id(signal, variant, point) for signal, variant, point, _ in TABLE],
)
def test_rule(
    signal: Signal, variant: Variant, point: CapturePoint, expected: list[tuple[Hypothesis, Strength]]
) -> None:
    assert [(item.hypothesis, item.strength) for item in outcomes(signal, variant, point)] == expected


def test_table_covers_every_rule() -> None:
    assert {(signal, variant, point) for signal, variant, point, _ in TABLE} == {
        (signal, variant, point) for (signal, variant), by_point in RULES.items() for point in by_point
    }


def test_every_rule_names_every_known_capture_point() -> None:
    assert all(set(by_point) == set(KNOWN_CAPTURE_POINTS) for by_point in RULES.values())


def test_every_signal_has_a_rule() -> None:
    assert {signal for signal, _ in RULES} == set(Signal)


def test_unknown_must_be_resolved_by_the_caller() -> None:
    with pytest.raises(ValueError, match="UNKNOWN"):
        outcomes(Signal.REVERSE, Variant.NONE, CapturePoint.UNKNOWN)


def test_missing_combination_gives_nothing() -> None:
    assert outcomes(Signal.REVERSE, Variant.MULTI, SLAVE) == ()


def test_mirror_never_blames_the_slave_host_alone() -> None:
    """A mirror does not see the slave's receive stalls (plan P4 §6)."""
    for by_point in RULES.values():
        found = [item for item in by_point[MIRROR] if item.strength is Strength.STRONG]
        assert all(item.hypothesis is not Hypothesis.SLAVE_HOST for item in found)
