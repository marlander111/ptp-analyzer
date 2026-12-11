"""Declarative diagnosis rules (design §7.7, plan P4 §20): signal x capture point -> hypotheses with strength.

A rule names the strongest support a signal can give; a signal that is minor or a side effect of another
signal of the same incident gives at most :attr:`Strength.WEAK` (see :mod:`ptp_analyzer.diagnosis.signals`).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from ptp_analyzer.diagnosis.model import CapturePoint, Hypothesis, Signal, Strength, Variant

H = Hypothesis
S = Strength
SLAVE, MIRROR, MASTER = CapturePoint.SLAVE, CapturePoint.MIRROR, CapturePoint.MASTER


@dataclass(frozen=True, slots=True)
class Outcome:
    hypothesis: Hypothesis
    strength: Strength


def _o(*pairs: tuple[Hypothesis, Strength]) -> tuple[Outcome, ...]:
    return tuple(Outcome(hypothesis, strength) for hypothesis, strength in pairs)


def _everywhere(outcomes: tuple[Outcome, ...]) -> dict[CapturePoint, tuple[Outcome, ...]]:
    return {SLAVE: outcomes, MIRROR: outcomes, MASTER: outcomes}


_MASTER_SEES_REQUESTS = _o((H.SLAVE_PTP_APP, S.MODERATE), (H.SLAVE_HOST, S.MODERATE), (H.PATH_REVERSE, S.MODERATE))
"""At the master, late or irregular Delay_Req arrival cannot separate the slave from the reverse path."""

RULES: Mapping[tuple[Signal, Variant], Mapping[CapturePoint, tuple[Outcome, ...]]] = {
    (Signal.SOURCE_STATE, Variant.NONE): _everywhere(_o((H.SOURCE, S.STRONG))),
    (Signal.SOURCE_TIMING, Variant.NONE): _everywhere(_o((H.SOURCE, S.STRONG))),
    (Signal.FORWARD, Variant.ISOLATED): {
        SLAVE: _o((H.PATH_FORWARD, S.STRONG), (H.SLAVE_HOST, S.WEAK)),
        MIRROR: _o((H.PATH_FORWARD, S.STRONG)),
        MASTER: _o((H.MASTER_OVERLOAD, S.STRONG)),
    },
    (Signal.FORWARD, Variant.SINGLE): {
        SLAVE: _o((H.PATH_FORWARD, S.MODERATE), (H.SLAVE_HOST, S.MODERATE)),
        MIRROR: _o((H.PATH_FORWARD, S.STRONG)),
        MASTER: _o((H.MASTER_OVERLOAD, S.STRONG)),
    },
    (Signal.FORWARD, Variant.MULTI): {
        SLAVE: _o((H.SLAVE_HOST, S.STRONG), (H.PATH_FORWARD, S.WEAK)),
        MIRROR: _o((H.PATH_FORWARD, S.STRONG)),
        MASTER: _o((H.PATH_FORWARD, S.MODERATE)),
    },
    (Signal.FORWARD_LOSS, Variant.NONE): {
        SLAVE: _o((H.PATH_FORWARD, S.MODERATE), (H.SOURCE, S.WEAK)),
        MIRROR: _o((H.PATH_FORWARD, S.MODERATE), (H.SOURCE, S.WEAK)),
        MASTER: _o((H.SOURCE, S.MODERATE)),
    },
    (Signal.DREQ_TX, Variant.NONE): {
        SLAVE: _o((H.SLAVE_PTP_APP, S.STRONG), (H.SLAVE_HOST, S.WEAK)),
        MIRROR: _o((H.SLAVE_PTP_APP, S.MODERATE), (H.SLAVE_HOST, S.MODERATE)),
        MASTER: _MASTER_SEES_REQUESTS,
    },
    (Signal.REVERSE, Variant.NONE): {
        SLAVE: _o((H.PATH_REVERSE, S.STRONG), (H.MASTER_OVERLOAD, S.WEAK)),
        MIRROR: _o((H.PATH_REVERSE, S.STRONG), (H.MASTER_OVERLOAD, S.WEAK)),
        MASTER: _MASTER_SEES_REQUESTS,
    },
    (Signal.RESPONSE, Variant.NONE): {
        SLAVE: _o((H.MASTER_OVERLOAD, S.MODERATE), (H.PATH_REVERSE, S.MODERATE)),
        MIRROR: _o((H.MASTER_OVERLOAD, S.MODERATE), (H.PATH_REVERSE, S.MODERATE)),
        MASTER: _o((H.MASTER_OVERLOAD, S.STRONG)),
    },
    (Signal.CAPTURE, Variant.NONE): _everywhere(_o((H.CAPTURE_ARTIFACT, S.STRONG))),
    (Signal.CAPTURE_DROPS, Variant.NONE): _everywhere(_o((H.CAPTURE_ARTIFACT, S.MODERATE))),
}


def outcomes(signal: Signal, variant: Variant, capture_point: CapturePoint) -> tuple[Outcome, ...]:
    """Hypotheses a signal supports at a known capture point (``UNKNOWN`` is resolved by the caller)."""
    if capture_point is CapturePoint.UNKNOWN:
        raise ValueError("resolve UNKNOWN into the known capture points first")
    return RULES.get((signal, variant), {}).get(capture_point, ())
