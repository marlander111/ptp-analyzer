"""Profile check policy: clockClass categories, rate ranges and field validation."""

import dataclasses

import pytest

from ptp_analyzer.profiles import (
    BUILTIN_PROFILES,
    DEFAULT_E2E,
    DEFAULT_P2P,
    G8275_1,
    G8275_2,
    GPTP,
    IEEE1588_CLOCK_CLASSES,
    TELECOM_CLOCK_CLASSES,
    ClockCategory,
    ClockClassPolicy,
    RateKind,
    RateRange,
)


@pytest.mark.parametrize(
    ("policy", "clock_class", "category"),
    [
        (TELECOM_CLOCK_CLASSES, 6, ClockCategory.LOCKED),
        (TELECOM_CLOCK_CLASSES, 7, ClockCategory.HOLDOVER),
        (TELECOM_CLOCK_CLASSES, 135, ClockCategory.HOLDOVER),
        (TELECOM_CLOCK_CLASSES, 140, ClockCategory.DEGRADED),
        (TELECOM_CLOCK_CLASSES, 248, ClockCategory.DEGRADED),
        (TELECOM_CLOCK_CLASSES, 13, None),
        (IEEE1588_CLOCK_CLASSES, 13, ClockCategory.LOCKED),
        (IEEE1588_CLOCK_CLASSES, 14, ClockCategory.HOLDOVER),
        (IEEE1588_CLOCK_CLASSES, 187, ClockCategory.DEGRADED),
        (IEEE1588_CLOCK_CLASSES, 248, ClockCategory.DEFAULT),
        (IEEE1588_CLOCK_CLASSES, 255, None),
    ],
)
def test_clock_class_categories(policy: ClockClassPolicy, clock_class: int, category: ClockCategory | None) -> None:
    assert policy.category(clock_class) is category


def test_category_rank_orders_severity() -> None:
    ranks = [category.rank for category in (ClockCategory.LOCKED, ClockCategory.DEFAULT, ClockCategory.HOLDOVER)]
    assert ranks == sorted(ranks)
    assert ClockCategory.DEGRADED.rank > ClockCategory.HOLDOVER.rank


@pytest.mark.parametrize(
    ("groups", "message"),
    [
        ({"locked": frozenset({6}), "holdover": frozenset({6}), "degraded": frozenset()}, "both locked and holdover"),
        ({"locked": frozenset({256}), "holdover": frozenset(), "degraded": frozenset()}, "outside 0-255"),
    ],
)
def test_clock_class_policy_rejects_invalid_groups(groups: dict[str, frozenset[int]], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        ClockClassPolicy(**groups)


def test_rate_range() -> None:
    rate = RateRange(-4, -3, -4)
    assert rate.contains(-4)
    assert rate.contains(-3)
    assert not rate.contains(-5)
    assert str(rate) == "-4..-3"
    assert str(RateRange(-4, -4)) == "-4"
    with pytest.raises(ValueError, match="empty"):
        RateRange(0, -1)
    with pytest.raises(ValueError, match="outside"):
        RateRange(-3, 0, 1)


def test_builtin_rates() -> None:
    assert G8275_1.rates.get(RateKind.SYNC) == RateRange(-4, -4, -4)
    assert G8275_1.rates.get(RateKind.ANNOUNCE) == RateRange(-3, -3, -3)
    assert G8275_1.rates.get(RateKind.PDELAY_REQ) is None
    assert G8275_2.rates.get(RateKind.DELAY_REQ) == RateRange(-7, 0)
    assert DEFAULT_E2E.rates.get(RateKind.ANNOUNCE) == RateRange(0, 4, 1)
    assert DEFAULT_P2P.rates.get(RateKind.DELAY_REQ) is None
    assert GPTP.rates.get(RateKind.SYNC) == RateRange(-5, 5, -3)
    assert G8275_1.priority1 == 128
    assert GPTP.priority1 is None
    assert all(profile.interval_tolerance == 0.30 for profile in BUILTIN_PROFILES)
    assert all(profile.receipt_timeout == 3 for profile in BUILTIN_PROFILES)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"name": " "}, "name"),
        ({"domain_min": 50, "domain_max": 40}, "domain range"),
        ({"default_domain": 99}, "default domain"),
        ({"major_sdo_id": 16}, "majorSdoId"),
        ({"transports": frozenset()}, "transport"),
        ({"priority1": 256}, "priority1"),
        ({"interval_tolerance": 1.0}, "tolerance"),
        ({"interval_compliance": 0.0}, "compliance"),
        ({"receipt_timeout": 1}, "receipt timeout"),
    ],
)
def test_profile_validation(changes: dict[str, object], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        dataclasses.replace(G8275_1, **changes)  # type: ignore[arg-type]
