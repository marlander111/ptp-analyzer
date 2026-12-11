"""Robust statistics: Theil-Sen trend, piecewise residuals and the step rule (design §12)."""

import random

import pytest

from ptp_analyzer.analysis.robust import (
    Line,
    StepRule,
    local_line,
    mad,
    piecewise_residuals,
    step_free_noise,
    theil_sen,
)

SECOND = 1_000_000_000
INTERVAL = 62_500_000


def times(count: int) -> list[int]:
    return [1_796_000_000 * SECOND + index * INTERVAL for index in range(count)]


def test_mad_is_unscaled() -> None:
    assert mad([1, 2, 3, 4, 100], 3) == 1
    assert mad([5, 5, 5], 5) == 0


def test_theil_sen_recovers_a_line_exactly() -> None:
    xs = times(500)
    ys = [37 * SECOND + (x - xs[0]) // 1_000_000 for x in xs]
    line = theil_sen(xs, ys)
    assert abs(line.slope - 1e-6) < 1e-12
    assert all(abs(line.at(x) - y) <= 1 for x, y in zip(xs, ys, strict=True))


def test_theil_sen_tolerates_twenty_percent_outliers() -> None:
    rng = random.Random(3)
    xs = times(2_000)
    clean = [round((x - xs[0]) * 2e-6) for x in xs]
    noisy = [
        y + (rng.randint(1_000_000, 50_000_000) if rng.random() < 0.2 else rng.randint(-2_000, 2_000)) for y in clean
    ]
    line = theil_sen(xs, noisy)
    assert abs(line.slope - 2e-6) < 0.02 * 2e-6
    residuals = sorted(abs(noisy[i] - line.at(xs[i])) for i in range(len(xs)) if abs(noisy[i] - clean[i]) < 1_000_000)
    assert residuals[len(residuals) // 2] < 2_000


def test_theil_sen_without_distinct_x() -> None:
    line = theil_sen([5, 5, 5], [1, 9, 4])
    assert line.slope == 0.0
    assert line.at(5) == 4
    assert Line(0, 10, 0.4, 0.0).at(100) == 10


def test_piecewise_residuals_follow_segments_and_pieces() -> None:
    xs = times(4_000)
    step_at = 2_000
    ys = [(x - xs[0]) // 1_000 + (500_000 if index >= step_at else 0) for index, x in enumerate(xs)]
    assert max(abs(value) for value in piecewise_residuals(xs, ys, [step_at], 600 * SECOND)) <= 1
    curved = [round(((x - xs[0]) / SECOND) ** 2 * 1_000) for x in xs]
    whole = piecewise_residuals(xs, curved, [], 600 * SECOND)
    pieces = piecewise_residuals(xs, curved, [], 30 * SECOND)
    assert max(map(abs, pieces)) < max(map(abs, whole)) / 10


RULE = StepRule(floor_ns=5_000)


def test_step_rule_finds_a_persistent_step() -> None:
    rng = random.Random(1)
    xs = times(2_000)
    values = [rng.randint(-2_000, 2_000) + (200_000 if index >= 1_200 else 0) for index in range(len(xs))]
    (step,) = RULE.find(xs, values)
    assert step.index == 1_200
    assert abs(step.size - 200_000) < 5_000


def test_step_rule_rejects_a_temporary_excursion() -> None:
    xs = times(2_000)
    values = [5_000_000 if 700 <= index < 1_000 else 0 for index in range(len(xs))]
    assert RULE.find(xs, values) == []


def test_step_rule_needs_enough_samples_and_time_on_both_sides() -> None:
    xs = times(2_000)
    late = [200_000 if index >= 1_900 else 0 for index in range(len(xs))]
    assert RULE.find(xs, late) == []
    assert RULE.find(xs[:100], [0] * 50 + [200_000] * 50) == []


def test_step_rule_finds_two_steps_and_their_levels() -> None:
    xs = times(3_000)
    values = [0 if index < 1_000 else 100_000 if index < 2_000 else -50_000 for index in range(len(xs))]
    steps = RULE.find(xs, values)
    assert [(step.index, step.before, step.after) for step in steps] == [(1_000, 0, 100_000), (2_000, 100_000, -50_000)]


def test_step_threshold_scales_with_noise_but_not_with_steps() -> None:
    assert RULE.threshold([0] * 10) == 5_000
    noisy = [-10_000, 10_000] * 10
    assert step_free_noise(noisy) == round(20_000 / 2**0.5)
    assert RULE.threshold(noisy) == 8 * round(20_000 / 2**0.5)
    assert step_free_noise([0] * 50 + [1_000_000] * 50) == 0
    assert step_free_noise([7]) == 0


def test_theil_sen_needs_matching_samples() -> None:
    with pytest.raises(ValueError, match="equal, non-empty"):
        theil_sen([], [])
    with pytest.raises(ValueError, match="equal, non-empty"):
        theil_sen([1, 2], [1])


def test_local_line_falls_back_to_theil_sen_on_short_series() -> None:
    xs, ys = [0, 1, 2], [0, 10, 20]
    assert local_line(xs, ys) == theil_sen(xs, ys)
