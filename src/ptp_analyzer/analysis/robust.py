"""Robust statistics shared by the timing analyzers and episode detection (design §12).

Everything works on integer nanoseconds and returns integers where a value is reported, so results do not
depend on float rounding. Fits use floats only internally, relative to the first sample.
"""

from __future__ import annotations

import bisect
import math
import statistics
from array import array
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from itertools import pairwise

from ptp_analyzer.analysis.evidence import median
from ptp_analyzer.model.time import NS_PER_SECOND

FIT_POINTS = 256
"""Theil-Sen uses at most this many evenly spaced points (≤ 32 640 pairwise slopes)."""
MIN_PIECE = 16
"""A trend piece shorter than this joins the previous one."""
LOCAL_LAG = 32
"""Pair distance of :func:`local_line`."""
MAX_STEP_CANDIDATES = 64
"""Only the strongest level-change candidates are validated (bounds the work on very noisy series)."""


def mad(values: Sequence[int], center: int) -> int:
    """Median absolute deviation from ``center`` (unscaled)."""
    return median([abs(value - center) for value in values])


def step_free_noise(values: Sequence[int]) -> int:
    """Noise level that level changes do not inflate: the median absolute difference of consecutive values,
    divided by √2 (for independent noise this equals the MAD of the values themselves)."""
    if len(values) < 2:
        return 0
    return round(median([abs(later - earlier) for earlier, later in pairwise(values)]) / math.sqrt(2))


@dataclass(frozen=True, slots=True)
class Line:
    """``y = y0 + intercept + slope * (x - x0)``; ``x0``/``y0`` keep the float arithmetic small."""

    x0: int
    y0: int
    intercept: float
    slope: float

    def at(self, x: int) -> int:
        return self.y0 + round(self.intercept + self.slope * (x - self.x0))


def theil_sen(xs: Sequence[int], ys: Sequence[int]) -> Line:
    """Median of pairwise slopes on at most :data:`FIT_POINTS` points; tolerates ~29 % outliers.

    With fewer than two distinct x values the slope is 0 and the line passes through the median.
    """
    if not xs or len(xs) != len(ys):
        raise ValueError("theil_sen needs equal, non-empty sequences")
    x0, y0 = xs[0], ys[0]
    step = max(1, len(xs) // FIT_POINTS)
    points = [(xs[i] - x0, ys[i] - y0) for i in range(0, len(xs), step)]
    slopes = [
        (yb - ya) / (xb - xa) for index, (xa, ya) in enumerate(points) for xb, yb in points[index + 1 :] if xb != xa
    ]
    slope = statistics.median(slopes) if slopes else 0.0
    intercept = statistics.median(y - slope * x for x, y in points)
    return Line(x0, y0, intercept, slope)


def local_line(xs: Sequence[int], ys: Sequence[int]) -> Line:
    """A line whose slope is the median over pairs :data:`LOCAL_LAG` samples apart.

    A level change in the middle tilts a Theil-Sen line (half of all pairs straddle it) but touches only
    ``LOCAL_LAG`` of these pairs, so this line is the one to remove before looking for level changes.
    """
    if len(xs) <= LOCAL_LAG:
        return theil_sen(xs, ys)
    x0, y0 = xs[0], ys[0]
    slopes = [
        (ys[i + LOCAL_LAG] - ys[i]) / (xs[i + LOCAL_LAG] - xs[i])
        for i in range(0, len(xs) - LOCAL_LAG, max(1, len(xs) // (FIT_POINTS * 8)))
        if xs[i + LOCAL_LAG] != xs[i]
    ]
    slope = statistics.median(slopes) if slopes else 0.0
    intercept = statistics.median((y - y0) - slope * (x - x0) for x, y in zip(xs, ys, strict=True))
    return Line(x0, y0, intercept, slope)


def piecewise_residuals(
    xs: Sequence[int],
    ys: Sequence[int],
    bounds: Sequence[int],
    chunk: int,
    fit: Callable[[Sequence[int], Sequence[int]], Line] = theil_sen,
) -> array[int]:
    """Residuals of a line (``fit``, Theil-Sen by default) fitted per segment (``bounds`` = segment start indices
    after 0), long segments split into pieces of at most ``chunk`` in x so slow wander does not accumulate."""
    residuals = array("q", bytes(8 * len(xs)))
    edges = [0, *bounds, len(xs)]
    for start, end in pairwise(edges):
        piece_start = start
        while piece_start < end:
            limit = xs[piece_start] + chunk
            piece_end = bisect.bisect_right(xs, limit, piece_start, end)
            if end - piece_end < MIN_PIECE:
                piece_end = end
            line = fit(xs[piece_start:piece_end], ys[piece_start:piece_end])
            for i in range(piece_start, piece_end):
                residuals[i] = ys[i] - line.at(xs[i])
            piece_start = piece_end
    return residuals


@dataclass(frozen=True, slots=True)
class Step:
    """A persistent level change: samples from ``index`` on sit at ``after`` instead of ``before``."""

    index: int
    before: int
    after: int

    @property
    def size(self) -> int:
        return self.after - self.before


@dataclass(frozen=True, slots=True)
class StepRule:
    """When a level change is a step: larger than ``max(k x noise, floor_ns)`` (noise from
    :func:`step_free_noise`, so the steps themselves do not raise the bar), between the medians of ``window``
    samples before and after it, and persistent on both sides.

    Candidates are local maxima of that difference. A candidate is kept only when the segments it separates
    (bounded by the neighbouring candidates) each hold ``min_samples`` samples spanning ``min_span_ns``, their
    medians differ by more than the threshold, and at least ``share`` of each segment lies within half the
    threshold of its median. Failing candidates are dropped weakest first, re-checking their neighbours each
    time. A noisy temporary excursion (an episode) fails the last test; a clean level change that lasts is a
    step even when it later changes back (a route change and its return).
    """

    floor_ns: int
    k: float = 8.0
    window: int = 32
    min_samples: int = 64
    min_span_ns: int = 30 * NS_PER_SECOND
    share: float = 0.8

    def threshold(self, values: Sequence[int]) -> int:
        return max(round(self.k * step_free_noise(values)), self.floor_ns)

    def find(self, xs: Sequence[int], values: Sequence[int]) -> list[Step]:
        count = len(values)
        if count < 2 * max(self.min_samples, self.window):
            return []
        threshold = self.threshold(values)
        window = self.window
        scored: list[tuple[int, int]] = []
        for i in range(window, count - window + 1, max(1, window // 4)):
            difference = abs(median(values[i : i + window]) - median(values[i - window : i]))
            if difference > threshold:
                scored.append((difference, i))
        strength: dict[int, int] = {}
        for difference, i in sorted(scored, reverse=True):
            if len(strength) < MAX_STEP_CANDIDATES and all(abs(i - other) >= window for other in strength):
                strength[i] = difference
        positions = sorted(strength)
        valid = {
            position: self._separates(xs, values, _around(positions, index, count), threshold)
            for index, position in enumerate(positions)
        }
        while failing := [position for position in positions if not valid[position]]:
            weakest = min(failing, key=lambda position: (strength[position], position))
            index = positions.index(weakest)
            positions.pop(index)
            for neighbour in (index - 1, index):
                if 0 <= neighbour < len(positions):
                    bounds = _around(positions, neighbour, count)
                    valid[positions[neighbour]] = self._separates(xs, values, bounds, threshold)
        edges = [0, *positions, count]
        steps = []
        for i, position in enumerate(positions):
            before = median(values[edges[i] : position])
            after = median(values[position : edges[i + 2]])
            low, high = max(edges[i], position - window), min(edges[i + 2], position + window)
            steps.append(Step(_refine(values, low, high, before, after), before, after))
        return steps

    def _separates(
        self, xs: Sequence[int], values: Sequence[int], bounds: tuple[int, int, int], threshold: int
    ) -> bool:
        """Whether the candidate ``bounds[1]`` splits ``bounds[0]:bounds[2]`` into two persistent levels."""
        start, middle, end = bounds
        if not (
            _segment_ok(xs, start, middle, self.min_samples, self.min_span_ns)
            and _segment_ok(xs, middle, end, self.min_samples, self.min_span_ns)
        ):
            return False
        left, right = values[start:middle], values[middle:end]
        before, after = median(left), median(right)
        return (
            abs(after - before) > threshold
            and _concentrated(left, before, threshold, self.share)
            and _concentrated(right, after, threshold, self.share)
        )


def _refine(values: Sequence[int], low: int, high: int, before: int, after: int) -> int:
    """The index in ``[low, high]`` where the series changes from ``before`` to ``after`` with the fewest samples
    on the wrong side (candidates are found on a stride, so the exact sample is placed here)."""
    late = [abs(value - after) < abs(value - before) for value in values[low:high]]
    best, best_errors = low, len(late) + 1
    wrong_before, wrong_after = 0, sum(1 for flag in late if not flag)
    for offset in range(len(late) + 1):
        errors = wrong_before + wrong_after
        if errors < best_errors:
            best, best_errors = low + offset, errors
        if offset < len(late):
            wrong_before += late[offset]
            wrong_after -= not late[offset]
    return best


def _around(positions: list[int], index: int, count: int) -> tuple[int, int, int]:
    """The candidate at ``index`` with the neighbouring candidates (or the series ends) as segment bounds."""
    start = positions[index - 1] if index > 0 else 0
    end = positions[index + 1] if index + 1 < len(positions) else count
    return start, positions[index], end


def _segment_ok(xs: Sequence[int], start: int, end: int, min_samples: int, min_span: int) -> bool:
    return end - start >= min_samples and xs[end - 1] - xs[start] >= min_span


def _concentrated(values: Sequence[int], center: int, threshold: int, share: float) -> bool:
    half = threshold / 2
    within = sum(1 for value in values if abs(value - center) <= half)
    return within >= share * len(values)
