"""Episode detection parameters (design §7.6), part of every profile and overridable in TOML.

A sample is anomalous when its deviation from the series median exceeds
``max(k x MAD, floor_ns, floor_intervals x nominal interval)``. The absolute floors keep perfectly stable series
(MAD ≈ 0) from alarming on noise; ``floor_intervals`` expresses limits that scale with the message rate.
Values were calibrated on the lab corpus (seed 20261202) and checked on a held-out corpus (seed 20261211).
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from ptp_analyzer.model.series import Metric
from ptp_analyzer.model.time import NS_PER_SECOND

_US = 1_000
_MS = 1_000_000


@dataclass(frozen=True, slots=True)
class MetricPolicy:
    k: float
    """Multiple of the median absolute deviation."""
    floor_ns: int
    """Smallest deviation that counts, in ns."""
    floor_intervals: float = 0.0
    """Smallest deviation that counts, in nominal intervals of the series."""

    def __post_init__(self) -> None:
        if self.k <= 0:
            raise ValueError(f"k {self.k} must be positive")
        if self.floor_ns < 0 or self.floor_intervals < 0:
            raise ValueError("floors must not be negative")

    def threshold(self, mad_ns: int, nominal_ns: int) -> int:
        return max(round(self.k * mad_ns), self.floor_ns, round(self.floor_intervals * nominal_ns))


@dataclass(frozen=True, slots=True)
class EpisodePolicy:
    metrics: tuple[tuple[Metric, MetricPolicy], ...]
    """One policy per metric, every metric present exactly once."""
    min_samples: int = 30
    """Series with fewer samples get no baseline and no episodes."""
    merge_intervals: int = 16
    merge_min_ns: int = 2 * NS_PER_SECOND
    """Anomalies closer than max(merge_min_ns, merge_intervals x nominal) form one episode."""
    release: float = 0.5
    """Hysteresis: an episode extends over neighbouring samples above ``release`` x threshold."""
    incident_gap_ns: int = 2 * NS_PER_SECOND
    """Episodes of any metric and stream closer than this form one incident."""

    def __post_init__(self) -> None:
        names = [metric for metric, _ in self.metrics]
        if sorted(names) != sorted(Metric) or len(set(names)) != len(names):
            raise ValueError("an episode policy needs exactly one entry per metric")
        if self.min_samples < 3:
            raise ValueError("min_samples must be at least 3")
        if self.merge_intervals < 1 or self.merge_min_ns < 0 or self.incident_gap_ns < 0:
            raise ValueError("merge and incident gaps must not be negative")
        if not 0.0 < self.release <= 1.0:
            raise ValueError("release must be above 0 and at most 1")

    def metric(self, metric: Metric) -> MetricPolicy:
        for name, policy in self.metrics:
            if name is metric:
                return policy
        raise KeyError(metric)

    def merge_gap(self, nominal_ns: int) -> int:
        return max(self.merge_min_ns, self.merge_intervals * nominal_ns)

    def with_metric(self, metric: Metric, policy: MetricPolicy) -> EpisodePolicy:
        return replace(self, metrics=tuple((name, policy if name is metric else old) for name, old in self.metrics))


DEFAULT_EPISODE_POLICY = EpisodePolicy(
    (
        (Metric.TX_TIMING, MetricPolicy(10, 5 * _MS, 0.1)),
        (Metric.RX_TIMING, MetricPolicy(10, 5 * _MS)),
        (Metric.DELTA_FWD, MetricPolicy(10, 1 * _MS)),
        (Metric.DELTA_REV, MetricPolicy(10, 1 * _MS)),
        (Metric.FUP_DELAY, MetricPolicy(10, 3 * _MS)),
        (Metric.DREQ_GAP, MetricPolicy(2.6, 0, 1.3)),
        (Metric.DRESP_TURNAROUND, MetricPolicy(10, 3 * _MS)),
        (Metric.PDELAY_TURNAROUND, MetricPolicy(10, 3 * _MS)),
        (Metric.PDELAY_RESPONDER, MetricPolicy(10, 1 * _MS)),
        (Metric.CORRECTION, MetricPolicy(10, 100 * _US)),
    )
)
