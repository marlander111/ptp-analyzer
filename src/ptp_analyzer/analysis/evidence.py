"""Building findings with bounded frame evidence, and the numeric helpers analyzers share."""

from __future__ import annotations

import math
from collections.abc import Sequence
from itertools import pairwise

from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.model.time import NS_PER_SECOND, TimestampNs

EVIDENCE_LIMIT = 20
"""Frame numbers kept per finding; ``data["frames_total"]`` holds the full count when more exist."""
SEQUENCE_MODULO = 0x10000
SEQUENCE_HALF = 0x8000


def make_finding(
    code: FindingCode,
    analyzer: str,
    message: str,
    *,
    frames: Sequence[int] = (),
    start: TimestampNs | None = None,
    end: TimestampNs | None = None,
    stream_id: str | None = None,
    **data: object,
) -> Finding:
    """A finding with ``code``'s severity and at most :data:`EVIDENCE_LIMIT` frame numbers."""
    if len(frames) > EVIDENCE_LIMIT:
        data["frames_total"] = len(frames)
    if start is not None and end is not None and end < start:
        start, end = end, start
    return Finding(code, code.severity, analyzer, stream_id, tuple(frames[:EVIDENCE_LIMIT]), start, end, message, data)


USABLE_LOG_MIN = -24
USABLE_LOG_MAX = 24
"""logMessageInterval values analysed as a rate (60 ns .. 194 days); others are treated as unspecified."""


def usable_log(log_interval: int | None) -> int | None:
    """``log_interval`` if it describes a plausible rate, else ``None`` (0x7F and absurd values)."""
    if log_interval is None or not USABLE_LOG_MIN <= log_interval <= USABLE_LOG_MAX:
        return None
    return log_interval


def interval_ns(log_interval: int) -> int:
    """2^log_interval seconds in nanoseconds, at least 1 ns."""
    return max(1, round(NS_PER_SECOND * 2.0**log_interval))


def sequence_step(previous: int, current: int) -> int:
    """Forward distance between two sequenceIds modulo 2^16 (1 = consecutive, 65535 → 0 included)."""
    return (current - previous) % SEQUENCE_MODULO


def percentile(sorted_values: Sequence[int], fraction: float) -> int:
    """Nearest-rank percentile of an ascending, non-empty sequence (``fraction`` in [0, 1])."""
    if not sorted_values:
        raise ValueError("percentile of an empty sequence")
    rank = max(1, min(len(sorted_values), math.ceil(fraction * len(sorted_values) - 1e-9)))
    return sorted_values[rank - 1]


def median(values: Sequence[int]) -> int:
    """Lower median of a non-empty sequence (no float rounding)."""
    if not values:
        raise ValueError("median of an empty sequence")
    ordered = sorted(values)
    return ordered[(len(ordered) - 1) // 2]


def median_step(times: Sequence[int]) -> int | None:
    """Median of the positive differences between consecutive times; ``None`` when there are none."""
    steps = [later - earlier for earlier, later in pairwise(times) if later > earlier]
    return median(steps) if steps else None


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def messages(count: int, label: str) -> str:
    """``3 Delay_Req``: message type names are proper nouns and take no plural ending."""
    return f"{count} {label}"
