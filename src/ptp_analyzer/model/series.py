"""Metric series and point events: what analyzers hand to episode detection (design §7.5-7.6).

A series is one numeric metric of one stream or session over time (one sample per message). A point event is
one occurrence of a problem that a protocol check reports (a sequence gap, a missing response); it has no
baseline and always counts as an anomaly.
"""

from __future__ import annotations

from array import array
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from itertools import pairwise

from ptp_analyzer.model.findings import Severity
from ptp_analyzer.model.time import TimestampNs


class Level(StrEnum):
    """Analysis level (design §2): PTP timestamps, message relations, PTP vs capture times."""

    L1 = "L1"
    L2 = "L2"
    L3 = "L3"


class Side(StrEnum):
    """Which deviations from the baseline are anomalies."""

    UPPER = "upper"
    """Only values above the baseline (delays, gaps)."""
    BOTH = "both"
    """Values on either side (timing residuals)."""


@dataclass(frozen=True, slots=True)
class MetricInfo:
    level: Level
    side: Side
    title: str


class Metric(StrEnum):
    """Episode metrics. Values are part of the report API (CLI output, later JSON); never rename one."""

    TX_TIMING = "tx_timing"
    RX_TIMING = "rx_timing"
    DELTA_FWD = "delta_fwd"
    DELTA_REV = "delta_rev"
    FUP_DELAY = "fup_delay"
    DREQ_GAP = "dreq_gap"
    DRESP_TURNAROUND = "dresp_turnaround"
    PDELAY_TURNAROUND = "pdelay_turnaround"
    PDELAY_RESPONDER = "pdelay_responder"
    CORRECTION = "correction"

    @property
    def info(self) -> MetricInfo:
        return _METRICS[self]


_METRICS: dict[Metric, MetricInfo] = {
    Metric.TX_TIMING: MetricInfo(Level.L1, Side.UPPER, "transmit interval beyond nominal (PTP timestamps)"),
    Metric.RX_TIMING: MetricInfo(Level.L3, Side.UPPER, "reception interval beyond nominal (capture times)"),
    Metric.DELTA_FWD: MetricInfo(Level.L3, Side.BOTH, "forward delay variation (capture - t1, detrended)"),
    Metric.DELTA_REV: MetricInfo(Level.L3, Side.BOTH, "reverse delay variation (t4 - capture, detrended)"),
    Metric.FUP_DELAY: MetricInfo(Level.L2, Side.UPPER, "Follow_Up delay after Sync"),
    Metric.DREQ_GAP: MetricInfo(Level.L2, Side.UPPER, "gap between Delay_Req transmissions"),
    Metric.DRESP_TURNAROUND: MetricInfo(Level.L2, Side.UPPER, "Delay_Resp response time"),
    Metric.PDELAY_TURNAROUND: MetricInfo(Level.L2, Side.UPPER, "Pdelay_Resp response time"),
    Metric.PDELAY_RESPONDER: MetricInfo(Level.L2, Side.UPPER, "Pdelay responder turnaround (t3 - t2)"),
    Metric.CORRECTION: MetricInfo(Level.L1, Side.BOTH, "correctionField"),
}


@dataclass(frozen=True, slots=True)
class Subject:
    """What a series or event describes: a stream (``stream_id``) of a port session in one domain.

    ``label`` is a short human-readable name used in reports; ``port`` is the session's port identity text.
    """

    label: str
    stream_id: str | None
    domain: int | None
    port: str | None


@dataclass(frozen=True, slots=True)
class MetricSeries:
    """One sample per message in capture order; ``nominal_ns`` is the stream's message interval."""

    metric: Metric
    subject: Subject
    nominal_ns: int
    time_ns: array[int]
    value: array[int]
    frame_no: array[int]

    def __post_init__(self) -> None:
        if not len(self.time_ns) == len(self.value) == len(self.frame_no):
            raise ValueError("series columns must have equal length")
        if self.nominal_ns <= 0:
            raise ValueError("nominal interval must be positive")

    @property
    def count(self) -> int:
        return len(self.value)

    @classmethod
    def build(
        cls,
        metric: Metric,
        subject: Subject,
        nominal_ns: int,
        *,
        times: Iterable[TimestampNs],
        values: Iterable[int],
        frames: Iterable[int],
    ) -> MetricSeries:
        """From parallel columns; reordered by time (stable) only when they are not in time order already."""
        time_ns, value, frame_no = array("q", times), array("q", values), array("Q", frames)
        if any(later < earlier for earlier, later in pairwise(time_ns)):
            order = sorted(range(len(time_ns)), key=time_ns.__getitem__)
            time_ns = array("q", (time_ns[i] for i in order))
            value = array("q", (value[i] for i in order))
            frame_no = array("Q", (frame_no[i] for i in order))
        return cls(metric, subject, nominal_ns, time_ns, value, frame_no)


@dataclass(frozen=True, slots=True)
class PointEvent:
    """One occurrence behind a protocol-check finding (``code``), with the finding code's severity.

    ``time_ns``/``frame_no`` mark where the capture shows it (the message after a gap, the moment of a change);
    ``start_ns`` is set when the condition began earlier (the last message before a gap, the start of a
    holdover period). ``value`` carries the size where one exists (lost messages, pause length in ns), else 1.
    """

    code: str
    severity: Severity
    subject: Subject
    time_ns: TimestampNs
    frame_no: int
    nominal_ns: int
    value: int = 1
    start_ns: TimestampNs | None = None
    lasting: bool = False
    """A condition that held for a period (e.g. grandmaster in holdover), not a single occurrence."""

    def __post_init__(self) -> None:
        if self.start_ns is not None and self.start_ns > self.time_ns:
            raise ValueError("event starts after it is observed")

    @property
    def begin_ns(self) -> TimestampNs:
        return self.time_ns if self.start_ns is None else self.start_ns
