"""Per-capture metric series used to verify that injected faults are visible.

All times are integer nanoseconds (capture clock = CLOCK_REALTIME shared by the lab).
"""

from __future__ import annotations

import itertools
import statistics
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .pcap import LINKTYPE_ETHERNET, read_pcap
from .ptp import MsgType, PtpFrame, parse_frame


@dataclass(frozen=True, slots=True)
class Msg:
    frame_no: int
    capture_ns: int
    ptp: PtpFrame


@dataclass(frozen=True, slots=True)
class Sample:
    t_ns: int
    value: float
    frame_no: int


@dataclass
class Capture:
    path: Path
    total_frames: int
    messages: list[Msg]
    non_ptp_frames: int
    first_ns: int
    last_ns: int
    non_monotonic: int

    def of_type(self, msg_type: MsgType, *, domain: int | None = None) -> list[Msg]:
        return [
            m for m in self.messages if m.ptp.message_type == msg_type and (domain is None or m.ptp.domain == domain)
        ]

    def sources(self, msg_type: MsgType, *, domain: int | None = None) -> list[str]:
        return sorted({m.ptp.source_port_identity for m in self.of_type(msg_type, domain=domain)})

    def from_source(self, msg_type: MsgType, spi: str, *, domain: int | None = None) -> list[Msg]:
        return [m for m in self.of_type(msg_type, domain=domain) if m.ptp.source_port_identity == spi]


def load_capture(path: Path) -> Capture:
    pcap = read_pcap(path)
    if pcap.linktype != LINKTYPE_ETHERNET:
        raise ValueError(f"lab verifier supports Ethernet pcaps only (linktype {pcap.linktype})")
    messages: list[Msg] = []
    non_ptp = 0
    non_monotonic = 0
    previous = None
    for index, packet in enumerate(pcap.packets, start=1):
        if previous is not None and packet.ts_ns < previous:
            non_monotonic += 1
        previous = packet.ts_ns
        parsed = parse_frame(packet.data)
        if parsed is None:
            non_ptp += 1
            continue
        messages.append(Msg(frame_no=index, capture_ns=packet.ts_ns, ptp=parsed))
    times = [p.ts_ns for p in pcap.packets]
    return Capture(
        path=path,
        total_frames=len(pcap.packets),
        messages=messages,
        non_ptp_frames=non_ptp,
        first_ns=min(times) if times else 0,
        last_ns=max(times) if times else 0,
        non_monotonic=non_monotonic,
    )


# -- series ----------------------------------------------------------------------------
def inter_arrival(msgs: list[Msg]) -> list[Sample]:
    """Capture-time gaps between consecutive messages (value in ms, at the later message)."""
    return [Sample(b.capture_ns, (b.capture_ns - a.capture_ns) / 1e6, b.frame_no) for a, b in itertools.pairwise(msgs)]


def interval_deviation(msgs: list[Msg], nominal_ms: float) -> list[Sample]:
    """|capture gap - nominal| in ms."""
    return [Sample(s.t_ns, abs(s.value - nominal_ms), s.frame_no) for s in inter_arrival(msgs)]


def forward_delta(capture: Capture, master_spi: str, domain: int) -> list[Sample]:
    """Δ_fwd = capture(Sync) - (t1 + corrections) in µs; t1 from Follow_Up when two-step."""
    fups = {m.ptp.sequence_id: m for m in capture.from_source(MsgType.FOLLOW_UP, master_spi, domain=domain)}
    out: list[Sample] = []
    for sync in capture.from_source(MsgType.SYNC, master_spi, domain=domain):
        if sync.ptp.two_step:
            fup = fups.get(sync.ptp.sequence_id)
            if fup is None or fup.ptp.timestamp_ns is None:
                continue
            t1 = fup.ptp.timestamp_ns + (fup.ptp.correction_scaled + sync.ptp.correction_scaled) / 65536
        else:
            if sync.ptp.timestamp_ns is None:
                continue
            t1 = sync.ptp.timestamp_ns + sync.ptp.correction_scaled / 65536
        out.append(Sample(sync.capture_ns, (sync.capture_ns - t1) / 1e3, sync.frame_no))
    return out


@dataclass(frozen=True, slots=True)
class DelayPair:
    req: Msg
    resp: Msg | None


def delay_pairs(capture: Capture, slave_spi: str, domain: int) -> list[DelayPair]:
    responses: dict[int, Msg] = {}
    for resp in capture.of_type(MsgType.DELAY_RESP, domain=domain):
        if resp.ptp.requesting_port_identity == slave_spi:
            responses.setdefault(resp.ptp.sequence_id, resp)
    return [
        DelayPair(req, responses.get(req.ptp.sequence_id))
        for req in capture.from_source(MsgType.DELAY_REQ, slave_spi, domain=domain)
    ]


def reverse_delta(pairs: Iterable[DelayPair]) -> list[Sample]:
    """Δ_rev = t4 - capture(Delay_Req) in µs."""
    out = []
    for pair in pairs:
        if pair.resp is None or pair.resp.ptp.timestamp_ns is None:
            continue
        t4 = pair.resp.ptp.timestamp_ns - pair.resp.ptp.correction_scaled / 65536
        out.append(Sample(pair.req.capture_ns, (t4 - pair.req.capture_ns) / 1e3, pair.req.frame_no))
    return out


def response_time(pairs: Iterable[DelayPair]) -> list[Sample]:
    """capture(Delay_Resp) - capture(Delay_Req) in ms."""
    return [
        Sample(p.req.capture_ns, (p.resp.capture_ns - p.req.capture_ns) / 1e6, p.req.frame_no)
        for p in pairs
        if p.resp is not None
    ]


@dataclass(frozen=True, slots=True)
class AnnounceState:
    t_ns: int
    frame_no: int
    grandmaster: str
    clock_class: int
    time_traceable: bool
    frequency_traceable: bool
    priority2: int


def announce_changes(capture: Capture, domain: int) -> list[AnnounceState]:
    """Run-length announce timeline per domain (first message and every change)."""
    out: list[AnnounceState] = []
    last: tuple[str, int, bool, bool, int] | None = None
    for msg in capture.of_type(MsgType.ANNOUNCE, domain=domain):
        body = msg.ptp.announce
        if body is None:
            continue
        key = (
            body.grandmaster_identity,
            body.clock_class,
            msg.ptp.time_traceable,
            msg.ptp.frequency_traceable,
            body.priority2,
        )
        if key != last:
            out.append(AnnounceState(msg.capture_ns, msg.frame_no, *key))
            last = key
    return out


@dataclass(frozen=True, slots=True)
class SeqGap:
    t_ns: int
    frame_no: int
    missing: int


def sequence_gaps(msgs: list[Msg]) -> list[SeqGap]:
    gaps = []
    for a, b in itertools.pairwise(msgs):
        step = (b.ptp.sequence_id - a.ptp.sequence_id) & 0xFFFF
        if step > 1:
            gaps.append(SeqGap(b.capture_ns, b.frame_no, step - 1))
    return gaps


# -- window statistics -----------------------------------------------------------------
@dataclass
class WindowStats:
    inside: list[float] = field(default_factory=list)
    outside: list[float] = field(default_factory=list)

    @staticmethod
    def _q(values: list[float], q: float) -> float:
        if not values:
            return float("nan")
        ordered = sorted(values)
        return ordered[min(len(ordered) - 1, int(q * (len(ordered) - 1) + 0.5))]

    @property
    def inside_max(self) -> float:
        return max(self.inside) if self.inside else float("nan")

    @property
    def outside_max(self) -> float:
        return max(self.outside) if self.outside else float("nan")

    @property
    def outside_p99(self) -> float:
        return self._q(self.outside, 0.99)

    @property
    def outside_median(self) -> float:
        return statistics.median(self.outside) if self.outside else float("nan")


def split_window(
    samples: Iterable[Sample], windows: list[tuple[int, int]], guard_ns: int, *, transform: float | None = None
) -> WindowStats:
    """Split samples into inside any window / clearly outside all windows (guard excluded)."""
    stats = WindowStats()
    for sample in samples:
        value = sample.value if transform is None else abs(sample.value - transform)
        if any(start <= sample.t_ns <= end for start, end in windows):
            stats.inside.append(value)
        elif all(sample.t_ns < start - guard_ns or sample.t_ns > end + guard_ns for start, end in windows):
            stats.outside.append(value)
    return stats


def baseline_median(samples: Iterable[Sample], windows: list[tuple[int, int]], guard_ns: int) -> float:
    return split_window(samples, windows, guard_ns).outside_median
