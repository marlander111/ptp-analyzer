"""Visibility checks: every injected event must be observable in its window and only there.

Checks are driven by the ground truth (event kinds, node identities, nominal rates), never by
generator internals, so they can be re-run on the committed corpus at any time.
"""

from __future__ import annotations

import math
import shutil
import subprocess
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .groundtruth import Event, GroundTruth
from .metrics import (
    Capture,
    Msg,
    Sample,
    WindowStats,
    announce_changes,
    delay_pairs,
    forward_delta,
    inter_arrival,
    interval_deviation,
    load_capture,
    response_time,
    reverse_delta,
    sequence_gaps,
    split_window,
)
from .ptp import MsgType

GUARD_NS = 1_000_000_000
UNPLANNED_RX_LIMIT_MS = 10.0
REQUIRED_TYPES: dict[str, set[MsgType]] = {
    "g8275.1": {MsgType.SYNC, MsgType.FOLLOW_UP, MsgType.ANNOUNCE, MsgType.DELAY_REQ, MsgType.DELAY_RESP},
    "g8275.2": {
        MsgType.SYNC,
        MsgType.FOLLOW_UP,
        MsgType.ANNOUNCE,
        MsgType.DELAY_REQ,
        MsgType.DELAY_RESP,
        MsgType.SIGNALING,
    },
    "default-e2e": {MsgType.SYNC, MsgType.FOLLOW_UP, MsgType.ANNOUNCE, MsgType.DELAY_REQ, MsgType.DELAY_RESP},
    "gptp": {
        MsgType.SYNC,
        MsgType.FOLLOW_UP,
        MsgType.ANNOUNCE,
        MsgType.PDELAY_REQ,
        MsgType.PDELAY_RESP,
        MsgType.PDELAY_RESP_FOLLOW_UP,
    },
}


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str


@dataclass
class ScenarioReport:
    scenario: str
    checks: list[CheckResult] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(check.passed for check in self.checks)

    def add(self, name: str, passed: bool, detail: str) -> None:
        self.checks.append(CheckResult(name, bool(passed), detail))


def _f(value: float, digits: int = 2) -> str:
    return "nan" if math.isnan(value) else f"{value:.{digits}f}"


class Verifier:
    def __init__(self, gt: GroundTruth, capture: Capture) -> None:
        self.gt = gt
        self.cap = capture
        self.report = ScenarioReport(gt.scenario)
        self.windows = [(e.start_ns, e.end_ns) for e in gt.events]

    # -- helpers ----------------------------------------------------------------------
    def port(self, node: str) -> str:
        port = self.gt.node(node).port_identity
        if port is None:
            raise KeyError(f"node {node} has no PTP port")
        return port

    def domain(self, node: str) -> int:
        domain = self.gt.node(node).domain
        return 0 if domain is None else domain

    def masters(self) -> list[str]:
        return [n.name for n in self.gt.nodes if n.role == "grandmaster"]

    def slaves(self) -> list[str]:
        return [n.name for n in self.gt.nodes if n.role == "slave"]

    def sync_msgs(self, node: str) -> list[Msg]:
        return self.cap.from_source(MsgType.SYNC, self.port(node), domain=self.domain(node))

    def dreq_msgs(self, node: str) -> list[Msg]:
        return self.cap.from_source(MsgType.DELAY_REQ, self.port(node), domain=self.domain(node))

    # -- baseline checks ----------------------------------------------------------------
    def baseline(self) -> None:
        gt, cap = self.gt, self.cap
        types = Counter(
            MsgType(m.ptp.message_type).name for m in cap.messages if m.ptp.message_type in MsgType._value2member_map_
        )
        required = {t.name for t in REQUIRED_TYPES[gt.profile]}
        missing = sorted(required - set(types))
        self.report.add(
            "decode.types",
            not missing,
            f"{len(cap.messages)} PTP / {cap.total_frames} frames; {dict(sorted(types.items()))}"
            + (f"; missing {missing}" if missing else ""),
        )
        transports = Counter(m.ptp.transport for m in cap.messages)
        domains = sorted({m.ptp.domain for m in cap.messages})
        self.report.add(
            "decode.transport",
            set(transports) == {gt.transport},
            f"transport {dict(transports)} (expected {gt.transport})",
        )
        self.report.add("decode.domains", set(domains) == set(gt.domains), f"domains {domains} (expected {gt.domains})")
        if gt.scenario == "udp_g8275_2":
            vlans = Counter(m.ptp.vlan_ids for m in cap.messages)
            self.report.add("decode.vlan", set(vlans) == {(100,)}, f"vlan tags {dict(vlans)}")
        # Informational: real kernels occasionally stamp a transmitted frame (sub-µs) before a
        # concurrently received one; such captures are kept on purpose (input for A11).
        self.report.add(
            "capture.monotonic",
            True,
            f"{cap.non_monotonic} non-monotonic timestamps (informational, real tx/rx stamping order)",
        )
        self._sync_rate()
        self._reception_outside_clean()
        self._gaps_outside()
        self._tshark()

    def _reception_outside_clean(self) -> None:
        """Ground truth must describe every disturbance: no Sync reception anomaly may occur
        outside the event windows (catches incidental host hiccups during generation)."""
        nominal = self.gt.nominal["sync_ms"]
        limit_ms = UNPLANNED_RX_LIMIT_MS
        for node in self.masters():
            samples = interval_deviation(self.sync_msgs(node), nominal)
            outside = [
                s for s in samples if all(s.t_ns < a - GUARD_NS or s.t_ns > b + GUARD_NS for a, b in self.windows)
            ]
            worst = max(outside, key=lambda s: s.value, default=None)
            value = worst.value if worst is not None else 0.0
            where = (
                f" at +{(worst.t_ns - self.cap.first_ns) / 1e9:.3f} s (frame {worst.frame_no})"
                if worst is not None
                else ""
            )
            self.report.add(
                f"unplanned.sync_rx.{node}",
                value <= limit_ms,
                f"{node} Sync rx |gap-nominal| max outside windows {_f(value, 3)} ms{where} ≤ {limit_ms} ms",
            )

    def _sync_rate(self) -> None:
        nominal = self.gt.nominal["sync_ms"]
        for node in self.masters():
            gaps = sorted(s.value for s in inter_arrival(self.sync_msgs(node)))
            if not gaps:
                self.report.add(f"rate.sync.{node}", False, "no Sync")
                continue
            median = gaps[len(gaps) // 2]
            self.report.add(
                f"rate.sync.{node}",
                abs(median - nominal) <= 0.1 * nominal,
                f"median Sync gap {_f(median, 3)} ms (nominal {nominal})",
            )

    def _gaps_outside(self) -> None:
        # Responses echo the requester's sequenceId, so their continuity is per requesting port.
        by_stream: dict[tuple[str, int, int, str | None], list[Msg]] = {}
        for msg in self.cap.messages:
            if msg.ptp.message_type in (MsgType.SIGNALING, MsgType.MANAGEMENT):
                continue
            key = (msg.ptp.source_port_identity, msg.ptp.domain, msg.ptp.message_type, msg.ptp.requesting_port_identity)
            by_stream.setdefault(key, []).append(msg)
        outside = 0
        inside = 0
        for msgs in by_stream.values():
            for gap in sequence_gaps(msgs):
                if any(s - GUARD_NS <= gap.t_ns <= e + GUARD_NS for s, e in self.windows):
                    inside += gap.missing
                else:
                    outside += gap.missing
        self.report.add(
            "sequence.outside_windows", outside == 0, f"{outside} missing outside event windows, {inside} inside"
        )

    def _tshark(self) -> None:
        tshark = shutil.which("tshark")
        if tshark is None:
            return
        # One output line per frame; PTP frames carry a messageType. The capture is fed on stdin:
        # on GitHub's Ubuntu runners tshark may not open files under the workspace (AppArmor).
        with self.cap.path.open("rb") as capture_file:
            result = subprocess.run(
                [tshark, "-n", "-r", "-", "-T", "fields", "-e", "ptp.v2.messagetype"],
                stdin=capture_file,
                capture_output=True,
                text=True,
                check=False,
            )
        count = sum(1 for line in result.stdout.splitlines() if line.strip())
        problem = f"; tshark exit {result.returncode}: {result.stderr.strip()[:200]}" if result.returncode else ""
        self.report.add(
            "crosscheck.tshark",
            count == len(self.cap.messages) and not result.returncode,
            f"tshark ptp frames {count}, lab parser {len(self.cap.messages)}{problem}",
        )

    # -- event checks -------------------------------------------------------------------
    def event(self, event: Event) -> None:
        handlers: dict[str, Callable[[Event], None]] = {
            "slave_freeze": self._dreq_tx_disturbed,
            "cpu_overload": self._dreq_tx_disturbed,
            "host_rx_stall": self._host_rx_stall,
            "forward_congestion": self._forward_congestion,
            "reverse_congestion": self._reverse_congestion,
            "clock_quality_change": self._clock_quality,
            "gm_appear": self._gm_appear,
            "gm_disappear": self._gm_disappear,
            "frame_removal_outage": self._frame_removal,
            "frame_removal_random": self._frame_removal,
        }
        handler = handlers.get(event.kind)
        if handler is None:
            self.report.add(f"{event.id}.{event.kind}", False, "no check for this event kind")
            return
        handler(event)

    def _reception_unaffected(self, event: Event, master: str, label: str) -> None:
        nominal = self.gt.nominal["sync_ms"]
        stats = split_window(
            interval_deviation(self.sync_msgs(master), nominal), [(event.start_ns, event.end_ns)], GUARD_NS
        )
        limit = max(3 * stats.outside_max, 1.0)
        self.report.add(
            f"{event.id}.{label}",
            stats.inside_max <= limit,
            f"{master} Sync rx |gap-nominal| max inside {_f(stats.inside_max, 3)} ms ≤ "
            f"{_f(limit, 3)} (outside max {_f(stats.outside_max, 3)})",
        )

    def _reception_minor(self, event: Event, master: str, tx_gap_max_ms: float) -> None:
        """Whole-host CPU load may also perturb receive timestamps a little; the transmit-side
        disturbance must dominate by an order of magnitude."""
        nominal = self.gt.nominal["sync_ms"]
        stats = split_window(
            interval_deviation(self.sync_msgs(master), nominal), [(event.start_ns, event.end_ns)], GUARD_NS
        )
        tx_excess = tx_gap_max_ms - 2 * self.gt.nominal["delay_req_ms"]
        self.report.add(
            f"{event.id}.rx_minor.{master}",
            stats.inside_max <= 0.1 * tx_excess,
            f"{master} Sync rx |gap-nominal| max inside {_f(stats.inside_max, 3)} ms (outside max "
            f"{_f(stats.outside_max, 3)}) ≤ 10% of Delay_Req excess over 2T ({_f(tx_excess, 1)} ms)",
        )

    def _dreq_tx_disturbed(self, event: Event) -> None:
        window = [(event.start_ns, event.end_ns)]
        nominal = self.gt.nominal["delay_req_ms"]
        stats = split_window(inter_arrival(self.dreq_msgs(event.node)), window, GUARD_NS)
        over_inside = sum(1 for v in stats.inside if v > 2 * nominal * 1.02)
        over_outside = sum(1 for v in stats.outside if v > 2 * nominal * 1.02)
        self.report.add(
            f"{event.id}.dreq_tx_gaps",
            over_inside > 0 and over_outside == 0 and stats.inside_max > stats.outside_max,
            f"{event.node} Delay_Req gaps > 2T ({_f(2 * nominal, 1)} ms): inside {over_inside}, outside "
            f"{over_outside}; max inside {_f(stats.inside_max, 1)} ms vs outside {_f(stats.outside_max, 1)} ms",
        )
        for master in self.masters():
            if event.kind == "cpu_overload":
                self._reception_minor(event, master, stats.inside_max)
            else:
                self._reception_unaffected(event, master, f"rx_ok.{master}")
        for other in self.slaves():
            if other == event.node:
                continue
            other_stats = split_window(inter_arrival(self.dreq_msgs(other)), window, GUARD_NS)
            limit = max(2 * nominal * 1.02, other_stats.outside_max * 1.05)
            self.report.add(
                f"{event.id}.unaffected.{other}",
                other_stats.inside_max <= limit,
                f"{other} Delay_Req max gap inside {_f(other_stats.inside_max, 1)} ms ≤ {_f(limit, 1)}",
            )

    def _host_rx_stall(self, event: Event) -> None:
        nominal = self.gt.nominal["sync_ms"]
        window = [(event.start_ns, event.end_ns)]
        for master in self.masters():
            stats = split_window(interval_deviation(self.sync_msgs(master), nominal), window, GUARD_NS)
            bunched = sum(1 for v in stats.inside if v > 1.0)
            self.report.add(
                f"{event.id}.rx_irregular.{master}",
                stats.inside_max >= 1.0 and stats.inside_max >= 5 * stats.outside_p99 and bunched > 0,
                f"{master} Sync rx |gap-nominal| max inside {_f(stats.inside_max, 3)} ms, outside p99 "
                f"{_f(stats.outside_p99, 3)} ms, {bunched} gaps off by > 1 ms inside",
            )
        stats = split_window(inter_arrival(self.dreq_msgs(event.node)), window, GUARD_NS)
        limit = 2 * self.gt.nominal["delay_req_ms"] * 1.02
        self.report.add(
            f"{event.id}.dreq_tx_ok",
            stats.inside_max <= limit,
            f"{event.node} Delay_Req max gap inside {_f(stats.inside_max, 1)} ms ≤ {_f(limit, 1)}",
        )

    def _residual(self, samples: list[Sample], window: list[tuple[int, int]]) -> WindowStats:
        base = split_window(samples, window, GUARD_NS).outside_median
        return split_window(samples, window, GUARD_NS, transform=base)

    def _forward_congestion(self, event: Event) -> None:
        window = [(event.start_ns, event.end_ns)]
        master = next(n.name for n in self.gt.nodes if n.port_identity == event.params["affected_master"])
        other = next(n.name for n in self.gt.nodes if n.port_identity == event.params["unaffected_master"])
        slave = self.slaves()[0]
        fwd = self._residual(forward_delta(self.cap, self.port(master), self.domain(master)), window)
        self.report.add(
            f"{event.id}.delta_fwd.{master}",
            fwd.inside_max >= 1000 and fwd.outside_p99 <= 200,
            f"Δ_fwd residual max inside {_f(fwd.inside_max, 0)} µs, outside p99 {_f(fwd.outside_p99, 0)} µs",
        )
        self._reception_unaffected(event, other, f"rx_ok.{other}")
        rev = self._residual(reverse_delta(delay_pairs(self.cap, self.port(slave), self.domain(slave))), window)
        limit = max(3 * rev.outside_max, 200.0)
        self.report.add(
            f"{event.id}.delta_rev_ok",
            rev.inside_max <= limit,
            f"Δ_rev residual max inside {_f(rev.inside_max, 0)} µs ≤ {_f(limit, 0)}",
        )

    def _reverse_congestion(self, event: Event) -> None:
        window = [(event.start_ns, event.end_ns)]
        master = next(n.name for n in self.gt.nodes if n.port_identity == event.params["affected_master"])
        slave = self.slaves()[0]
        pairs = delay_pairs(self.cap, self.port(slave), self.domain(slave))
        rev = self._residual(reverse_delta(pairs), window)
        self.report.add(
            f"{event.id}.delta_rev",
            rev.inside_max >= 1000 and rev.outside_p99 <= 200,
            f"Δ_rev residual max inside {_f(rev.inside_max, 0)} µs, outside p99 {_f(rev.outside_p99, 0)} µs",
        )
        resp = split_window(response_time(pairs), window, GUARD_NS)
        turnaround_ok = resp.inside_max >= 1.0 and resp.inside_max > 3 * resp.outside_p99
        self.report.add(
            f"{event.id}.dresp_turnaround",
            turnaround_ok,
            f"Delay_Resp turnaround max inside {_f(resp.inside_max, 3)} ms, outside p99 {_f(resp.outside_p99, 3)} ms",
        )
        fwd = self._residual(forward_delta(self.cap, self.port(master), self.domain(master)), window)
        limit = max(3 * fwd.outside_max, 200.0)
        self.report.add(
            f"{event.id}.delta_fwd_ok",
            fwd.inside_max <= limit,
            f"Δ_fwd residual max inside {_f(fwd.inside_max, 0)} µs ≤ {_f(limit, 0)}",
        )
        stats = split_window(inter_arrival(self.dreq_msgs(slave)), window, GUARD_NS)
        dlimit = 2 * self.gt.nominal["delay_req_ms"] * 1.02
        self.report.add(
            f"{event.id}.dreq_tx_ok",
            stats.inside_max <= dlimit,
            f"Delay_Req max gap inside {_f(stats.inside_max, 1)} ms ≤ {_f(dlimit, 1)}",
        )

    def _clock_quality(self, event: Event) -> None:
        timeline = announce_changes(self.cap, self.domain(event.node))
        expected_class = int(event.params["clock_class"])
        tolerance_ns = int(2 * self.gt.nominal["announce_ms"] * 1e6) + 500_000_000
        hits = [
            s
            for s in timeline
            if s.t_ns >= event.start_ns
            and s.clock_class == expected_class
            and s.time_traceable == event.params["time_traceable"]
        ]
        ok = bool(hits) and hits[0].t_ns - event.end_ns <= tolerance_ns
        before = [s for s in timeline if s.t_ns < event.start_ns]
        changed = bool(before) and before[-1].clock_class != expected_class
        delay = (hits[0].t_ns - event.start_ns) / 1e6 if hits else float("nan")
        self.report.add(
            f"{event.id}.announce_class_{expected_class}",
            ok and changed,
            f"first Announce with clockClass {expected_class}/timeTraceable "
            f"{event.params['time_traceable']} {_f(delay, 1)} ms after pmc (frame "
            f"{hits[0].frame_no if hits else '-'}); previous class "
            f"{before[-1].clock_class if before else '-'}",
        )
        if event is self.gt.events[-1]:
            classes = [s.clock_class for s in timeline]
            self.report.add(
                "announce.timeline",
                len(timeline) == len(self.gt.events) + 1,
                f"{len(timeline)} distinct announce states: {classes}",
            )

    def _gm_appear(self, event: Event) -> None:
        port = self.port(event.node)
        announces = self.cap.from_source(MsgType.ANNOUNCE, port)
        first = announces[0].capture_ns if announces else None
        ok = first is not None and event.start_ns <= first <= event.end_ns + 3_000_000_000
        after_ms = (first - event.start_ns) / 1e6 if first is not None else math.nan
        self.report.add(
            f"{event.id}.first_announce", ok, f"first {event.node} Announce {_f(after_ms, 1)} ms after ptp4l start"
        )
        slave = self.slaves()[0]
        answered_by = {
            r.ptp.source_port_identity
            for r in self.cap.of_type(MsgType.DELAY_RESP)
            if r.ptp.requesting_port_identity == self.port(slave) and r.capture_ns > event.end_ns
        }
        self.report.add(
            f"{event.id}.slave_follows",
            port in answered_by,
            f"Delay_Resp to {slave} after the event come from {sorted(answered_by)}",
        )

    def _gm_disappear(self, event: Event) -> None:
        port = self.port(event.node)
        last = max((m.capture_ns for m in self.cap.messages if m.ptp.source_port_identity == port), default=None)
        ok = last is not None and last <= event.end_ns + 200_000_000
        self.report.add(
            f"{event.id}.silent",
            ok,
            f"last {event.node} frame {_f((last - event.start_ns) / 1e6 if last else math.nan, 1)} ms relative to stop",
        )
        slave = self.slaves()[0]
        others = [n.name for n in self.gt.nodes if n.role == "grandmaster" and n.name != event.node]
        resumed = [
            r.capture_ns
            for r in self.cap.of_type(MsgType.DELAY_RESP)
            if r.ptp.requesting_port_identity == self.port(slave)
            and r.ptp.source_port_identity == self.port(others[0])
            and r.capture_ns > event.end_ns
        ]
        delay = (resumed[0] - event.end_ns) / 1e6 if resumed else math.nan
        self.report.add(
            f"{event.id}.slave_returns",
            bool(resumed) and delay < 5000,
            f"{slave} answered by {others[0]} again {_f(delay, 1)} ms after stop",
        )

    def _frame_removal(self, event: Event) -> None:
        port = self.port(event.node)
        expected = {int(k): v for k, v in event.params["removed_by_message_type"].items()}
        observed: dict[int, int] = {}
        for msg_type in (MsgType.SYNC, MsgType.FOLLOW_UP, MsgType.ANNOUNCE, MsgType.DELAY_RESP):
            msgs = self.cap.from_source(msg_type, port)
            missing = sum(g.missing for g in sequence_gaps(msgs) if event.start_ns <= g.t_ns <= event.end_ns + GUARD_NS)
            if missing:
                observed[int(msg_type)] = missing
        # Delay_Resp gaps show only Delay_Resp losses; Delay_Req of the slave stay in the capture.
        self.report.add(
            f"{event.id}.seq_gaps", observed == expected, f"sequence gaps by type {observed} vs removed {expected}"
        )
        if event.kind == "frame_removal_outage":
            present = [
                m
                for m in self.cap.messages
                if m.ptp.source_port_identity == port and event.start_ns <= m.capture_ns <= event.end_ns
            ]
            self.report.add(f"{event.id}.silence", not present, f"{len(present)} GM frames inside the outage")


def verify_scenario(gt_path: Path, *, write_back: bool = False) -> ScenarioReport:
    gt = GroundTruth.read(gt_path)
    capture = load_capture(gt_path.with_name(gt.pcap["file"]))
    verifier = Verifier(gt, capture)
    verifier.baseline()
    for event in gt.events:
        verifier.event(event)
    report = verifier.report
    if write_back:
        gt.verification = {
            "passed": report.passed,
            "checks": [{"name": c.name, "passed": c.passed, "detail": c.detail} for c in report.checks],
        }
        gt.write(gt_path)
    return report
