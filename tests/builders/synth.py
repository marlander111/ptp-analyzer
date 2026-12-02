"""Deterministic synthesis of PTP traffic as seen at a capture point (default: on the slave).

Produces capture records plus a manifest of what each frame contains, so tests can compare
any decoder against the intended values. Perturbation hooks inject delays, losses and
announce changes at chosen times.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum

from tests.builders import net, ptp
from tests.builders.capture_files import Record

NS_PER_SECOND = 1_000_000_000


class Transport(StrEnum):
    L2 = "L2"
    UDPV4 = "UDPv4"
    UDPV6 = "UDPv6"


@dataclass(frozen=True, slots=True)
class Endpoint:
    mac: str
    ipv4: str | None = None
    ipv6: str | None = None
    port_number: int = 1

    @property
    def port(self) -> ptp.PortIdentity:
        return ptp.PortIdentity.from_mac(self.mac, self.port_number)


@dataclass(frozen=True, slots=True)
class ExpectedFrame:
    """What a frame should decode to (None entries in a manifest are non-PTP frames)."""

    message_type: int
    domain: int
    sequence_id: int
    source: str
    correction_scaled: int = 0


@dataclass(frozen=True, slots=True)
class MasterSpec:
    endpoint: Endpoint
    domain: int = 24
    log_sync: int = -4
    log_announce: int = -3
    log_min_delay_req: int = -4
    two_step: bool = True
    announce: ptp.AnnounceFields | None = None
    announce_flags: int = ptp.Flag.PTP_TIMESCALE | ptp.Flag.TIME_TRACEABLE | ptp.Flag.FREQUENCY_TRACEABLE
    major_sdo_id: int = 0
    sequence_start: int = 0
    unicast_to: Endpoint | None = None
    correction_ns: float = 0.0
    start_offset_ns: int = 0
    stop_ns: int | None = None


@dataclass(frozen=True, slots=True)
class SlaveSpec:
    endpoint: Endpoint
    master: Endpoint
    domain: int = 24
    log_min_delay_req: int = -4
    randomized: bool = True
    sequence_start: int = 0
    respond: bool = True
    major_sdo_id: int = 0
    unicast: bool = False


@dataclass(frozen=True, slots=True)
class PeerSpec:
    """Peer delay between two ports; the capture point is ``local`` (requests from both sides)."""

    local: Endpoint
    remote: Endpoint
    log_pdelay: int = 0
    major_sdo_id: int = 1
    domain: int = 0


RxDelay = Callable[[int, int], int]
"""(capture time without perturbation, message type) -> extra receive delay in ns."""
Drop = Callable[[int, int, int], bool]
"""(time, message type, sequence id) -> True to drop the frame."""
AnnounceOverride = Callable[[int, ptp.AnnounceFields], ptp.AnnounceFields]


def _no_delay(_: int, __: int) -> int:
    return 0


def _no_drop(_: int, __: int, ___: int) -> bool:
    return False


def _no_override(_: int, fields: ptp.AnnounceFields) -> ptp.AnnounceFields:
    return fields


@dataclass
class Scenario:
    start_ns: int
    duration_ns: int
    transport: Transport = Transport.L2
    vlans: Sequence[net.Vlan] = ()
    pad: bool = True
    seed: int = 1
    path_delay_ns: int = 12_000
    turnaround_ns: int = 150_000
    follow_up_delay_ns: int = 40_000
    masters: list[MasterSpec] = field(default_factory=list)
    slaves: list[SlaveSpec] = field(default_factory=list)
    peers: list[PeerSpec] = field(default_factory=list)
    rx_delay: RxDelay = _no_delay
    drop: Drop = _no_drop
    announce_override: AnnounceOverride = _no_override


@dataclass(frozen=True, slots=True)
class Synthesized:
    records: tuple[Record, ...]
    manifest: tuple[ExpectedFrame | None, ...]


@dataclass(frozen=True, slots=True)
class _Pending:
    ts_ns: int
    order: int
    frame: bytes
    expected: ExpectedFrame | None


class _Builder:
    def __init__(self, scenario: Scenario) -> None:
        self.s = scenario
        self.rng = random.Random(scenario.seed)
        self.pending: list[_Pending] = []

    # -- framing ------------------------------------------------------------------------
    def frame(self, src: Endpoint, dst: Endpoint | None, payload: bytes, *, event: bool, pdelay: bool = False) -> bytes:
        s = self.s
        port = net.PTP_EVENT_PORT if event else net.PTP_GENERAL_PORT
        if s.transport is Transport.L2:
            dst_mac = dst.mac if dst is not None else (net.MAC_PTP_PDELAY if pdelay else net.MAC_PTP_PRIMARY)
            return net.ethernet(dst_mac, src.mac, net.ETHERTYPE_PTP, payload, vlans=s.vlans, pad=s.pad)
        if s.transport is Transport.UDPV4:
            if src.ipv4 is None:
                raise ValueError("endpoint without IPv4 address")
            group = net.IPV4_PTP_PDELAY if pdelay else net.IPV4_PTP_PRIMARY
            dst_ip = dst.ipv4 if dst is not None and dst.ipv4 else group
            dst_mac = dst.mac if dst is not None else net.ipv4_multicast_mac(group)
            packet = net.ipv4_udp(src.ipv4, dst_ip, port, port, payload)
            return net.ethernet(dst_mac, src.mac, net.ETHERTYPE_IPV4, packet, vlans=s.vlans, pad=s.pad)
        if src.ipv6 is None:
            raise ValueError("endpoint without IPv6 address")
        group6 = net.IPV6_PTP_PDELAY if pdelay else net.IPV6_PTP_PRIMARY
        dst_ip6 = dst.ipv6 if dst is not None and dst.ipv6 else group6
        dst_mac = dst.mac if dst is not None else net.ipv6_multicast_mac(group6)
        packet6 = net.ipv6_udp(src.ipv6, dst_ip6, port, port, payload)
        return net.ethernet(dst_mac, src.mac, net.ETHERTYPE_IPV6, packet6, vlans=s.vlans, pad=s.pad)

    def emit(
        self,
        ts_ns: int,
        src: Endpoint,
        dst: Endpoint | None,
        header: ptp.Header,
        body: bytes,
        *,
        received: bool,
        pdelay: bool = False,
    ) -> None:
        msg_type = int(header.message_type)
        if self.s.drop(ts_ns, msg_type, header.sequence_id & 0xFFFF):
            return
        if received:
            ts_ns += self.s.rx_delay(ts_ns, msg_type)
        payload = ptp.encode(header, body)
        frame = self.frame(src, dst, payload, event=msg_type in ptp.EVENT_MESSAGES, pdelay=pdelay)
        expected = ExpectedFrame(
            msg_type, header.domain, header.sequence_id & 0xFFFF, header.source.text(), header.correction_scaled
        )
        self.pending.append(_Pending(ts_ns, len(self.pending), frame, expected))

    def end_ns(self) -> int:
        return self.s.start_ns + self.s.duration_ns

    # -- traffic --------------------------------------------------------------------------
    def master(self, spec: MasterSpec) -> None:
        s = self.s
        src = spec.endpoint
        dst = spec.unicast_to
        unicast_flag = ptp.Flag.UNICAST if dst is not None else 0
        announce = spec.announce or ptp.AnnounceFields(grandmaster_identity=src.port.clock_identity)
        stop = min(self.end_ns(), spec.stop_ns) if spec.stop_ns is not None else self.end_ns()
        sync_period = int(NS_PER_SECOND * 2.0**spec.log_sync)
        seq = spec.sequence_start
        t1 = s.start_ns + spec.start_offset_ns
        correction = ptp.correction_scaled(spec.correction_ns)
        while t1 < stop:
            arrival = t1 + s.path_delay_ns
            flags = unicast_flag | (ptp.Flag.TWO_STEP if spec.two_step else 0)
            header = ptp.Header(
                ptp.MessageType.SYNC, src.port, seq, spec.domain, flags, correction, spec.log_sync, spec.major_sdo_id
            )
            self.emit(arrival, src, dst, header, ptp.sync_body(0 if spec.two_step else t1), received=True)
            if spec.two_step:
                fup = replace(header, message_type=ptp.MessageType.FOLLOW_UP, flags=unicast_flag, correction_scaled=0)
                self.emit(arrival + s.follow_up_delay_ns, src, dst, fup, ptp.follow_up_body(t1), received=True)
            seq += 1
            t1 += sync_period
        announce_period = int(NS_PER_SECOND * 2.0**spec.log_announce)
        seq = spec.sequence_start
        t = s.start_ns + spec.start_offset_ns + sync_period // 2
        while t < stop:
            fields = s.announce_override(t, announce)
            header = ptp.Header(
                ptp.MessageType.ANNOUNCE,
                src.port,
                seq,
                spec.domain,
                spec.announce_flags | unicast_flag,
                0,
                spec.log_announce,
                spec.major_sdo_id,
            )
            self.emit(t + s.path_delay_ns, src, dst, header, ptp.announce_body(fields), received=True)
            seq += 1
            t += announce_period

    def slave(self, spec: SlaveSpec) -> None:
        s = self.s
        period = int(NS_PER_SECOND * 2.0**spec.log_min_delay_req)
        seq = spec.sequence_start
        t3 = s.start_ns + self.rng.randint(1, period)
        req_dst = spec.master if spec.unicast else None
        resp_dst = spec.endpoint if spec.unicast else None
        unicast_flag = ptp.Flag.UNICAST if spec.unicast else 0
        while t3 < self.end_ns():
            req = ptp.Header(
                ptp.MessageType.DELAY_REQ,
                spec.endpoint.port,
                seq,
                spec.domain,
                unicast_flag,
                0,
                ptp.LOG_INTERVAL_UNSPECIFIED,
                spec.major_sdo_id,
            )
            self.emit(t3, spec.endpoint, req_dst, req, ptp.delay_req_body(0), received=False)
            if spec.respond:
                t4 = t3 + s.path_delay_ns
                resp = ptp.Header(
                    ptp.MessageType.DELAY_RESP,
                    spec.master.port,
                    seq,
                    spec.domain,
                    unicast_flag,
                    0,
                    spec.log_min_delay_req,
                    spec.major_sdo_id,
                )
                body = ptp.delay_resp_body(t4, spec.endpoint.port)
                self.emit(t4 + s.turnaround_ns + s.path_delay_ns, spec.master, resp_dst, resp, body, received=True)
            seq += 1
            t3 += self.rng.randint(1, 2 * period) if spec.randomized else period

    def peer(self, spec: PeerSpec) -> None:
        s = self.s
        period = int(NS_PER_SECOND * 2.0**spec.log_pdelay)
        for requester, responder, offset in ((spec.local, spec.remote, 0), (spec.remote, spec.local, period // 3)):
            local_side = requester is spec.local
            seq = 0
            t1 = s.start_ns + offset
            while t1 < self.end_ns():
                req = ptp.Header(
                    ptp.MessageType.PDELAY_REQ,
                    requester.port,
                    seq,
                    spec.domain,
                    0,
                    0,
                    spec.log_pdelay,
                    spec.major_sdo_id,
                )
                t2 = t1 + s.path_delay_ns
                t3 = t2 + s.turnaround_ns
                t4 = t3 + s.path_delay_ns
                self.emit(
                    t1 if local_side else t2,
                    requester,
                    None,
                    req,
                    ptp.pdelay_req_body(),
                    received=not local_side,
                    pdelay=True,
                )
                resp = ptp.Header(
                    ptp.MessageType.PDELAY_RESP,
                    responder.port,
                    seq,
                    spec.domain,
                    ptp.Flag.TWO_STEP,
                    0,
                    ptp.LOG_INTERVAL_UNSPECIFIED,
                    spec.major_sdo_id,
                )
                rfup = replace(resp, message_type=ptp.MessageType.PDELAY_RESP_FOLLOW_UP, flags=0)
                resp_time = t4 if local_side else t3
                self.emit(
                    resp_time,
                    responder,
                    None,
                    resp,
                    ptp.pdelay_resp_body(t2, requester.port),
                    received=local_side,
                    pdelay=True,
                )
                self.emit(
                    resp_time + s.follow_up_delay_ns,
                    responder,
                    None,
                    rfup,
                    ptp.pdelay_resp_follow_up_body(t3, requester.port),
                    received=local_side,
                    pdelay=True,
                )
                seq += 1
                t1 += period

    def build(self) -> Synthesized:
        for master in self.s.masters:
            self.master(master)
        for slave in self.s.slaves:
            self.slave(slave)
        for peer in self.s.peers:
            self.peer(peer)
        ordered = sorted(self.pending, key=lambda p: (p.ts_ns, p.order))
        return Synthesized(
            records=tuple(Record(p.ts_ns, p.frame) for p in ordered),
            manifest=tuple(p.expected for p in ordered),
        )


def synthesize(scenario: Scenario) -> Synthesized:
    return _Builder(scenario).build()


def queue_delay(start_ns: int, end_ns: int, peak_ns: int) -> RxDelay:
    """Triangular congestion: delay ramps 0 → ``peak_ns`` → 0 across [start, end] (event messages only)."""
    middle = (start_ns + end_ns) // 2

    def delay(t: int, message_type: int) -> int:
        if not start_ns <= t <= end_ns:
            return 0
        if message_type not in ptp.EVENT_MESSAGES and message_type != ptp.MessageType.FOLLOW_UP:
            return 0
        span = middle - start_ns if t <= middle else end_ns - middle
        distance = t - start_ns if t <= middle else end_ns - t
        return peak_ns * distance // max(span, 1)

    return delay
