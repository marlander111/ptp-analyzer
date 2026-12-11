"""Hand-made PTP exchanges for analyzer tests: a G.8275.1-style master and slave, and peer delay pairs.

Every function returns capture records of a healthy exchange; its keyword arguments inject exactly one fault,
so a test states the fault it expects and nothing else changes.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass

from tests.builders import net, ptp
from tests.builders.capture_files import Record

T0 = 1_796_000_000 * ptp.NS_PER_SECOND
SYNC_INTERVAL = 62_500_000
"""2^-4 s: G.8275.1 Sync and Delay_Req."""
ANNOUNCE_INTERVAL = 125_000_000
"""2^-3 s: G.8275.1 Announce."""
PDELAY_INTERVAL = ptp.NS_PER_SECOND
FOLLOW_UP_DELAY = 20_000
RESPONSE_DELAY = 200_000

GM_MAC = "00:1b:19:00:00:01"
GM2_MAC = "00:1b:19:00:00:02"
SLAVE_MAC = "02:00:00:00:00:11"
SLAVE2_MAC = "02:00:00:00:00:12"
GM = ptp.PortIdentity.from_mac(GM_MAC)
GM2 = ptp.PortIdentity.from_mac(GM2_MAC)
SLAVE = ptp.PortIdentity.from_mac(SLAVE_MAC)
SLAVE2 = ptp.PortIdentity.from_mac(SLAVE2_MAC)
PEER_A_MAC, PEER_B_MAC, PEER_C_MAC = "00:1b:19:00:00:0a", "00:1b:19:00:00:0b", "00:1b:19:00:00:0c"
PEER_A = ptp.PortIdentity.from_mac(PEER_A_MAC)
PEER_B = ptp.PortIdentity.from_mac(PEER_B_MAC)
PEER_C = ptp.PortIdentity.from_mac(PEER_C_MAC)

TRACEABLE = (
    ptp.Flag.TIME_TRACEABLE | ptp.Flag.FREQUENCY_TRACEABLE | ptp.Flag.PTP_TIMESCALE | ptp.Flag.CURRENT_UTC_OFFSET_VALID
)
TELECOM_DOMAIN = 24


@dataclass(frozen=True, slots=True)
class Responder:
    """A port answering a request after ``delay_ns``."""

    port: ptp.PortIdentity
    mac: str
    delay_ns: int = RESPONSE_DELAY


DEFAULT_RESPONDER = Responder(GM, GM_MAC)


def frame(
    ts_ns: int,
    message_type: ptp.MessageType,
    source: ptp.PortIdentity,
    sequence_id: int,
    body: bytes,
    *,
    mac: str = GM_MAC,
    destination: str = net.MAC_PTP_PRIMARY,
    flags: int = 0,
    log_interval: int = -4,
    domain: int = TELECOM_DOMAIN,
    correction_scaled: int = 0,
    vlans: Sequence[net.Vlan] = (),
) -> Record:
    """One PTP message over Ethernet."""
    header = ptp.Header(message_type, source, sequence_id % 0x10000, domain, flags, correction_scaled, log_interval)
    payload = ptp.encode(header, body)
    return Record(ts_ns, net.ethernet(destination, mac, net.ETHERTYPE_PTP, payload, vlans=vlans))


def master(
    count: int,
    *,
    sequence: Callable[[int], int] = lambda index: index,
    sync_flags: Callable[[int], int] = lambda _index: ptp.Flag.TWO_STEP,
    skip_follow_up: Collection[int] = (),
    late_follow_up: Collection[int] = (),
    origin: Callable[[int, int], int] = lambda _index, sent: sent,
    clock_class: Callable[[int], int] = lambda _index: 6,
    source_mac: Callable[[int], str] = lambda _index: GM_MAC,
    vlans: Callable[[int], Sequence[net.Vlan]] = lambda _index: (),
    skip: Collection[int] = (),
    drop_sync: Collection[int] = (),
    delay: Callable[[int], int] = lambda _index: 0,
    announce_log: int = -3,
    sync_log: int = -4,
    sync_correction: Callable[[int], int] = lambda _index: 0,
    follow_up_correction: Callable[[int], int] = lambda _index: 0,
) -> list[Record]:
    """Two-step G.8275.1 master: Sync + Follow_Up every 62.5 ms, Announce every other Sync.

    ``origin(index, sent_ns)`` gives t1 for the Follow_Up (one-step Sync without Follow_Up carry it themselves);
    ``skip`` drops whole Sync slots (an outage); ``drop_sync`` loses only the Sync; ``delay(index)`` postpones
    reception of that slot (queueing) while t1 stays on time; the corrections are correctionField values
    (ns x 2^16).
    """
    records = []
    for index in range(count):
        if index in skip:
            continue
        sent = T0 + index * SYNC_INTERVAL
        received = sent + delay(index)
        sequence_id = sequence(index)
        mac, tags = source_mac(index), vlans(index)
        if index not in drop_sync:
            records.append(
                frame(
                    received,
                    ptp.MessageType.SYNC,
                    GM,
                    sequence_id,
                    ptp.sync_body(0 if sync_flags(index) & ptp.Flag.TWO_STEP else origin(index, sent)),
                    mac=mac,
                    flags=sync_flags(index),
                    log_interval=sync_log,
                    vlans=tags,
                    correction_scaled=sync_correction(index),
                )
            )
        if index not in skip_follow_up:
            follow_delay = SYNC_INTERVAL + 5_000_000 if index in late_follow_up else FOLLOW_UP_DELAY
            records.append(
                frame(
                    received + follow_delay,
                    ptp.MessageType.FOLLOW_UP,
                    GM,
                    sequence_id,
                    ptp.follow_up_body(origin(index, sent)),
                    mac=mac,
                    log_interval=sync_log,
                    vlans=tags,
                    correction_scaled=follow_up_correction(index),
                )
            )
        if index % 2 == 0:
            fields = ptp.AnnounceFields(GM.encode()[:8], clock_class=clock_class(index))
            records.append(
                frame(
                    received + 30_000,
                    ptp.MessageType.ANNOUNCE,
                    GM,
                    index // 2,
                    ptp.announce_body(fields),
                    mac=mac,
                    flags=TRACEABLE,
                    log_interval=announce_log,
                    vlans=tags,
                )
            )
    return records


def jittered_master(count: int, *, share: float, amount: float, seed: int = 7) -> list[Record]:
    """Master whose t1 is off by ``amount`` x interval on a ``share`` of the messages (capture times regular)."""
    rng = random.Random(seed)
    offsets = [rng.choice((-1, 1)) * int(amount * SYNC_INTERVAL) if rng.random() < share else 0 for _ in range(count)]
    return master(count, origin=lambda index, sent: sent + offsets[index])


def slave(
    count: int,
    *,
    period: int = SYNC_INTERVAL,
    pauses: Collection[int] = (),
    responders: Callable[[int], Sequence[Responder]] = lambda _index: (DEFAULT_RESPONDER,),
    port: ptp.PortIdentity = SLAVE,
    mac: str = SLAVE_MAC,
    start_ns: int = T0 + 10_000_000,
    receipt: Callable[[int, int], int] = lambda _index, sent: sent,
    response_correction: Callable[[int], int] = lambda _index: 0,
    sent_at: Callable[[int, int], int] = lambda _index, sent: sent,
) -> list[Record]:
    """Slave sending Delay_Req every ``period`` (4 periods before each index in ``pauses``), each answered by
    ``responders(index)``; responses grant logMinDelayReqInterval -4.

    ``receipt(index, sent_ns)`` is t4 in the Delay_Resp; ``sent_at(index, sent_ns)`` is the capture time of the
    Delay_Req (transmission delayed or the capture clock moved); ``response_correction`` is the Delay_Resp
    correctionField (ns x 2^16).
    """
    records = []
    sent = start_ns
    for index in range(count):
        sent += period * (4 if index in pauses else 1)
        captured = sent_at(index, sent)
        records.append(
            frame(
                captured,
                ptp.MessageType.DELAY_REQ,
                port,
                index,
                ptp.delay_req_body(),
                mac=mac,
                log_interval=ptp.LOG_INTERVAL_UNSPECIFIED,
            )
        )
        records.extend(
            frame(
                captured + responder.delay_ns,
                ptp.MessageType.DELAY_RESP,
                responder.port,
                index,
                ptp.delay_resp_body(receipt(index, sent), port),
                mac=responder.mac,
                correction_scaled=response_correction(index),
            )
            for responder in responders(index)
        )
    return records


@dataclass(frozen=True, slots=True)
class AnnounceContent:
    clock_class: int = 6
    flags: int = TRACEABLE
    utc_offset: int = 37
    priority1: int = 128
    grandmaster: bytes = GM.encode()[:8]
    clock_accuracy: int = 0x21
    steps_removed: int = 0
    time_source: int = 0x20


def announces(
    contents: Iterable[AnnounceContent],
    *,
    port: ptp.PortIdentity = GM,
    mac: str = GM_MAC,
    start_ns: int = T0,
    first_sequence: int = 0,
    domain: int = TELECOM_DOMAIN,
) -> list[Record]:
    """One Announce per content, every 125 ms."""
    return [
        frame(
            start_ns + index * ANNOUNCE_INTERVAL,
            ptp.MessageType.ANNOUNCE,
            port,
            first_sequence + index,
            ptp.announce_body(
                ptp.AnnounceFields(
                    content.grandmaster,
                    utc_offset=content.utc_offset,
                    priority1=content.priority1,
                    clock_class=content.clock_class,
                    clock_accuracy=content.clock_accuracy,
                    steps_removed=content.steps_removed,
                    time_source=content.time_source,
                )
            ),
            mac=mac,
            flags=content.flags,
            log_interval=-3,
            domain=domain,
        )
        for index, content in enumerate(contents)
    ]


def peer_delay(
    count: int,
    *,
    responders: Sequence[Responder] = (Responder(PEER_B, PEER_B_MAC),),
    request_receipt: int = 100_000,
    response_origin: int = 150_000,
    skip_follow_up: Collection[int] = (),
    late: Collection[int] = (),
    pauses: Collection[int] = (),
    two_step: bool = True,
    correction_scaled: int = 0,
    requester: ptp.PortIdentity = PEER_A,
) -> list[Record]:
    """gPTP-style peer delay from ``requester`` every second (4 s before each index in ``pauses``);
    t2/t3 are offsets from the request time."""
    records = []
    sent = T0 - PDELAY_INTERVAL
    for index in range(count):
        sent += PDELAY_INTERVAL * (4 if index in pauses else 1)
        records.append(
            frame(
                sent,
                ptp.MessageType.PDELAY_REQ,
                requester,
                index,
                ptp.pdelay_req_body(),
                mac=PEER_A_MAC,
                destination=net.MAC_PTP_PDELAY,
                log_interval=0,
                domain=0,
            )
        )
        for responder in responders:
            delay = 1_200_000_000 if index in late else responder.delay_ns
            records.append(
                frame(
                    sent + delay,
                    ptp.MessageType.PDELAY_RESP,
                    responder.port,
                    index,
                    ptp.pdelay_resp_body(sent + request_receipt if two_step else 0, requester),
                    mac=responder.mac,
                    destination=net.MAC_PTP_PDELAY,
                    flags=ptp.Flag.TWO_STEP if two_step else 0,
                    log_interval=ptp.LOG_INTERVAL_UNSPECIFIED,
                    domain=0,
                    correction_scaled=correction_scaled,
                )
            )
            if two_step and index not in skip_follow_up:
                records.append(
                    frame(
                        sent + delay + 50_000,
                        ptp.MessageType.PDELAY_RESP_FOLLOW_UP,
                        responder.port,
                        index,
                        ptp.pdelay_resp_follow_up_body(sent + response_origin, requester),
                        mac=responder.mac,
                        destination=net.MAC_PTP_PDELAY,
                        log_interval=ptp.LOG_INTERVAL_UNSPECIFIED,
                        domain=0,
                    )
                )
    return records


def ordered(records: Iterable[Record]) -> list[Record]:
    """Records in capture order (a capture file is written in arrival order)."""
    return sorted(records, key=lambda record: record.ts_ns)
