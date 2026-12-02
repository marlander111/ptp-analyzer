"""Post-processing fault injection on captured packets (used where the kernel lacks netem).

Every transform is deterministic for a given ``random.Random`` and returns a description of
exactly what it changed, which becomes part of the ground truth.
"""

from __future__ import annotations

import random
import struct
from dataclasses import dataclass, field

from .pcap import Packet
from .ptp import ipv4_to_ipv6_multicast_frame, parse_frame


@dataclass(frozen=True, slots=True)
class Stall:
    start_ns: int
    end_ns: int


@dataclass
class StallResult:
    packets: list[Packet]
    stalls: list[Stall]
    delayed_frames: int
    max_delay_ns: int


def host_rx_stalls(
    packets: list[Packet],
    local_mac: str,
    window: tuple[int, int],
    rng: random.Random,
    *,
    stall_ms: tuple[float, float] = (2.0, 15.0),
    gap_ms: tuple[float, float] = (60.0, 350.0),
    spacing_ns: int = 2_000,
) -> StallResult:
    """Model a starved receive path: every received frame that arrives during a stall is
    timestamped at the end of the stall (back-to-back, ``spacing_ns`` apart).

    Frames transmitted by the local host (source MAC == ``local_mac``) keep their time.
    """
    start, end = window
    stalls: list[Stall] = []
    cursor = start + int(rng.uniform(*gap_ms) * 1e6 / 2)
    while cursor < end:
        duration = int(rng.uniform(*stall_ms) * 1e6)
        stalls.append(Stall(cursor, min(cursor + duration, end)))
        cursor += duration + int(rng.uniform(*gap_ms) * 1e6)
    local = bytes.fromhex(local_mac.replace(":", ""))
    out: list[Packet] = []
    delayed = 0
    max_delay = 0
    stall_index = 0
    released_in_stall: dict[int, int] = {}
    for packet in packets:
        is_rx = packet.data[6:12] != local
        while stall_index < len(stalls) and stalls[stall_index].end_ns < packet.ts_ns:
            stall_index += 1
        new_ts = packet.ts_ns
        if is_rx and stall_index < len(stalls):
            stall = stalls[stall_index]
            if stall.start_ns <= packet.ts_ns <= stall.end_ns:
                order = released_in_stall.get(stall_index, 0)
                released_in_stall[stall_index] = order + 1
                new_ts = stall.end_ns + order * spacing_ns
                delayed += 1
                max_delay = max(max_delay, new_ts - packet.ts_ns)
        out.append(Packet(ts_ns=new_ts, data=packet.data, orig_len=packet.orig_len))
    out.sort(key=lambda p: p.ts_ns)
    return StallResult(packets=out, stalls=stalls, delayed_frames=delayed, max_delay_ns=max_delay)


@dataclass(frozen=True, slots=True)
class RemovedFrame:
    original_frame_no: int
    ts_ns: int
    source_port_identity: str
    message_type: int
    sequence_id: int


@dataclass
class RemovalResult:
    packets: list[Packet]
    removed: list[RemovedFrame] = field(default_factory=list)


def remove_frames(
    packets: list[Packet],
    source_mac: str,
    outage: tuple[int, int],
    random_loss: tuple[int, int],
    loss_probability: float,
    rng: random.Random,
) -> RemovalResult:
    """Drop every frame from ``source_mac`` inside ``outage`` and a random fraction of its
    event messages (Sync) inside ``random_loss``."""
    source = bytes.fromhex(source_mac.replace(":", ""))
    result = RemovalResult(packets=[])
    for index, packet in enumerate(packets, start=1):
        drop = False
        parsed = parse_frame(packet.data)
        if parsed is not None and packet.data[6:12] == source:
            if outage[0] <= packet.ts_ns <= outage[1]:
                drop = True
            elif random_loss[0] <= packet.ts_ns <= random_loss[1] and parsed.message_type == 0:
                drop = rng.random() < loss_probability
        if drop and parsed is not None:
            result.removed.append(
                RemovedFrame(index, packet.ts_ns, parsed.source_port_identity, parsed.message_type, parsed.sequence_id)
            )
            continue
        result.packets.append(packet)
    return result


def reencapsulate_udp6(packets: list[Packet]) -> tuple[list[Packet], int, int]:
    """Convert UDPv4 PTP frames to UDPv6 (PTP payload untouched); other frames are dropped.

    Returns (packets, converted, dropped_non_ptp).
    """
    out: list[Packet] = []
    converted = 0
    dropped = 0
    for packet in packets:
        frame = ipv4_to_ipv6_multicast_frame(packet.data)
        if frame is None:
            dropped += 1
            continue
        out.append(Packet(ts_ns=packet.ts_ns, data=frame, orig_len=len(frame)))
        converted += 1
    return out, converted, dropped


def add_vlan_tag(packets: list[Packet], vlan_id: int, pcp: int) -> list[Packet]:
    """Insert one 802.1Q tag after the MAC addresses of every frame (used when the kernel
    has no 8021q support; the PTP payload and timing stay untouched)."""
    if not 0 < vlan_id < 4095 or not 0 <= pcp <= 7:
        raise ValueError("invalid VLAN id or PCP")
    tag = struct.pack(">HH", 0x8100, (pcp << 13) | vlan_id)
    return [Packet(ts_ns=p.ts_ns, data=p.data[:12] + tag + p.data[12:], orig_len=p.orig_len + 4) for p in packets]
