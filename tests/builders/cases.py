"""Named synthetic captures: the v1 audit cases and the edge cases of design §9.3.

Every case carries the bytes of a pcap/pcapng file and a manifest of the PTP content of each
frame (``None`` = frame that must not decode as PTP), so any decoder can be checked against it.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from dataclasses import dataclass

from tests.builders import net, ptp
from tests.builders.capture_files import PcapngBuilder, Record, TimestampResolution, pcap_bytes
from tests.builders.synth import (
    Endpoint,
    ExpectedFrame,
    MasterSpec,
    PeerSpec,
    RxDelay,
    Scenario,
    SlaveSpec,
    Synthesized,
    Transport,
    queue_delay,
    synthesize,
)

T0 = 1_796_000_000 * 1_000_000_000  # 2026-12-01T..Z, fixed for reproducibility
SECOND = 1_000_000_000

GM = Endpoint("00:1b:19:00:00:01", "10.0.0.1", "fd00::1")
GM2 = Endpoint("00:1b:19:00:00:02", "10.0.0.2", "fd00::2")
SLAVE = Endpoint("02:00:00:00:00:11", "10.0.0.11", "fd00::11")
SLAVE2 = Endpoint("02:00:00:00:00:12", "10.0.0.12", "fd00::12")
SLAVE3 = Endpoint("02:00:00:00:00:13", "10.0.0.13", "fd00::13")


@dataclass(frozen=True, slots=True)
class BuiltCase:
    name: str
    refs: tuple[str, ...]
    description: str
    content: bytes
    suffix: str
    manifest: tuple[ExpectedFrame | None, ...]

    @property
    def frames(self) -> int:
        return len(self.manifest)

    @property
    def ptp_frames(self) -> int:
        return sum(1 for item in self.manifest if item is not None)


def _pcap(name: str, refs: tuple[str, ...], description: str, synthesized: Synthesized) -> BuiltCase:
    return BuiltCase(name, refs, description, pcap_bytes(synthesized.records), ".pcap", synthesized.manifest)


def _g8275_1(
    seconds: float = 10.0,
    *,
    masters: list[MasterSpec] | None = None,
    slaves: list[SlaveSpec] | None = None,
    vlans: tuple[net.Vlan, ...] = (),
    pad: bool = True,
    rx_delay: RxDelay | None = None,
) -> Scenario:
    """G.8275.1 (L2, domain 24, Sync 16/s, Announce 8/s, Delay_Req 16/s) GM → slave, captured on the slave."""
    scenario = Scenario(
        start_ns=T0,
        duration_ns=int(seconds * SECOND),
        vlans=vlans,
        pad=pad,
        masters=[MasterSpec(GM)] if masters is None else masters,
        slaves=[SlaveSpec(SLAVE, GM)] if slaves is None else slaves,
    )
    if rx_delay is not None:
        scenario.rx_delay = rx_delay
    return scenario


def _default_profile(seconds: float, *, log_announce: int, transport: Transport = Transport.UDPV4) -> Scenario:
    return Scenario(
        start_ns=T0,
        duration_ns=int(seconds * SECOND),
        transport=transport,
        masters=[MasterSpec(GM, domain=0, log_sync=0, log_announce=log_announce, log_min_delay_req=0)],
        slaves=[SlaveSpec(SLAVE, GM, domain=0, log_min_delay_req=0)],
    )


# -- audit cases (AUDIT_AND_PLAN.md §3-§4) ---------------------------------------------
def seq_wrap() -> BuiltCase:
    scenario = _g8275_1(
        8.0, masters=[MasterSpec(GM, sequence_start=65_500)], slaves=[SlaveSpec(SLAVE, GM, sequence_start=65_480)]
    )
    return _pcap("seq_wrap", ("C4",), "sequenceId wraps 65535→0 in every stream", synthesize(scenario))


def vlan_unpadded() -> BuiltCase:
    scenario = _g8275_1(4.0, vlans=(net.Vlan(100, pcp=7),), pad=False)
    return _pcap(
        "vlan_unpadded",
        ("C7",),
        "802.1Q VLAN 100, frames without Ethernet padding (tx-side capture)",
        synthesize(scenario),
    )


def udp_ipv4() -> BuiltCase:
    return _pcap(
        "udp_ipv4",
        ("§5",),
        "IEEE 1588 default profile over UDPv4 multicast",
        synthesize(_default_profile(10.0, log_announce=1)),
    )


def announce_1s() -> BuiltCase:
    return _pcap(
        "announce_1s",
        ("C1", "R3"),
        "Announce and Sync every 1 s (intervals ≥ 1 s)",
        synthesize(_default_profile(12.0, log_announce=0, transport=Transport.L2)),
    )


def announce_2s() -> BuiltCase:
    return _pcap(
        "announce_2s",
        ("C1", "R3"),
        "Announce every 2 s, Sync every 1 s",
        synthesize(_default_profile(12.0, log_announce=1, transport=Transport.L2)),
    )


def timesource_ptp() -> BuiltCase:
    fields = ptp.AnnounceFields(GM.port.clock_identity, clock_class=6, time_source=0x40, steps_removed=1)
    scenario = _g8275_1(4.0, masters=[MasterSpec(GM, announce=fields)])
    return _pcap(
        "timesource_ptp",
        ("R2",),
        "Announce timeSource 0x40 (PTP) as sent by every boundary clock",
        synthesize(scenario),
    )


def accuracy_0x22() -> BuiltCase:
    fields = ptp.AnnounceFields(GM.port.clock_identity, clock_accuracy=0x22)
    scenario = _g8275_1(4.0, masters=[MasterSpec(GM, announce=fields)])
    return _pcap(
        "accuracy_0x22", ("R1",), "Announce clockAccuracy 0x22 (250 ns, GNSS grandmasters)", synthesize(scenario)
    )


def signaling_management() -> BuiltCase:
    base = synthesize(_g8275_1(3.0))
    extra: list[tuple[Record, ExpectedFrame]] = []
    request = ptp.Header(ptp.MessageType.SIGNALING, SLAVE.port, 7, 24)
    sig = ptp.encode(request, ptp.signaling_body(GM.port, ptp.request_unicast_tlv(ptp.MessageType.SYNC, -4, 300)))
    mgmt_header = ptp.Header(ptp.MessageType.MANAGEMENT, SLAVE.port, 3, 24, log_message_interval=0x7F)
    mgmt = ptp.encode(mgmt_header, ptp.management_body(ptp.ManagementFields(target=GM.port)))
    for index, (payload, header) in enumerate(((sig, request), (mgmt, mgmt_header))):
        frame = net.ethernet(net.MAC_PTP_PRIMARY, SLAVE.mac, net.ETHERTYPE_PTP, payload)
        expected = ExpectedFrame(int(header.message_type), 24, header.sequence_id, SLAVE.port.text())
        extra.append((Record(T0 + (index + 1) * SECOND, frame), expected))
    merged = sorted([*zip(base.records, base.manifest, strict=True), *extra], key=lambda item: item[0].ts_ns)
    synthesized = Synthesized(tuple(r for r, _ in merged), tuple(m for _, m in merged))
    return _pcap(
        "signaling_management",
        ("C5",),
        "Signaling (REQUEST_UNICAST) and Management (GET) among regular traffic",
        synthesized,
    )


def master_only() -> BuiltCase:
    scenario = _g8275_1(4.0, slaves=[])
    return _pcap(
        "master_only", ("C6",), "Master port without any slave: Sync/Follow_Up/Announce only", synthesize(scenario)
    )


def no_delay_resp() -> BuiltCase:
    scenario = _g8275_1(4.0, slaves=[SlaveSpec(SLAVE, GM, respond=False)])
    return _pcap("no_delay_resp", ("R6",), "Delay_Req present, Delay_Resp never sent", synthesize(scenario))


def two_masters_three_slaves() -> BuiltCase:
    scenario = _g8275_1(
        5.0,
        masters=[MasterSpec(GM), MasterSpec(GM2, sequence_start=1000, start_offset_ns=7_000_000)],
        slaves=[
            SlaveSpec(SLAVE, GM),
            SlaveSpec(SLAVE2, GM, sequence_start=300),
            SlaveSpec(SLAVE3, GM2, sequence_start=9000),
        ],
    )
    return _pcap(
        "two_masters_three_slaves",
        ("C9",),
        "Mirror-like capture: 2 masters (domain 24) and 3 slaves",
        synthesize(scenario),
    )


def single_exchange() -> BuiltCase:
    scenario = _g8275_1(0.06, slaves=[SlaveSpec(SLAVE, GM, randomized=False, log_min_delay_req=-5)])
    return _pcap(
        "single_exchange", ("R4",), "Exactly one Sync/Follow_Up and one Delay_Req/Delay_Resp", synthesize(scenario)
    )


def multicast_classes() -> BuiltCase:
    v6 = synthesize(_default_profile(3.0, log_announce=0, transport=Transport.UDPV6))
    odd = net.ethernet("03:00:00:00:00:01", SLAVE.mac, 0x88B5, bytes(46))
    records = [*v6.records, Record(T0 + 2 * SECOND + 1, odd)]
    manifest = [*v6.manifest, None]
    order = sorted(range(len(records)), key=lambda i: records[i].ts_ns)
    synthesized = Synthesized(tuple(records[i] for i in order), tuple(manifest[i] for i in order))
    return _pcap(
        "multicast_classes", ("C10",), "Destinations 33:33:… (IPv6) and 03:… (group bit set, non-PTP)", synthesized
    )


def large_200k() -> BuiltCase:
    seconds = 200_000 / (16 * 2 + 8 + 16 * 2)
    return _pcap("large_200k", ("perf",), "≈200 000 frames of G.8275.1 (performance)", synthesize(_g8275_1(seconds)))


AUDIT_CASES: tuple[Callable[[], BuiltCase], ...] = (
    seq_wrap,
    vlan_unpadded,
    udp_ipv4,
    announce_1s,
    announce_2s,
    timesource_ptp,
    accuracy_0x22,
    signaling_management,
    master_only,
    no_delay_resp,
    two_masters_three_slaves,
    single_exchange,
    multicast_classes,
)


# -- edge cases (design §9.3) ------------------------------------------------------------
def qinq() -> BuiltCase:
    scenario = _g8275_1(2.0, vlans=(net.Vlan(200, tpid=net.TPID_8021AD), net.Vlan(100)))
    return _pcap("qinq", ("§7.1",), "802.1ad outer + 802.1Q inner tag", synthesize(scenario))


def qinq_legacy() -> BuiltCase:
    scenario = _g8275_1(2.0, vlans=(net.Vlan(300, tpid=net.TPID_QINQ_LEGACY), net.Vlan(100), net.Vlan(5)))
    return _pcap("qinq_legacy", ("§7.1",), "Three tags: 0x9100, 0x8100, 0x8100", synthesize(scenario))


def udp_ipv6_extensions() -> BuiltCase:
    base = synthesize(_default_profile(3.0, log_announce=0, transport=Transport.UDPV6))
    records = []
    for record, expected in zip(base.records, base.manifest, strict=True):
        if expected is None:
            records.append(record)
            continue
        ip_start = 14
        payload_start = ip_start + 40 + 8
        sport, dport = struct.unpack(">HH", record.data[ip_start + 40 : ip_start + 44])
        ip6 = net.ipv6_udp(
            _ip6(record.data[ip_start + 8 : ip_start + 24]),
            _ip6(record.data[ip_start + 24 : ip_start + 40]),
            sport,
            dport,
            record.data[payload_start:],
            extensions=(net.IPV6_HOP_BY_HOP, net.IPV6_DESTINATION_OPTIONS),
        )
        frame = record.data[:12] + struct.pack(">H", net.ETHERTYPE_IPV6) + ip6
        records.append(Record(record.ts_ns, frame))
    return _pcap(
        "udp_ipv6_extensions",
        ("§7.1",),
        "UDPv6 with Hop-by-Hop and Destination Options headers",
        Synthesized(tuple(records), base.manifest),
    )


def _ip6(raw: bytes) -> str:
    return ":".join(f"{(raw[i] << 8) | raw[i + 1]:x}" for i in range(0, 16, 2))


def ipv4_fragments() -> BuiltCase:
    base = synthesize(_default_profile(2.0, log_announce=0))
    announce = ptp.encode(
        ptp.Header(ptp.MessageType.ANNOUNCE, GM.port, 999, 0, log_message_interval=0),
        ptp.announce_body(ptp.AnnounceFields(GM.port.clock_identity), b"\x00" * 64),
    )
    fragments = net.ipv4_udp_fragments(GM.ipv4 or "", net.IPV4_PTP_PRIMARY, 320, 320, announce, fragment_payload=48)
    dst_mac = net.ipv4_multicast_mac(net.IPV4_PTP_PRIMARY)
    extra = [
        Record(T0 + SECOND // 2 + i * 1000, net.ethernet(dst_mac, GM.mac, net.ETHERTYPE_IPV4, fragment))
        for i, fragment in enumerate(fragments)
    ]
    merged = sorted(
        [*zip(base.records, base.manifest, strict=True), *((r, None) for r in extra)], key=lambda item: item[0].ts_ns
    )
    return _pcap(
        "ipv4_fragments",
        ("§3",),
        f"{len(fragments)} IPv4 fragments of one Announce (counted, not analysed)",
        Synthesized(tuple(r for r, _ in merged), tuple(m for _, m in merged)),
    )


def _strip_ethernet(record: Record) -> tuple[int, bytes]:
    return struct.unpack(">H", record.data[12:14])[0], record.data[14:]


def linux_sll() -> BuiltCase:
    base = synthesize(_default_profile(3.0, log_announce=0))
    records = []
    for record in base.records:
        protocol, payload = _strip_ethernet(record)
        records.append(Record(record.ts_ns, net.linux_sll(protocol, payload, address=GM.mac)))
    return BuiltCase(
        "linux_sll",
        ("§7.1",),
        "Linux cooked capture v1 (tcpdump -i any, older libpcap)",
        pcap_bytes(records, linktype=net.LINKTYPE_LINUX_SLL),
        ".pcap",
        base.manifest,
    )


def linux_sll2() -> BuiltCase:
    base = synthesize(_g8275_1(2.0))
    records = []
    for record in base.records:
        protocol, payload = _strip_ethernet(record)
        records.append(Record(record.ts_ns, net.linux_sll2(protocol, payload, interface_index=3, address=GM.mac)))
    return BuiltCase(
        "linux_sll2",
        ("§7.1",),
        "Linux cooked capture v2 (tcpdump -i any, libpcap ≥ 1.10)",
        pcap_bytes(records, linktype=net.LINKTYPE_LINUX_SLL2),
        ".pcap",
        base.manifest,
    )


def pcap_big_endian_us() -> BuiltCase:
    base = synthesize(_g8275_1(2.0))
    return BuiltCase(
        "pcap_big_endian_us",
        ("§7.1",),
        "Classic pcap, big-endian, microsecond resolution",
        pcap_bytes(base.records, nanosecond=False, byte_order=">"),
        ".pcap",
        base.manifest,
    )


def snaplen_truncated() -> BuiltCase:
    base = synthesize(_g8275_1(2.0))
    content = pcap_bytes(base.records, snaplen=50)
    return BuiltCase(
        "snaplen_truncated",
        ("§4",),
        "snaplen 50: every PTP message cut short (must be counted, not crash)",
        content,
        ".pcap",
        tuple(None for _ in base.manifest),
    )


def truncated_file() -> BuiltCase:
    base = synthesize(_g8275_1(1.0))
    content = pcap_bytes(base.records)
    return BuiltCase(
        "truncated_file",
        ("§4",),
        "File cut in the middle of the last record",
        content[:-30],
        ".pcap",
        base.manifest[:-1],
    )


def unusual_values() -> BuiltCase:
    """Reserved enums, invalid nanoseconds, PTP v2.1, versionPTP 1, logInterval 0x7F, negative correction."""
    frames: list[tuple[Record, ExpectedFrame | None]] = []
    fields = ptp.AnnounceFields(GM.port.clock_identity, clock_class=250, clock_accuracy=0x55, time_source=0x77)
    items: list[tuple[ptp.Header, bytes]] = [
        (ptp.Header(ptp.MessageType.ANNOUNCE, GM.port, 1, 24, log_message_interval=-3), ptp.announce_body(fields)),
        (
            ptp.Header(ptp.MessageType.FOLLOW_UP, GM.port, 2, 24, log_message_interval=0x7F),
            ptp.follow_up_body(T0, nanoseconds_override=1_500_000_000),
        ),
        (
            ptp.Header(
                ptp.MessageType.SYNC,
                GM.port,
                3,
                24,
                ptp.Flag.TWO_STEP,
                ptp.correction_scaled(-1234.5),
                minor_version=1,
                minor_sdo_id=0,
            ),
            ptp.sync_body(),
        ),
        (ptp.Header(0x5, GM.port, 4, 24), bytes(10)),
    ]
    for index, (header, body) in enumerate(items):
        frame = net.ethernet(net.MAC_PTP_PRIMARY, GM.mac, net.ETHERTYPE_PTP, ptp.encode(header, body))
        expected = ExpectedFrame(
            int(header.message_type), header.domain, header.sequence_id, header.source.text(), header.correction_scaled
        )
        frames.append((Record(T0 + index * SECOND // 10, frame), expected))
    v1 = bytes([0x00, 0x01]) + bytes(42)
    frames.append((Record(T0 + SECOND, net.ethernet(net.MAC_PTP_PRIMARY, GM.mac, net.ETHERTYPE_PTP, v1)), None))
    synthesized = Synthesized(tuple(r for r, _ in frames), tuple(m for _, m in frames))
    return _pcap(
        "unusual_values",
        ("R1", "R2", "§7.2"),
        "clockClass 250, accuracy 0x55, timeSource 0x77, ns ≥ 10⁹, "
        "PTP v2.1, reserved messageType 5, versionPTP 1, logInterval 0x7F, negative correction",
        synthesized,
    )


def peer_delay_gptp() -> BuiltCase:
    scenario = Scenario(
        start_ns=T0,
        duration_ns=5 * SECOND,
        masters=[MasterSpec(GM, domain=0, log_sync=-3, log_announce=0, major_sdo_id=1)],
        peers=[PeerSpec(SLAVE, GM)],
    )
    return _pcap(
        "peer_delay_gptp", ("§7.5 A8",), "gPTP: Sync/Follow_Up + Pdelay in both directions", synthesize(scenario)
    )


def pcapng_multi() -> BuiltCase:
    """Two sections (little + big endian), interfaces with µs/ns/binary resolution and tsoffset,
    SPB, ISB with drops, EPB comment."""
    base = synthesize(_g8275_1(2.0))
    builder = PcapngBuilder()
    eth_ns = builder.interface(resolution=TimestampResolution(9), name="eth0")
    eth_us = builder.interface(resolution=TimestampResolution(6), tsoffset_s=1_700_000_000, name="eth1")
    manifest: list[ExpectedFrame | None] = []
    half = len(base.records) // 2
    for index, (record, expected) in enumerate(zip(base.records[:half], base.manifest[:half], strict=True)):
        builder.packet(
            eth_ns if index % 2 else eth_us, record.ts_ns, record.data, comment="first frame" if index == 0 else None
        )
        manifest.append(expected)
    builder.statistics(eth_ns, base.records[half - 1].ts_ns, received=half, if_drop=17, os_drop=3)
    builder.section(">", comment="big-endian section")
    eth_bin = builder.interface(resolution=TimestampResolution(30, base=2), name="eth2")
    for record, expected in zip(base.records[half:], base.manifest[half:], strict=True):
        builder.packet(eth_bin, record.ts_ns, record.data)
        manifest.append(expected)
    builder.simple_packet(base.records[0].data)
    manifest.append(base.manifest[0])
    return BuiltCase(
        "pcapng_multi",
        ("§7.1",),
        "pcapng: 2 sections (LE/BE), 3 interfaces (ns, µs + tsoffset, 2^-30 s), EPB comment, ISB drops, SPB",
        builder.to_bytes(),
        ".pcapng",
        tuple(manifest),
    )


def episode_1pct() -> BuiltCase:
    start = T0 + 300 * SECOND
    scenario = _g8275_1(600.0, rx_delay=queue_delay(start, start + 3 * SECOND, 2_000_000))
    return _pcap(
        "episode_1pct", ("§11.3",), "10 min G.8275.1, 3 s forward congestion at 300 s (peak 2 ms)", synthesize(scenario)
    )


EDGE_CASES: tuple[Callable[[], BuiltCase], ...] = (
    qinq,
    qinq_legacy,
    udp_ipv6_extensions,
    ipv4_fragments,
    linux_sll,
    linux_sll2,
    pcap_big_endian_us,
    snaplen_truncated,
    truncated_file,
    unusual_values,
    peer_delay_gptp,
    pcapng_multi,
    episode_1pct,
)
