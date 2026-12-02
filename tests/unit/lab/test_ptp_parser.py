"""The lab parser must decode every encapsulation the builder produces (independent implementations)."""

import struct

import pytest

from ptplab.ptp import MsgType, ipv4_to_ipv6_multicast_frame, parse_frame, udp6_checksum
from tests.builders import net, ptp
from tests.builders.synth import Endpoint

GM = Endpoint("00:1b:19:00:00:01", "10.0.0.1", "fd00::1")
SLAVE = Endpoint("02:00:00:00:00:11", "10.0.0.11", "fd00::11")


def sync(seq: int = 7, *, correction_ns: float = 0.0, flags: int = ptp.Flag.TWO_STEP) -> bytes:
    header = ptp.Header(ptp.MessageType.SYNC, GM.port, seq, 24, flags, ptp.correction_scaled(correction_ns), -4)
    return ptp.encode(header, ptp.sync_body(1_000_000_000_000))


def test_l2_sync_fields() -> None:
    frame = parse_frame(net.ethernet(net.MAC_PTP_PRIMARY, GM.mac, net.ETHERTYPE_PTP, sync(correction_ns=-12.5)))
    assert frame is not None
    assert (frame.transport, frame.vlan_ids, frame.message_type) == ("L2", (), MsgType.SYNC)
    assert (frame.domain, frame.sequence_id, frame.log_interval) == (24, 7, -4)
    assert frame.source_port_identity == GM.port.text() == "001b19.fffe.000001-1"
    assert frame.two_step
    assert frame.correction_ns == -12.5
    assert frame.timestamp_ns == 1_000_000_000_000
    assert frame.dst_mac == net.MAC_PTP_PRIMARY


@pytest.mark.parametrize(
    "vlans",
    [
        (net.Vlan(100, pcp=7),),
        (net.Vlan(200, tpid=net.TPID_8021AD), net.Vlan(100)),
        (net.Vlan(300, tpid=net.TPID_QINQ_LEGACY), net.Vlan(100), net.Vlan(5)),
    ],
)
def test_vlan_stacks(vlans: tuple[net.Vlan, ...]) -> None:
    frame = parse_frame(net.ethernet(net.MAC_PTP_PRIMARY, GM.mac, net.ETHERTYPE_PTP, sync(), vlans=vlans, pad=False))
    assert frame is not None
    assert frame.vlan_ids == tuple(tag.vid for tag in vlans)


def test_udp_ipv4_and_ipv6_with_extension_headers() -> None:
    ip4 = net.ipv4_udp(GM.ipv4 or "", net.IPV4_PTP_PRIMARY, 319, 319, sync())
    v4 = parse_frame(net.ethernet(net.ipv4_multicast_mac(net.IPV4_PTP_PRIMARY), GM.mac, net.ETHERTYPE_IPV4, ip4))
    assert v4 is not None
    assert (v4.transport, v4.src_ip, v4.dst_ip) == ("UDPv4", "10.0.0.1", "224.0.1.129")
    ip6 = net.ipv6_udp(
        GM.ipv6 or "",
        net.IPV6_PTP_PRIMARY,
        319,
        319,
        sync(),
        extensions=(net.IPV6_HOP_BY_HOP, net.IPV6_DESTINATION_OPTIONS),
    )
    v6 = parse_frame(net.ethernet(net.ipv6_multicast_mac(net.IPV6_PTP_PRIMARY), GM.mac, net.ETHERTYPE_IPV6, ip6))
    assert v6 is not None
    assert (v6.transport, v6.dst_ip) == ("UDPv6", "ff0e:0:0:0:0:0:0:181")


def test_announce_and_delay_resp_bodies() -> None:
    fields = ptp.AnnounceFields(
        GM.port.clock_identity,
        clock_class=7,
        clock_accuracy=0x22,
        time_source=0x40,
        utc_offset=-3,
        steps_removed=2,
        priority2=100,
    )
    header = ptp.Header(ptp.MessageType.ANNOUNCE, GM.port, 1, 24, ptp.Flag.TIME_TRACEABLE)
    announce = parse_frame(
        net.ethernet(net.MAC_PTP_PRIMARY, GM.mac, net.ETHERTYPE_PTP, ptp.encode(header, ptp.announce_body(fields)))
    )
    assert announce is not None
    assert announce.announce is not None
    body = announce.announce
    assert (body.clock_class, body.clock_accuracy, body.time_source) == (7, 0x22, 0x40)
    assert (body.utc_offset, body.steps_removed, body.priority2) == (-3, 2, 100)
    assert body.grandmaster_identity == GM.port.clock_identity.hex()
    assert announce.time_traceable
    assert not announce.frequency_traceable
    resp_header = ptp.Header(ptp.MessageType.DELAY_RESP, GM.port, 9, 24)
    resp = parse_frame(
        net.ethernet(
            net.MAC_PTP_PRIMARY, GM.mac, net.ETHERTYPE_PTP, ptp.encode(resp_header, ptp.delay_resp_body(5, SLAVE.port))
        )
    )
    assert resp is not None
    assert resp.requesting_port_identity == SLAVE.port.text()


@pytest.mark.parametrize(
    "frame",
    [
        net.ethernet(net.MAC_PTP_PRIMARY, GM.mac, 0x88B5, bytes(46)),
        net.ethernet(net.MAC_PTP_PRIMARY, GM.mac, net.ETHERTYPE_PTP, sync()[:20], pad=False),
        net.ethernet(net.MAC_PTP_PRIMARY, GM.mac, net.ETHERTYPE_PTP, bytes([0x00, 0x01]) + bytes(42)),
        net.ethernet(
            net.MAC_PTP_PRIMARY,
            GM.mac,
            net.ETHERTYPE_PTP,
            ptp.encode(ptp.Header(ptp.MessageType.SYNC, GM.port), ptp.sync_body(), message_length=200),
        ),
        net.ethernet(
            net.MAC_PTP_PRIMARY, GM.mac, net.ETHERTYPE_IPV4, net.ipv4_udp("10.0.0.1", "10.0.0.2", 1000, 53, b"dns")
        ),
        bytes(10),
    ],
    ids=["other-ethertype", "truncated", "ptp-v1", "length-beyond-frame", "other-udp-port", "runt"],
)
def test_non_ptp_or_undecodable_frames_return_none(frame: bytes) -> None:
    assert parse_frame(frame) is None


def test_ipv4_fragments_are_not_decoded() -> None:
    fragments = net.ipv4_udp_fragments("10.0.0.1", net.IPV4_PTP_PRIMARY, 320, 320, sync() * 3, fragment_payload=48)
    assert len(fragments) > 1
    for fragment in fragments:
        assert parse_frame(net.ethernet(net.MAC_PTP_PRIMARY, GM.mac, net.ETHERTYPE_IPV4, fragment)) is None


def test_reencapsulation_to_ipv6_keeps_payload_and_valid_checksum() -> None:
    payload = sync(3)
    ip4 = net.ipv4_udp(GM.ipv4 or "", net.IPV4_PTP_PRIMARY, 319, 319, payload)
    original = net.ethernet(net.ipv4_multicast_mac(net.IPV4_PTP_PRIMARY), GM.mac, net.ETHERTYPE_IPV4, ip4, pad=False)
    converted = ipv4_to_ipv6_multicast_frame(original)
    assert converted is not None
    parsed = parse_frame(converted)
    assert parsed is not None
    assert (parsed.transport, parsed.dst_ip, parsed.sequence_id) == ("UDPv6", "ff0e:0:0:0:0:0:0:181", 3)
    assert converted[:6] == bytes.fromhex("333300000181")
    ip6 = converted[14:]
    udp = ip6[40:]
    assert udp[8:] == payload
    stored = struct.unpack(">H", udp[6:8])[0]
    recomputed = udp6_checksum(ip6[8:24], ip6[24:40], udp[:6] + b"\x00\x00" + udp[8:])
    assert stored == recomputed
    assert ipv4_to_ipv6_multicast_frame(net.ethernet(net.MAC_PTP_PRIMARY, GM.mac, net.ETHERTYPE_PTP, payload)) is None
