"""Decapsulation: every supported encapsulation, every skip reason, and robustness on random bytes."""

import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from ptp_analyzer.capture import Frame, RawPacket, SkipReason, Transport, decapsulate
from tests.builders import net

PTP = bytes([0x00, 0x02]) + bytes(42)
GM_MAC = "00:1b:19:00:00:01"


def packet(data: bytes, *, linktype: int = 1, original: int | None = None, capture_ns: int | None = 5) -> RawPacket:
    return RawPacket(7, capture_ns, 0, linktype, data, len(data) if original is None else original)


def frame(data: bytes, **kwargs: int | None) -> Frame:
    result = decapsulate(packet(data, **kwargs))  # type: ignore[arg-type]
    assert isinstance(result, Frame), result
    return result


def ipv4_frame(payload: bytes, *, sport: int = 320, dport: int = 320) -> bytes:
    ip = net.ipv4_udp("10.0.0.1", "224.0.1.129", sport, dport, payload)
    return net.ethernet("01:00:5e:00:01:81", GM_MAC, net.ETHERTYPE_IPV4, ip)


def ipv6_frame(payload: bytes, extensions: tuple[int, ...] = ()) -> bytes:
    ip = net.ipv6_udp("fd00::1", "ff0e::181", 319, 319, payload, extensions=extensions)
    return net.ethernet("33:33:00:00:01:81", GM_MAC, net.ETHERTYPE_IPV6, ip)


def test_ethernet_l2() -> None:
    result = frame(net.ethernet(net.MAC_PTP_PRIMARY, GM_MAC, net.ETHERTYPE_PTP, PTP, pad=False))
    assert result.transport is Transport.L2
    assert result.src_mac == bytes.fromhex("001b19000001")
    assert result.dst_mac == bytes.fromhex("011b19000000")
    assert result.payload == PTP
    assert (result.src_ip, result.dst_ip, result.src_port, result.dst_port, result.vlan_ids) == (
        None,
        None,
        None,
        None,
        (),
    )
    assert (result.frame_no, result.capture_ns, result.interface_id) == (7, 5, 0)


def test_vlan_stack_any_depth() -> None:
    tags = (net.Vlan(300, tpid=net.TPID_QINQ_LEGACY), net.Vlan(200, tpid=net.TPID_8021AD), net.Vlan(100, pcp=7))
    result = frame(net.ethernet(net.MAC_PTP_PRIMARY, GM_MAC, net.ETHERTYPE_PTP, PTP, vlans=tags))
    assert result.vlan_ids == (300, 200, 100)


def test_ethernet_padding_is_kept_for_the_decoder() -> None:
    assert frame(net.ethernet(net.MAC_PTP_PRIMARY, GM_MAC, net.ETHERTYPE_PTP, PTP[:20])).payload[:20] == PTP[:20]


def test_udp_ipv4() -> None:
    result = frame(ipv4_frame(PTP))
    assert result.transport is Transport.UDPV4
    assert result.src_ip == bytes([10, 0, 0, 1])
    assert result.dst_ip == bytes([224, 0, 1, 129])
    assert (result.src_port, result.dst_port) == (320, 320)
    assert result.payload == PTP


def test_udp_ipv6_with_extension_headers() -> None:
    result = frame(ipv6_frame(PTP, (net.IPV6_HOP_BY_HOP, net.IPV6_DESTINATION_OPTIONS)))
    assert result.transport is Transport.UDPV6
    assert result.dst_ip is not None
    assert result.dst_ip[:2] == b"\xff\x0e"
    assert result.payload == PTP


def _ipv6_with(next_header: int, extension: bytes, payload: bytes) -> bytes:
    udp = struct.pack(">HHHH", 319, 319, 8 + len(payload), 0) + payload
    body = extension + udp
    header = struct.pack(">IHBB", 6 << 28, len(body), next_header, 1) + bytes(15) + b"\x01" + bytes(15) + b"\x02"
    return net.ethernet("33:33:00:00:01:81", GM_MAC, net.ETHERTYPE_IPV6, header + body)


def test_ipv6_authentication_header() -> None:
    ah = bytes([17, 1]) + bytes(6)  # next header UDP, payload length 1 → (1 + 2) * 4 = 12 octets
    assert frame(_ipv6_with(51, ah + bytes(4), PTP)).payload == PTP


def test_ipv6_atomic_fragment_is_a_whole_datagram() -> None:
    fragment = bytes([17, 0, 0, 0, 0, 0, 0, 1])
    assert frame(_ipv6_with(44, fragment, PTP)).payload == PTP


@pytest.mark.parametrize(
    ("fragment", "reason"),
    [
        (bytes([17, 0, 0, 1, 0, 0, 0, 1]), SkipReason.IP_FRAGMENT),  # first fragment, PTP port
        (bytes([17, 0, 0, 8, 0, 0, 0, 1]), SkipReason.IP_FRAGMENT),  # later fragment
        (bytes([6, 0, 0, 0, 0, 0, 0, 1]), SkipReason.IP_FRAGMENT),  # fragment of something else
    ],
)
def test_ipv6_fragments(fragment: bytes, reason: SkipReason) -> None:
    assert decapsulate(packet(_ipv6_with(44, fragment, PTP))) is reason


def test_ipv6_first_fragment_of_other_udp() -> None:
    udp = struct.pack(">HHHH", 53, 53, 100, 0) + bytes(20)
    data = _ipv6_with(44, bytes([17, 0, 0, 1, 0, 0, 0, 1]), b"")
    data = data[: len(data) - 8] + udp
    assert decapsulate(packet(data)) is SkipReason.NON_PTP


def test_ipv6_jumbogram_udp_length_zero() -> None:
    data = bytearray(ipv6_frame(PTP))
    struct.pack_into(">H", data, 14 + 40 + 4, 0)
    assert frame(bytes(data)).payload == PTP


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (_ipv6_with(59, b"", PTP), SkipReason.NON_PTP),  # no next header
        (_ipv6_with(0, bytes([60, 200]), PTP), SkipReason.MALFORMED),  # extension runs past the end
        (net.ethernet(GM_MAC, GM_MAC, net.ETHERTYPE_IPV6, bytes([0x40]) + bytes(60)), SkipReason.MALFORMED),
    ],
)
def test_ipv6_rejections(data: bytes, reason: SkipReason) -> None:
    assert decapsulate(packet(data)) is reason


def test_linux_cooked_v1_and_v2() -> None:
    sll = frame(net.linux_sll(net.ETHERTYPE_PTP, PTP, address=GM_MAC), linktype=113)
    assert sll.src_mac == bytes.fromhex("001b19000001")
    assert sll.dst_mac is None
    sll2 = frame(net.linux_sll2(net.ETHERTYPE_PTP, PTP, address=GM_MAC), linktype=276)
    assert sll2.src_mac == bytes.fromhex("001b19000001")
    tagged = frame(net.linux_sll(0x8100, struct.pack(">HH", 100, net.ETHERTYPE_PTP) + PTP), linktype=113)
    assert tagged.vlan_ids == (100,)


def test_linux_cooked_without_mac_address() -> None:
    data = bytearray(net.linux_sll(net.ETHERTYPE_PTP, PTP))
    struct.pack_into(">H", data, 4, 4)
    assert frame(bytes(data), linktype=113).src_mac is None
    data2 = bytearray(net.linux_sll2(net.ETHERTYPE_PTP, PTP))
    data2[11] = 0
    assert frame(bytes(data2), linktype=276).src_mac is None


def test_custom_udp_ports() -> None:
    data = ipv4_frame(PTP, sport=3320, dport=3320)
    assert decapsulate(packet(data)) is SkipReason.NON_PTP
    result = decapsulate(packet(data), frozenset({3320}))
    assert isinstance(result, Frame)


def test_source_port_alone_matches() -> None:
    assert isinstance(decapsulate(packet(ipv4_frame(PTP, sport=319, dport=40000))), Frame)


def _ipv4(header_patch: dict[int, int], payload: bytes = PTP, protocol: int = 17) -> bytes:
    ip = bytearray(net.ipv4_udp("10.0.0.1", "10.0.0.2", 319, 319, payload))
    ip[9] = protocol
    for offset, value in header_patch.items():
        ip[offset] = value
    return net.ethernet(GM_MAC, GM_MAC, net.ETHERTYPE_IPV4, bytes(ip))


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (_ipv4({}, protocol=6), SkipReason.NON_PTP),
        (_ipv4({6: 0x20}), SkipReason.IP_FRAGMENT),  # first fragment, PTP port visible
        (_ipv4({6: 0x00, 7: 0x10}), SkipReason.IP_FRAGMENT),  # later fragment
        (_ipv4({6: 0x00, 7: 0x10}, protocol=1), SkipReason.IP_FRAGMENT),
        (_ipv4({0: 0x55}), SkipReason.MALFORMED),  # version 5
        (_ipv4({0: 0x44}), SkipReason.MALFORMED),  # IHL 16 octets
        (_ipv4({2: 0, 3: 10}), SkipReason.MALFORMED),  # total length below header
        (_ipv4({20 + 4: 0, 20 + 5: 4}), SkipReason.MALFORMED),  # UDP length 4
        (net.ethernet(GM_MAC, GM_MAC, 0x0806, bytes(28)), SkipReason.NON_PTP),
        (net.ethernet(GM_MAC, GM_MAC, 0x0042, bytes(46)), SkipReason.NON_PTP),  # 802.3 length field
    ],
)
def test_ipv4_and_link_rejections(data: bytes, reason: SkipReason) -> None:
    assert decapsulate(packet(data)) is reason


def test_ipv4_first_fragment_of_other_udp() -> None:
    ip = bytearray(net.ipv4_udp("10.0.0.1", "10.0.0.2", 53, 53, bytes(40)))
    ip[6] = 0x20
    assert decapsulate(packet(net.ethernet(GM_MAC, GM_MAC, net.ETHERTYPE_IPV4, bytes(ip)))) is SkipReason.NON_PTP


def test_ipv4_first_fragment_without_ports_visible() -> None:
    ip = bytearray(net.ipv4_udp("10.0.0.1", "10.0.0.2", 53, 53, b""))[:22]
    ip[6] = 0x20
    data = net.ethernet(GM_MAC, GM_MAC, net.ETHERTYPE_IPV4, bytes(ip), pad=False)
    assert decapsulate(packet(data)) is SkipReason.IP_FRAGMENT


@pytest.mark.parametrize("cut", [10, 16, 20, 30, 40])
def test_truncated_versus_malformed(cut: int) -> None:
    data = ipv4_frame(PTP)[:cut] if cut != 16 else net.ethernet(GM_MAC, GM_MAC, 0x8100, b"\x00", pad=False)
    assert decapsulate(packet(data, original=len(data) + 100)) is SkipReason.TRUNCATED
    assert decapsulate(packet(data)) is SkipReason.MALFORMED


@pytest.mark.parametrize(("linktype", "size"), [(113, 10), (276, 10), (1, 10)])
def test_short_link_headers(linktype: int, size: int) -> None:
    assert decapsulate(packet(bytes(size), linktype=linktype)) is SkipReason.MALFORMED


def test_unsupported_linktype() -> None:
    assert decapsulate(packet(bytes(60), linktype=127)) is SkipReason.UNSUPPORTED_LINKTYPE


def test_missing_timestamp_only_matters_for_ptp() -> None:
    l2 = net.ethernet(net.MAC_PTP_PRIMARY, GM_MAC, net.ETHERTYPE_PTP, PTP)
    assert decapsulate(packet(l2, capture_ns=None)) is SkipReason.NO_TIMESTAMP
    assert decapsulate(packet(ipv4_frame(PTP), capture_ns=None)) is SkipReason.NO_TIMESTAMP
    assert decapsulate(packet(net.ethernet(GM_MAC, GM_MAC, 0x0806, bytes(28)), capture_ns=None)) is SkipReason.NON_PTP


def test_skip_reasons_are_described() -> None:
    assert all(reason.description for reason in SkipReason)


@settings(max_examples=400, deadline=None)
@given(
    data=st.binary(max_size=120),
    linktype=st.sampled_from([1, 113, 276, 0]),
    extra=st.integers(0, 3),
    timestamped=st.booleans(),
)
def test_random_bytes_never_raise(data: bytes, linktype: int, extra: int, timestamped: bool) -> None:
    result = decapsulate(
        packet(data, linktype=linktype, original=len(data) + extra, capture_ns=5 if timestamped else None)
    )
    assert isinstance(result, Frame | SkipReason)


@settings(max_examples=300, deadline=None)
@given(tail=st.binary(max_size=80), ethertype=st.sampled_from([0x0800, 0x86DD, 0x8100, 0x88F7, 0x88A8]))
def test_random_payloads_behind_known_ethertypes_never_raise(tail: bytes, ethertype: int) -> None:
    data = bytes.fromhex("011b19000000001b19000001") + struct.pack(">H", ethertype) + tail
    assert isinstance(decapsulate(packet(data)), Frame | SkipReason)
