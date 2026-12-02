import ipaddress
import struct

import pytest

from tests.builders import net


def ones_complement(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(int(w) for w in struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def test_ethernet_padding_and_vlan_encoding() -> None:
    padded = net.ethernet("01:1b:19:00:00:00", "00:00:00:00:00:01", net.ETHERTYPE_PTP, b"x")
    assert len(padded) == 60
    raw = net.ethernet(
        "01:1b:19:00:00:00",
        "00:00:00:00:00:01",
        net.ETHERTYPE_PTP,
        b"x",
        vlans=[net.Vlan(100, pcp=7, dei=True), net.Vlan(5, tpid=net.TPID_8021AD)],
        pad=False,
    )
    assert raw[12:16] == bytes.fromhex("8100f064")
    assert raw[16:20] == bytes.fromhex("88a80005")
    assert raw[20:22] == bytes.fromhex("88f7")
    assert len(raw) == 23
    with pytest.raises(ValueError, match="invalid VLAN"):
        net.Vlan(4096).encode()
    with pytest.raises(ValueError, match="MAC"):
        net.mac("00:11:22")


def test_multicast_mac_mapping() -> None:
    assert net.ipv4_multicast_mac("224.0.1.129") == "01:00:5e:00:01:81"
    assert net.ipv4_multicast_mac("239.255.0.107") == "01:00:5e:7f:00:6b"
    assert net.ipv6_multicast_mac("ff0e::181") == "33:33:00:00:01:81"


def test_ipv4_udp_checksums_verify() -> None:
    packet = net.ipv4_udp("10.0.0.1", "224.0.1.129", 319, 319, b"payload", dscp=46)
    assert ones_complement(packet[:20]) == 0xFFFF
    assert packet[1] == 46 << 2
    pseudo = packet[12:20] + struct.pack(">BBH", 0, 17, len(packet) - 20)
    assert ones_complement(pseudo + packet[20:]) == 0xFFFF


def test_ipv4_fragments() -> None:
    fragments = net.ipv4_udp_fragments("10.0.0.1", "10.0.0.2", 320, 320, bytes(100), fragment_payload=48)
    offsets = [struct.unpack(">H", f[6:8])[0] for f in fragments]
    assert offsets == [0x2000, 0x2006, 0x000C]
    assert sum(len(f) - 20 for f in fragments) == 108
    with pytest.raises(ValueError, match="multiple of 8"):
        net.ipv4_udp_fragments("10.0.0.1", "10.0.0.2", 1, 1, b"", fragment_payload=10)


def test_ipv6_udp_with_extensions_checksum() -> None:
    packet = net.ipv6_udp(
        "fd00::1", "ff0e::181", 319, 319, b"abc", extensions=(net.IPV6_HOP_BY_HOP, net.IPV6_DESTINATION_OPTIONS)
    )
    assert packet[6] == net.IPV6_HOP_BY_HOP
    assert packet[40] == net.IPV6_DESTINATION_OPTIONS
    assert packet[48] == 17
    udp = packet[56:]
    pseudo = packet[8:40] + struct.pack(">I", len(udp)) + b"\x00\x00\x00\x11"
    assert ones_complement(pseudo + udp) == 0xFFFF
    assert struct.unpack(">H", packet[4:6])[0] == 16 + len(udp)
    assert ipaddress.IPv6Address(packet[24:40]) == ipaddress.IPv6Address("ff0e::181")
    with pytest.raises(ValueError, match="multiple of 8"):
        net.ipv6_extension(17, options_length=5)


def test_linux_cooked_headers() -> None:
    sll = net.linux_sll(net.ETHERTYPE_PTP, b"p", packet_type=4, address="00:1b:19:00:00:01")
    assert len(sll) == 17
    assert struct.unpack(">HHH", sll[:6]) == (4, 1, 6)
    assert sll[14:16] == bytes.fromhex("88f7")
    sll2 = net.linux_sll2(net.ETHERTYPE_IPV4, b"p", interface_index=3)
    assert len(sll2) == 21
    assert sll2[:2] == bytes.fromhex("0800")
    assert struct.unpack(">I", sll2[4:8])[0] == 3
