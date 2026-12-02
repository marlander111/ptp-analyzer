"""Link, network and transport encapsulation for test frames (Ethernet, VLAN, IPv4/IPv6, UDP, SLL/SLL2)."""

from __future__ import annotations

import ipaddress
import struct
from collections.abc import Sequence
from dataclasses import dataclass

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_PTP = 0x88F7
TPID_8021Q = 0x8100
TPID_8021AD = 0x88A8
TPID_QINQ_LEGACY = 0x9100
PTP_EVENT_PORT = 319
PTP_GENERAL_PORT = 320
MIN_FRAME_WITHOUT_FCS = 60

MAC_PTP_PRIMARY = "01:1b:19:00:00:00"
MAC_PTP_PDELAY = "01:80:c2:00:00:0e"
IPV4_PTP_PRIMARY = "224.0.1.129"
IPV4_PTP_PDELAY = "224.0.0.107"
IPV6_PTP_PRIMARY = "ff0e::181"
IPV6_PTP_PDELAY = "ff02::6b"

LINKTYPE_ETHERNET = 1
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276

IPV6_HOP_BY_HOP = 0
IPV6_DESTINATION_OPTIONS = 60
IP_PROTO_UDP = 17


def mac(text: str) -> bytes:
    raw = bytes.fromhex(text.replace(":", "").replace("-", ""))
    if len(raw) != 6:
        raise ValueError(f"not a MAC address: {text!r}")
    return raw


def ipv6_multicast_mac(address: str) -> str:
    """33:33 + low 32 bits of the IPv6 multicast address (RFC 2464)."""
    low = ipaddress.IPv6Address(address).packed[-4:]
    return "33:33:" + ":".join(f"{b:02x}" for b in low)


def ipv4_multicast_mac(address: str) -> str:
    """01:00:5e + low 23 bits of the IPv4 multicast address (RFC 1112)."""
    packed = ipaddress.IPv4Address(address).packed
    return f"01:00:5e:{packed[1] & 0x7F:02x}:{packed[2]:02x}:{packed[3]:02x}"


@dataclass(frozen=True, slots=True)
class Vlan:
    vid: int
    pcp: int = 0
    tpid: int = TPID_8021Q
    dei: bool = False

    def encode(self) -> bytes:
        if not 0 <= self.vid <= 0xFFF or not 0 <= self.pcp <= 7:
            raise ValueError("invalid VLAN tag")
        return struct.pack(">HH", self.tpid, (self.pcp << 13) | (int(self.dei) << 12) | self.vid)


def ethernet(
    dst: str, src: str, ethertype: int, payload: bytes, *, vlans: Sequence[Vlan] = (), pad: bool = True
) -> bytes:
    """Ethernet II frame without FCS. ``pad`` fills to the 60-octet minimum like a receiving NIC;
    frames captured on the transmitting host are typically unpadded (``pad=False``)."""
    frame = mac(dst) + mac(src) + b"".join(tag.encode() for tag in vlans) + struct.pack(">H", ethertype) + payload
    if pad and len(frame) < MIN_FRAME_WITHOUT_FCS:
        frame += bytes(MIN_FRAME_WITHOUT_FCS - len(frame))
    return frame


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(int(word) for word in struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def udp(sport: int, dport: int, payload: bytes, pseudo_header: bytes | None) -> bytes:
    length = 8 + len(payload)
    segment = struct.pack(">HHHH", sport, dport, length, 0) + payload
    if pseudo_header is None:
        return segment
    checksum = _checksum(pseudo_header + segment) or 0xFFFF
    return segment[:6] + struct.pack(">H", checksum) + segment[8:]


def ipv4(
    src: str,
    dst: str,
    protocol: int,
    payload: bytes,
    *,
    ttl: int = 1,
    identification: int = 0,
    flags_fragment: int = 0,
    dscp: int = 0,
) -> bytes:
    header = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        dscp << 2,
        20 + len(payload),
        identification,
        flags_fragment,
        ttl,
        protocol,
        0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    checksum = _checksum(header)
    return header[:10] + struct.pack(">H", checksum) + header[12:] + payload


def ipv4_udp(src: str, dst: str, sport: int, dport: int, payload: bytes, *, ttl: int = 1, dscp: int = 0) -> bytes:
    pseudo = (
        ipaddress.IPv4Address(src).packed
        + ipaddress.IPv4Address(dst).packed
        + struct.pack(">BBH", 0, IP_PROTO_UDP, 8 + len(payload))
    )
    return ipv4(src, dst, IP_PROTO_UDP, udp(sport, dport, payload, pseudo), ttl=ttl, dscp=dscp)


def ipv4_udp_fragments(
    src: str, dst: str, sport: int, dport: int, payload: bytes, *, fragment_payload: int, identification: int = 1
) -> list[bytes]:
    """Split a UDP datagram into IPv4 fragments (``fragment_payload`` must be a multiple of 8)."""
    if fragment_payload <= 0 or fragment_payload % 8:
        raise ValueError("fragment payload size must be a positive multiple of 8")
    pseudo = (
        ipaddress.IPv4Address(src).packed
        + ipaddress.IPv4Address(dst).packed
        + struct.pack(">BBH", 0, IP_PROTO_UDP, 8 + len(payload))
    )
    datagram = udp(sport, dport, payload, pseudo)
    packets = []
    for offset in range(0, len(datagram), fragment_payload):
        chunk = datagram[offset : offset + fragment_payload]
        more = offset + fragment_payload < len(datagram)
        flags_fragment = (0x2000 if more else 0) | (offset // 8)
        packets.append(
            ipv4(src, dst, IP_PROTO_UDP, chunk, identification=identification, flags_fragment=flags_fragment)
        )
    return packets


def ipv6_extension(next_header: int, options_length: int = 6) -> bytes:
    """Hop-by-Hop / Destination Options header filled with PadN (length multiple of 8)."""
    total = 2 + options_length
    if total % 8:
        raise ValueError("extension header length must be a multiple of 8")
    pad_n = bytes([1, options_length - 2]) + bytes(options_length - 2)
    return struct.pack(">BB", next_header, total // 8 - 1) + pad_n


def ipv6_udp(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    payload: bytes,
    *,
    hop_limit: int = 1,
    extensions: Sequence[int] = (),
    traffic_class: int = 0,
) -> bytes:
    """IPv6 + optional extension header chain (types from ``extensions``) + UDP with checksum."""
    src_packed = ipaddress.IPv6Address(src).packed
    dst_packed = ipaddress.IPv6Address(dst).packed
    pseudo = src_packed + dst_packed + struct.pack(">I", 8 + len(payload)) + b"\x00\x00\x00" + bytes([IP_PROTO_UDP])
    segment = udp(sport, dport, payload, pseudo)
    chain = b""
    headers = list(extensions)
    for index, _ in enumerate(headers):
        next_header = headers[index + 1] if index + 1 < len(headers) else IP_PROTO_UDP
        chain += ipv6_extension(next_header)
    first = headers[0] if headers else IP_PROTO_UDP
    fixed = struct.pack(">IHBB", (6 << 28) | (traffic_class << 20), len(chain) + len(segment), first, hop_limit)
    return fixed + src_packed + dst_packed + chain + segment


def linux_sll(
    protocol: int, payload: bytes, *, packet_type: int = 0, address: str = "00:00:00:00:00:00", arphrd: int = 1
) -> bytes:
    """Linux cooked capture v1 header (16 octets) + payload."""
    raw = mac(address)
    return struct.pack(">HHH8sH", packet_type, arphrd, len(raw), raw + bytes(8 - len(raw)), protocol) + payload


def linux_sll2(
    protocol: int,
    payload: bytes,
    *,
    interface_index: int = 1,
    packet_type: int = 0,
    address: str = "00:00:00:00:00:00",
    arphrd: int = 1,
) -> bytes:
    """Linux cooked capture v2 header (20 octets) + payload."""
    raw = mac(address)
    return (
        struct.pack(">HHIHBB8s", protocol, 0, interface_index, arphrd, packet_type, len(raw), raw + bytes(8 - len(raw)))
        + payload
    )
