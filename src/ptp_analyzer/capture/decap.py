"""Link/network/transport decapsulation down to the PTP payload (design §7.1).

Ethernet II and Linux cooked v1/v2, then any number of 802.1Q/802.1ad/QinQ tags, then EtherType
0x88F7 or IPv4/IPv6 (extension headers walked) carrying UDP on the PTP ports. Every packet ends
either as a :class:`Frame` or as a :class:`SkipReason`; nothing is dropped silently.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ptp_analyzer.capture.records import LinkType, RawPacket
from ptp_analyzer.model.time import TimestampNs

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
ETHERTYPE_PTP = 0x88F7
VLAN_TPIDS = frozenset({0x8100, 0x88A8, 0x9100})
PTP_UDP_PORTS = frozenset({319, 320})

_IP_PROTO_UDP = 17
_IPV6_FRAGMENT = 44
_IPV6_AH = 51
_IPV6_SKIPPABLE = frozenset({0, 43, 60, 135, 139, 140})  # hop-by-hop, routing, dest. options, mobility, HIP, shim6
_SLL_HEADER = 16
_SLL2_HEADER = 20
_ETHERNET_HEADER = 14
_IPV4_MIN_HEADER = 20
_IPV6_HEADER = 40
_UDP_HEADER = 8
_MAC_LENGTH = 6
_IP_VERSION_4 = 4
_IP_VERSION_6 = 6


class Transport(StrEnum):
    L2 = "L2"
    UDPV4 = "UDPv4"
    UDPV6 = "UDPv6"


class SkipReason(StrEnum):
    """Why a packet was not analysed as PTP (stable identifiers, used in reports)."""

    NON_PTP = "non_ptp"
    UNSUPPORTED_LINKTYPE = "unsupported_linktype"
    IP_FRAGMENT = "ip_fragment"
    TRUNCATED = "truncated"
    MALFORMED = "malformed"
    NO_TIMESTAMP = "no_timestamp"

    @property
    def description(self) -> str:
        return _SKIP_DESCRIPTIONS[self]


_SKIP_DESCRIPTIONS = {
    SkipReason.NON_PTP: "non-PTP traffic",
    SkipReason.UNSUPPORTED_LINKTYPE: "unsupported link type",
    SkipReason.IP_FRAGMENT: "IP fragment (not reassembled)",
    SkipReason.TRUNCATED: "headers cut by snaplen",
    SkipReason.MALFORMED: "malformed link/IP/UDP header",
    SkipReason.NO_TIMESTAMP: "no usable capture timestamp",
}


@dataclass(frozen=True, slots=True)
class Frame:
    """A packet carrying a PTP payload. Addresses are raw bytes (``None`` when the link layer lacks them)."""

    frame_no: int
    capture_ns: TimestampNs
    interface_id: int
    src_mac: bytes | None
    dst_mac: bytes | None
    vlan_ids: tuple[int, ...]
    transport: Transport
    src_ip: bytes | None
    dst_ip: bytes | None
    src_port: int | None
    dst_port: int | None
    payload: bytes
    original_length: int


class _Skip(Exception):  # noqa: N818 - internal control flow, not an error
    def __init__(self, reason: SkipReason) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class _Link:
    dst_mac: bytes | None
    src_mac: bytes | None
    vlans: tuple[int, ...]
    ethertype: int
    offset: int


@dataclass(frozen=True, slots=True)
class _Network:
    transport: Transport
    src_ip: bytes
    dst_ip: bytes
    udp_offset: int


def _need(packet: RawPacket, end: int) -> None:
    """Raise unless ``end`` octets are present: TRUNCATED when snaplen cut the packet, else MALFORMED."""
    if end > len(packet.data):
        raise _Skip(SkipReason.TRUNCATED if len(packet.data) < packet.original_length else SkipReason.MALFORMED)


def _u16(data: bytes, offset: int) -> int:
    return (data[offset] << 8) | data[offset + 1]


def _link(packet: RawPacket) -> _Link:
    data = packet.data
    dst_mac: bytes | None
    src_mac: bytes | None
    if packet.linktype == LinkType.ETHERNET:
        _need(packet, _ETHERNET_HEADER)
        dst_mac, src_mac, ethertype, offset = data[0:6], data[6:12], _u16(data, 12), _ETHERNET_HEADER
    elif packet.linktype == LinkType.LINUX_SLL:
        _need(packet, _SLL_HEADER)
        dst_mac, ethertype, offset = None, _u16(data, 14), _SLL_HEADER
        src_mac = data[6:12] if _u16(data, 4) == _MAC_LENGTH else None
    elif packet.linktype == LinkType.LINUX_SLL2:
        _need(packet, _SLL2_HEADER)
        dst_mac, ethertype, offset = None, _u16(data, 0), _SLL2_HEADER
        src_mac = data[12:18] if data[11] == _MAC_LENGTH else None
    else:
        raise _Skip(SkipReason.UNSUPPORTED_LINKTYPE)
    vlans: list[int] = []
    while ethertype in VLAN_TPIDS:
        _need(packet, offset + 4)
        vlans.append(_u16(data, offset) & 0x0FFF)
        ethertype = _u16(data, offset + 2)
        offset += 4
    return _Link(dst_mac, src_mac, tuple(vlans), ethertype, offset)


def _ports_match(data: bytes, offset: int, udp_ports: frozenset[int]) -> bool:
    return _u16(data, offset + 2) in udp_ports or _u16(data, offset) in udp_ports


def _ipv4(packet: RawPacket, offset: int, udp_ports: frozenset[int]) -> _Network:
    data = packet.data
    _need(packet, offset + _IPV4_MIN_HEADER)
    header_length = (data[offset] & 0x0F) * 4
    if data[offset] >> 4 != _IP_VERSION_4 or header_length < _IPV4_MIN_HEADER:
        raise _Skip(SkipReason.MALFORMED)
    if _u16(data, offset + 2) < header_length:
        raise _Skip(SkipReason.MALFORMED)
    flags_fragment = _u16(data, offset + 6)
    if flags_fragment & 0x1FFF:  # not the first fragment: transport header absent
        raise _Skip(SkipReason.IP_FRAGMENT)
    if data[offset + 9] != _IP_PROTO_UDP:
        raise _Skip(SkipReason.NON_PTP)
    udp_offset = offset + header_length
    if flags_fragment & 0x2000:  # first fragment of a larger datagram
        known = udp_offset + 4 <= len(data)
        raise _Skip(
            SkipReason.NON_PTP if known and not _ports_match(data, udp_offset, udp_ports) else SkipReason.IP_FRAGMENT
        )
    return _Network(Transport.UDPV4, data[offset + 12 : offset + 16], data[offset + 16 : offset + 20], udp_offset)


def _ipv6(packet: RawPacket, offset: int, udp_ports: frozenset[int]) -> _Network:
    data = packet.data
    _need(packet, offset + _IPV6_HEADER)
    if data[offset] >> 4 != _IP_VERSION_6:
        raise _Skip(SkipReason.MALFORMED)
    next_header, position = data[offset + 6], offset + _IPV6_HEADER
    while next_header != _IP_PROTO_UDP:  # every extension header is >= 8 octets: bounded by the packet size
        if next_header == _IPV6_FRAGMENT:
            next_header, position = _ipv6_fragment(packet, position, udp_ports)
        elif next_header in _IPV6_SKIPPABLE or next_header == _IPV6_AH:
            _need(packet, position + 2)
            unit, extra = (4, 2) if next_header == _IPV6_AH else (8, 1)
            next_header, position = data[position], position + (data[position + 1] + extra) * unit
            _need(packet, position)
        else:
            raise _Skip(SkipReason.NON_PTP)
    return _Network(Transport.UDPV6, data[offset + 8 : offset + 24], data[offset + 24 : offset + 40], position)


def _ipv6_fragment(packet: RawPacket, position: int, udp_ports: frozenset[int]) -> tuple[int, int]:
    """Continue past an atomic fragment header; raise for a real fragment."""
    data = packet.data
    _need(packet, position + 8)
    fragment = _u16(data, position + 2)
    if fragment & 0xFFF8 or data[position] != _IP_PROTO_UDP:
        raise _Skip(SkipReason.IP_FRAGMENT)
    if fragment & 1:
        udp_offset = position + 8
        known = udp_offset + 4 <= len(data)
        raise _Skip(
            SkipReason.NON_PTP if known and not _ports_match(data, udp_offset, udp_ports) else SkipReason.IP_FRAGMENT
        )
    return data[position], position + 8


def _udp_payload(packet: RawPacket, network: _Network, udp_ports: frozenset[int]) -> tuple[int, int, bytes]:
    data, offset = packet.data, network.udp_offset
    _need(packet, offset + _UDP_HEADER)
    if not _ports_match(data, offset, udp_ports):
        raise _Skip(SkipReason.NON_PTP)
    length = _u16(data, offset + 4)
    if length == 0 and network.transport is Transport.UDPV6:  # jumbogram: payload runs to the end
        end = len(data)
    elif length < _UDP_HEADER:
        raise _Skip(SkipReason.MALFORMED)
    else:
        end = offset + length
    return _u16(data, offset), _u16(data, offset + 2), data[offset + _UDP_HEADER : end]


def _frame(packet: RawPacket, link: _Link, udp_ports: frozenset[int]) -> Frame:
    if link.ethertype == ETHERTYPE_PTP:
        network = None
        ports: tuple[int | None, int | None] = (None, None)
        payload = packet.data[link.offset :]
    else:
        if link.ethertype == ETHERTYPE_IPV4:
            network = _ipv4(packet, link.offset, udp_ports)
        elif link.ethertype == ETHERTYPE_IPV6:
            network = _ipv6(packet, link.offset, udp_ports)
        else:
            raise _Skip(SkipReason.NON_PTP)
        src_port, dst_port, payload = _udp_payload(packet, network, udp_ports)
        ports = (src_port, dst_port)
    if packet.capture_ns is None:
        raise _Skip(SkipReason.NO_TIMESTAMP)
    return Frame(
        packet.frame_no,
        packet.capture_ns,
        packet.interface_id,
        link.src_mac,
        link.dst_mac,
        link.vlans,
        Transport.L2 if network is None else network.transport,
        None if network is None else network.src_ip,
        None if network is None else network.dst_ip,
        ports[0],
        ports[1],
        payload,
        packet.original_length,
    )


def decapsulate(packet: RawPacket, udp_ports: frozenset[int] = PTP_UDP_PORTS) -> Frame | SkipReason:
    """Return the PTP-carrying :class:`Frame` or the reason the packet is skipped."""
    try:
        return _frame(packet, _link(packet), udp_ports)
    except _Skip as skip:
        return skip.reason
