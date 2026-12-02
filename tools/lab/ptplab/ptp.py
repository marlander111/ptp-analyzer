"""Minimal PTPv2 frame parser and patch helpers for the lab tool.

Independent from the analyzer's codec on purpose: the lab tool must be able to verify
the corpus without trusting the code under test.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum

ETH_P_8021Q = 0x8100
ETH_P_8021AD = 0x88A8
ETH_P_QINQ_OLD = 0x9100
ETH_P_IPV4 = 0x0800
ETH_P_IPV6 = 0x86DD
ETH_P_PTP = 0x88F7
PTP_EVENT_PORT = 319
PTP_GENERAL_PORT = 320
PTP_HEADER_LEN = 34
_VLAN_TPIDS = (ETH_P_8021Q, ETH_P_8021AD, ETH_P_QINQ_OLD)
_IPV6_EXTENSIONS = (0, 43, 60)  # Hop-by-Hop, Routing, Destination Options


class MsgType(IntEnum):
    SYNC = 0x0
    DELAY_REQ = 0x1
    PDELAY_REQ = 0x2
    PDELAY_RESP = 0x3
    FOLLOW_UP = 0x8
    DELAY_RESP = 0x9
    PDELAY_RESP_FOLLOW_UP = 0xA
    ANNOUNCE = 0xB
    SIGNALING = 0xC
    MANAGEMENT = 0xD


# Messages whose body starts with a 10-byte timestamp.
_TIMESTAMP_BODY = {
    MsgType.SYNC,
    MsgType.DELAY_REQ,
    MsgType.PDELAY_REQ,
    MsgType.PDELAY_RESP,
    MsgType.FOLLOW_UP,
    MsgType.DELAY_RESP,
    MsgType.PDELAY_RESP_FOLLOW_UP,
    MsgType.ANNOUNCE,
}
_REQUESTING_PORT = {MsgType.DELAY_RESP, MsgType.PDELAY_RESP, MsgType.PDELAY_RESP_FOLLOW_UP}


@dataclass(frozen=True, slots=True)
class AnnounceBody:
    utc_offset: int
    priority1: int
    clock_class: int
    clock_accuracy: int
    offset_scaled_log_variance: int
    priority2: int
    grandmaster_identity: str
    steps_removed: int
    time_source: int


@dataclass(frozen=True, slots=True)
class PtpFrame:
    transport: str  # "L2" | "UDPv4" | "UDPv6"
    vlan_ids: tuple[int, ...]
    src_mac: str
    dst_mac: str
    src_ip: str | None
    dst_ip: str | None
    ptp_offset: int
    message_type: int
    major_sdo_id: int
    version: int
    message_length: int
    domain: int
    flags: int
    correction_scaled: int
    source_port_identity: str
    sequence_id: int
    log_interval: int
    timestamp_ns: int | None
    requesting_port_identity: str | None
    announce: AnnounceBody | None

    @property
    def two_step(self) -> bool:
        return bool(self.flags & 0x0200)

    @property
    def time_traceable(self) -> bool:
        return bool(self.flags & 0x0010)

    @property
    def frequency_traceable(self) -> bool:
        return bool(self.flags & 0x0020)

    @property
    def correction_ns(self) -> float:
        return self.correction_scaled / 65536.0


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def _port_identity(raw: bytes) -> str:
    clock_id = raw[:8].hex()
    (port,) = struct.unpack(">H", raw[8:10])
    return f"{clock_id[:6]}.{clock_id[6:10]}.{clock_id[10:]}-{port}"


def _timestamp(raw: bytes) -> int:
    seconds = int.from_bytes(raw[:6], "big")
    nanos = int.from_bytes(raw[6:10], "big")
    return seconds * 1_000_000_000 + nanos


def _ipv4(raw: bytes) -> str:
    return ".".join(str(byte) for byte in raw)


def _ipv6(raw: bytes) -> str:
    groups = [f"{(raw[i] << 8) | raw[i + 1]:x}" for i in range(0, 16, 2)]
    return ":".join(groups)


def _locate_ptp(data: bytes) -> tuple[str, tuple[int, ...], int, str | None, str | None] | None:
    """Return (transport, vlan_ids, ptp_offset, src_ip, dst_ip) or None for non-PTP frames."""
    if len(data) < 14:
        return None
    offset = 12
    vlan_ids: list[int] = []
    (ethertype,) = struct.unpack(">H", data[offset : offset + 2])
    while ethertype in _VLAN_TPIDS:
        if len(data) < offset + 6:
            return None
        (tci,) = struct.unpack(">H", data[offset + 2 : offset + 4])
        vlan_ids.append(tci & 0x0FFF)
        offset += 4
        (ethertype,) = struct.unpack(">H", data[offset : offset + 2])
    offset += 2
    if ethertype == ETH_P_PTP:
        return "L2", tuple(vlan_ids), offset, None, None
    if ethertype == ETH_P_IPV4:
        if len(data) < offset + 20:
            return None
        ihl = (data[offset] & 0x0F) * 4
        proto = data[offset + 9]
        frag = struct.unpack(">H", data[offset + 6 : offset + 8])[0] & 0x3FFF
        if proto != 17 or frag:
            return None
        src, dst = _ipv4(data[offset + 12 : offset + 16]), _ipv4(data[offset + 16 : offset + 20])
        udp = offset + ihl
        transport = "UDPv4"
    elif ethertype == ETH_P_IPV6:
        if len(data) < offset + 40:
            return None
        src, dst = _ipv6(data[offset + 8 : offset + 24]), _ipv6(data[offset + 24 : offset + 40])
        next_header, udp = data[offset + 6], offset + 40
        while next_header in _IPV6_EXTENSIONS:
            if len(data) < udp + 2:
                return None
            next_header, udp = data[udp], udp + (data[udp + 1] + 1) * 8
        if next_header != 17:
            return None
        transport = "UDPv6"
    else:
        return None
    if len(data) < udp + 8:
        return None
    _, dport = struct.unpack(">HH", data[udp : udp + 4])
    if dport not in (PTP_EVENT_PORT, PTP_GENERAL_PORT):
        return None
    return transport, tuple(vlan_ids), udp + 8, src, dst


def parse_frame(data: bytes) -> PtpFrame | None:
    """Parse an Ethernet frame. Returns None if it is not a decodable PTPv2 message."""
    located = _locate_ptp(data)
    if located is None:
        return None
    transport, vlan_ids, off, src_ip, dst_ip = located
    if len(data) < off + PTP_HEADER_LEN:
        return None
    header = data[off : off + PTP_HEADER_LEN]
    major_sdo = header[0] >> 4
    msg_type = header[0] & 0x0F
    version = header[1] & 0x0F
    (msg_len,) = struct.unpack(">H", header[2:4])
    if version != 2 or msg_len < PTP_HEADER_LEN or len(data) < off + msg_len:
        return None
    domain = header[4]
    (flags,) = struct.unpack(">H", header[6:8])
    (correction,) = struct.unpack(">q", header[8:16])
    spi = _port_identity(header[20:30])
    (seq,) = struct.unpack(">H", header[30:32])
    log_interval = struct.unpack(">b", header[33:34])[0]
    body = data[off + PTP_HEADER_LEN : off + msg_len]
    timestamp_ns: int | None = None
    requesting: str | None = None
    announce: AnnounceBody | None = None
    try:
        kind = MsgType(msg_type)
    except ValueError:
        kind = None
    if kind in _TIMESTAMP_BODY and len(body) >= 10:
        timestamp_ns = _timestamp(body[:10])
    if kind in _REQUESTING_PORT and len(body) >= 20:
        requesting = _port_identity(body[10:20])
    if kind is MsgType.ANNOUNCE and len(body) >= 30:
        (utc_offset,) = struct.unpack(">h", body[10:12])
        announce = AnnounceBody(
            utc_offset=utc_offset,
            priority1=body[13],
            clock_class=body[14],
            clock_accuracy=body[15],
            offset_scaled_log_variance=struct.unpack(">H", body[16:18])[0],
            priority2=body[18],
            grandmaster_identity=body[19:27].hex(),
            steps_removed=struct.unpack(">H", body[27:29])[0],
            time_source=body[29],
        )
    return PtpFrame(
        transport=transport,
        vlan_ids=vlan_ids,
        src_mac=_mac(data[6:12]),
        dst_mac=_mac(data[0:6]),
        src_ip=src_ip,
        dst_ip=dst_ip,
        ptp_offset=off,
        message_type=msg_type,
        major_sdo_id=major_sdo,
        version=version,
        message_length=msg_len,
        domain=domain,
        flags=flags,
        correction_scaled=correction,
        source_port_identity=spi,
        sequence_id=seq,
        log_interval=log_interval,
        timestamp_ns=timestamp_ns,
        requesting_port_identity=requesting,
        announce=announce,
    )


def _ones_complement_sum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(int(word) for word in struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def udp6_checksum(src: bytes, dst: bytes, udp_segment: bytes) -> int:
    pseudo = src + dst + struct.pack(">I", len(udp_segment)) + b"\x00\x00\x00\x11"
    checksum = 0xFFFF - _ones_complement_sum(pseudo + udp_segment)
    return checksum or 0xFFFF


def ipv4_to_ipv6_multicast_frame(data: bytes) -> bytes | None:
    """Re-encapsulate an untagged UDPv4 PTP frame as UDPv6 (PTP payload unchanged).

    Multicast 224.0.1.129 maps to ff0e::181 (MAC 33:33:00:00:01:81); 224.0.0.107 maps to
    ff02::6b (MAC 33:33:00:00:00:6b). Unicast/other addresses map to fd00::<ipv4 bytes>.
    Source addresses map to fe80::<src mac EUI-64>-like link-local derived from the IPv4.
    """
    located = _locate_ptp(data)
    if located is None or located[0] != "UDPv4" or located[1]:
        return None
    ip_off = 14
    ihl = (data[ip_off] & 0x0F) * 4
    udp_off = ip_off + ihl
    sport, dport, udp_len = struct.unpack(">HHH", data[udp_off : udp_off + 6])
    payload = data[udp_off + 8 : udp_off + udp_len]
    src4, dst4 = data[ip_off + 12 : ip_off + 16], data[ip_off + 16 : ip_off + 20]
    special = {
        bytes([224, 0, 1, 129]): (bytes.fromhex("ff0e0000000000000000000000000181"), "333300000181"),
        bytes([224, 0, 0, 107]): (bytes.fromhex("ff02000000000000000000000000006b"), "33330000006b"),
    }
    if dst4 in special:
        dst6, dst_mac_hex = special[dst4]
        dst_mac = bytes.fromhex(dst_mac_hex)
    else:
        dst6 = bytes.fromhex("fd000000000000000000000000") + dst4[1:]
        dst_mac = data[0:6]
    src6 = bytes.fromhex("fd000000000000000000000000") + src4[1:]
    udp_wo_csum = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    checksum = udp6_checksum(src6, dst6, udp_wo_csum)
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), checksum) + payload
    hop_limit = 1 if dst6[:2] == b"\xff\x02" else 64
    ipv6 = struct.pack(">IHBB", 0x60000000, len(udp), 17, hop_limit) + src6 + dst6
    return dst_mac + data[6:12] + struct.pack(">H", ETH_P_IPV6) + ipv6 + udp
