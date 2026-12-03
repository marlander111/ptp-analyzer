"""Frames and decoded messages for stream-layer tests, built with the test encoder."""

from ptp_analyzer.capture import Frame, Transport
from ptp_analyzer.codec import decode
from ptp_analyzer.streams import StreamBuilder
from tests.builders import ptp

GM = ptp.PortIdentity(bytes.fromhex("001b19fffe000001"), 1)
SLAVE = ptp.PortIdentity(bytes.fromhex("020000fffe000011"), 1)
SLAVE2 = ptp.PortIdentity(bytes.fromhex("020000fffe000012"), 1)
MAC = bytes.fromhex("001b19000001")


L2_DST = bytes.fromhex("011b19000000")


def frame(
    number: int,
    capture_ns: int,
    payload: bytes,
    *,
    src_mac: bytes = MAC,
    dst_mac: bytes = L2_DST,
    vlan_ids: tuple[int, ...] = (),
    transport: Transport = Transport.L2,
    src_ip: bytes | None = None,
    dst_ip: bytes | None = None,
) -> Frame:
    return Frame(
        number, capture_ns, 0, src_mac, dst_mac, vlan_ids, transport, src_ip, dst_ip, None, None, payload, len(payload)
    )


def message(
    kind: int,
    body: bytes,
    sequence: int = 0,
    *,
    flags: int = 0,
    log_message_interval: int = 0,
    source: ptp.PortIdentity = GM,
    domain: int = 24,
) -> bytes:
    """Encode one message from ``source`` (default: the grandmaster port)."""
    header = ptp.Header(kind, source, sequence, domain, flags, log_message_interval=log_message_interval)
    return ptp.encode(header, body)


def add(
    builder: StreamBuilder,
    number: int,
    payload: bytes,
    capture_ns: int | None = None,
    *,
    src_mac: bytes = MAC,
    dst_mac: bytes = L2_DST,
    vlan_ids: tuple[int, ...] = (),
    transport: Transport = Transport.L2,
    src_ip: bytes | None = None,
    dst_ip: bytes | None = None,
) -> None:
    moment = number * 1_000_000 if capture_ns is None else capture_ns
    item = frame(
        number,
        moment,
        payload,
        src_mac=src_mac,
        dst_mac=dst_mac,
        vlan_ids=vlan_ids,
        transport=transport,
        src_ip=src_ip,
        dst_ip=dst_ip,
    )
    builder.add(item, decode(payload))
