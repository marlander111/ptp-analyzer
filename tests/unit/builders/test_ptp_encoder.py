"""Byte layout of the test encoder against IEEE 1588-2019 §13 (offsets written out by hand)."""

import struct

import pytest

from tests.builders import ptp

SOURCE = ptp.PortIdentity.from_mac("00:1b:19:ab:cd:ef", 3)


def test_port_identity_from_mac_and_text() -> None:
    assert SOURCE.clock_identity == bytes.fromhex("001b19fffeabcdef")
    assert SOURCE.encode() == bytes.fromhex("001b19fffeabcdef0003")
    assert SOURCE.text() == "001b19.fffe.abcdef-3"
    with pytest.raises(ValueError, match="MAC"):
        ptp.PortIdentity.from_mac("00:11")
    with pytest.raises(ValueError, match="8 octets"):
        ptp.PortIdentity(b"\x00" * 7)
    with pytest.raises(ValueError, match="16 bits"):
        ptp.PortIdentity(b"\x00" * 8, 70_000)


def test_header_layout() -> None:
    header = ptp.Header(
        ptp.MessageType.FOLLOW_UP,
        SOURCE,
        sequence_id=0x1234,
        domain=24,
        flags=ptp.Flag.UNICAST,
        correction_scaled=-1,
        log_message_interval=-4,
        major_sdo_id=1,
        minor_sdo_id=0x55,
        minor_version=1,
        message_type_specific=0xA0B0C0D0,
    )
    raw = ptp.encode(header, ptp.follow_up_body(0))
    assert len(raw) == 44
    assert raw[0] == 0x18  # majorSdoId 1, messageType 8
    assert raw[1] == 0x12  # minorVersionPTP 1, versionPTP 2
    assert struct.unpack(">H", raw[2:4])[0] == 44
    assert (raw[4], raw[5]) == (24, 0x55)
    assert raw[6:8] == b"\x04\x00"
    assert struct.unpack(">q", raw[8:16])[0] == -1
    assert struct.unpack(">I", raw[16:20])[0] == 0xA0B0C0D0
    assert raw[20:30] == SOURCE.encode()
    assert struct.unpack(">H", raw[30:32])[0] == 0x1234
    assert raw[32] == 2  # controlField Follow_Up
    assert struct.unpack(">b", raw[33:34])[0] == -4


@pytest.mark.parametrize(
    ("message_type", "control"),
    [
        (ptp.MessageType.SYNC, 0),
        (ptp.MessageType.DELAY_REQ, 1),
        (ptp.MessageType.DELAY_RESP, 3),
        (ptp.MessageType.MANAGEMENT, 4),
        (ptp.MessageType.ANNOUNCE, 5),
        (0x5, 5),
    ],
)
def test_control_field(message_type: int, control: int) -> None:
    assert ptp.encode(ptp.Header(message_type, SOURCE), b"")[32] == control


def test_message_length_override_and_sequence_wrap() -> None:
    raw = ptp.encode(
        ptp.Header(ptp.MessageType.SYNC, SOURCE, sequence_id=65_536 + 7), ptp.sync_body(), message_length=9
    )
    assert struct.unpack(">H", raw[2:4])[0] == 9
    assert struct.unpack(">H", raw[30:32])[0] == 7


def test_timestamp_encoding() -> None:
    assert ptp.timestamp(1_000_000_000_123) == (1000).to_bytes(6, "big") + struct.pack(">I", 123)
    assert ptp.timestamp(5, nanoseconds_override=1_500_000_000)[6:] == struct.pack(">I", 1_500_000_000)
    with pytest.raises(ValueError, match="48-bit"):
        ptp.timestamp(-1)
    assert ptp.correction_scaled(1.5) == 98_304


def test_announce_body_layout() -> None:
    fields = ptp.AnnounceFields(
        SOURCE.clock_identity,
        utc_offset=-2,
        priority1=1,
        clock_class=248,
        clock_accuracy=0xFE,
        offset_scaled_log_variance=0xFFFF,
        priority2=2,
        steps_removed=513,
        time_source=0xA0,
    )
    body = ptp.announce_body(fields)
    assert len(body) == 30
    assert struct.unpack(">h", body[10:12])[0] == -2
    assert body[12] == 0  # reserved
    assert (body[13], body[14], body[15]) == (1, 248, 0xFE)
    assert body[16:18] == b"\xff\xff"
    assert body[18] == 2
    assert body[19:27] == SOURCE.clock_identity
    assert struct.unpack(">H", body[27:29])[0] == 513
    assert body[29] == 0xA0


def test_bodies_with_port_identities_and_tlvs() -> None:
    requester = ptp.PortIdentity.from_mac("02:00:00:00:00:01")
    assert ptp.delay_resp_body(1, requester)[10:] == requester.encode()
    assert len(ptp.pdelay_req_body()) == 20
    assert ptp.pdelay_resp_body(1, requester)[10:] == requester.encode()
    assert ptp.pdelay_resp_follow_up_body(1, requester)[10:] == requester.encode()
    request = ptp.request_unicast_tlv(ptp.MessageType.SYNC, -4, 300)
    assert request == bytes.fromhex("0004 0006 00 fc 0000012c".replace(" ", ""))
    grant = ptp.grant_unicast_tlv(ptp.MessageType.ANNOUNCE, 0, 60)
    assert grant[:4] == bytes.fromhex("00050008")
    assert grant[4] == 0xB0
    signaling = ptp.signaling_body(requester, request)
    assert signaling[:10] == requester.encode()
    assert signaling[10:] == request
    management = ptp.management_body(ptp.ManagementFields(target=requester, action=1))
    assert management[:10] == requester.encode()
    assert management[12] == 1
    assert management[14:20] == bytes.fromhex("000100022000")


def test_message_bundle() -> None:
    message = ptp.Message(ptp.Header(ptp.MessageType.SYNC, SOURCE), ptp.sync_body(), extra=b"\x00\x00")
    assert len(message.encode()) == 46
