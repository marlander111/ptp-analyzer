"""PTPv2 decoder: golden vectors written from IEEE 1588-2019, every message type, boundaries, robustness."""

import contextlib
import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from ptp_analyzer.codec import (
    AnnounceBody,
    DecodeError,
    DecodeErrorReason,
    DelayRespBody,
    Flag,
    FollowUpBody,
    ManagementBody,
    MessageType,
    OriginBody,
    PdelayRespBody,
    PdelayRespFollowUpBody,
    PortIdentity,
    PtpTimestamp,
    ReservedBody,
    SignalingBody,
    Tlv,
    body_length,
    decode,
)
from tests.builders import ptp

GM = ptp.PortIdentity(bytes.fromhex("001b19fffe000001"), 1)
SLAVE = ptp.PortIdentity(bytes.fromhex("020000fffe000011"), 2)
T = 1_796_000_000 * 1_000_000_000 + 123_456_789

# Sync, two-step, domain 24, seq 0x1234, correction +1.5 ns, logInterval -4 — octet by octet from §13.3.
GOLDEN_SYNC = bytes.fromhex(
    "10"  # majorSdoId 1, messageType 0 (Sync)
    "02"  # minorVersionPTP 0, versionPTP 2
    "002c"  # messageLength 44
    "18"  # domainNumber 24
    "00"  # minorSdoId
    "0200"  # flagField: twoStepFlag
    "0000000000018000"  # correctionField 1.5 ns * 2^16
    "00000000"  # messageTypeSpecific
    "001b19fffe000001"
    "0001"  # sourcePortIdentity
    "1234"  # sequenceId
    "00"  # controlField
    "fc"  # logMessageInterval -4
    "00006b0cc900"
    "075bcd15"  # originTimestamp 1796000000 s 123456789 ns
)


def port(value: ptp.PortIdentity) -> PortIdentity:
    return PortIdentity(value.clock_identity, value.port_number)


def test_golden_sync() -> None:
    message = decode(GOLDEN_SYNC)
    header = message.header
    assert (header.major_sdo_id, header.message_type, header.minor_version, header.version) == (1, 0, 0, 2)
    assert (header.message_length, header.domain, header.minor_sdo_id) == (44, 24, 0)
    assert header.flags == Flag.TWO_STEP
    assert header.has(Flag.TWO_STEP)
    assert not header.has(Flag.UNICAST)
    assert header.correction_scaled == 98304
    assert header.source == port(GM)
    assert str(header.source) == "001b19.fffe.000001-1"
    assert (header.sequence_id, header.control_field, header.log_message_interval) == (0x1234, 0, -4)
    assert header.label == "Sync"
    assert message.body == OriginBody(PtpTimestamp(1_796_000_000, 123_456_789))
    assert message.tlvs == ()
    assert message.tlv_error is None


def encode(message_type: ptp.MessageType, body: bytes, **header: int) -> bytes:
    return ptp.encode(ptp.Header(message_type, GM, sequence_id=9, domain=24, **header), body)


def test_every_message_type() -> None:
    fields = ptp.AnnounceFields(GM.clock_identity, utc_offset=-3, clock_class=7, steps_removed=2, time_source=0x40)
    cases = [
        (ptp.MessageType.SYNC, ptp.sync_body(T), OriginBody(PtpTimestamp(T // 10**9, T % 10**9))),
        (ptp.MessageType.DELAY_REQ, ptp.delay_req_body(0), OriginBody(PtpTimestamp(0, 0))),
        (ptp.MessageType.PDELAY_REQ, ptp.pdelay_req_body(T), OriginBody(PtpTimestamp(T // 10**9, T % 10**9))),
        (
            ptp.MessageType.PDELAY_RESP,
            ptp.pdelay_resp_body(T, SLAVE),
            PdelayRespBody(PtpTimestamp(T // 10**9, T % 10**9), port(SLAVE)),
        ),
        (ptp.MessageType.FOLLOW_UP, ptp.follow_up_body(T), FollowUpBody(PtpTimestamp(T // 10**9, T % 10**9))),
        (
            ptp.MessageType.DELAY_RESP,
            ptp.delay_resp_body(T, SLAVE),
            DelayRespBody(PtpTimestamp(T // 10**9, T % 10**9), port(SLAVE)),
        ),
        (
            ptp.MessageType.PDELAY_RESP_FOLLOW_UP,
            ptp.pdelay_resp_follow_up_body(T, SLAVE),
            PdelayRespFollowUpBody(PtpTimestamp(T // 10**9, T % 10**9), port(SLAVE)),
        ),
        (
            ptp.MessageType.ANNOUNCE,
            ptp.announce_body(fields),
            AnnounceBody(PtpTimestamp(0, 0), -3, 128, 7, 0x21, 0x4E5D, 128, GM.clock_identity, 2, 0x40),
        ),
        (ptp.MessageType.SIGNALING, ptp.signaling_body(SLAVE, b""), SignalingBody(port(SLAVE))),
        (
            ptp.MessageType.MANAGEMENT,
            ptp.management_body(ptp.ManagementFields(SLAVE, action=0x21))[:14],
            ManagementBody(port(SLAVE), 1, 1, 1),
        ),
    ]
    for message_type, body, expected in cases:
        message = decode(encode(message_type, body))
        assert message.header.message_type == message_type
        assert message.body == expected, message_type
        assert body_length(message_type) == len(body) if message_type != ptp.MessageType.MANAGEMENT else 14


def test_announce_tlvs_and_signaling_tlvs() -> None:
    grant = ptp.grant_unicast_tlv(ptp.MessageType.SYNC, -4, 300)
    message = decode(encode(ptp.MessageType.SIGNALING, ptp.signaling_body(SLAVE, grant + ptp.tlv(0x8008, b"\x00\x00"))))
    assert message.tlvs == (Tlv(0x0005, grant[4:]), Tlv(0x8008, b"\x00\x00"))
    management = decode(encode(ptp.MessageType.MANAGEMENT, ptp.management_body(ptp.ManagementFields(SLAVE))))
    assert management.tlvs == (Tlv(0x0001, b"\x20\x00"),)


def test_padding_beyond_message_length_is_ignored() -> None:
    message = decode(GOLDEN_SYNC + b"\x00" * 16 + b"FCS!")
    assert message.header.message_length == 44
    assert message.tlvs == ()


@pytest.mark.parametrize(
    ("trailer", "error"),
    [
        (ptp.tlv(3, b"abcd")[:-1] + b"", "declares 4 octets, 3 remain"),
        (ptp.tlv(3, b"ab") + b"\x00", "1 trailing octet(s)"),
    ],
)
def test_malformed_tlvs_keep_the_message(trailer: bytes, error: str) -> None:
    message = decode(encode(ptp.MessageType.FOLLOW_UP, ptp.follow_up_body(T, trailer)))
    assert message.body == FollowUpBody(PtpTimestamp(T // 10**9, T % 10**9))
    assert message.tlv_error is not None
    assert error in message.tlv_error


def test_boundary_values() -> None:
    raw = encode(
        ptp.MessageType.FOLLOW_UP,
        ptp.follow_up_body(T, nanoseconds_override=1_999_999_999),
        correction_scaled=-(1 << 63),
        log_message_interval=0x7F,
        minor_version=1,
        major_sdo_id=0xF,
        minor_sdo_id=0xFF,
        flags=0xFFFF,
    )
    message = decode(raw)
    assert message.header.correction_scaled == -(1 << 63)
    assert message.header.log_message_interval == 127
    assert (message.header.minor_version, message.header.major_sdo_id, message.header.minor_sdo_id) == (1, 15, 255)
    assert isinstance(message.body, FollowUpBody)
    assert not message.body.precise_origin.valid
    assert message.body.precise_origin.nanoseconds == 1_999_999_999


def test_timestamps_beyond_int64_are_invalid() -> None:
    stamp = PtpTimestamp((1 << 48) - 1, 0)
    assert not stamp.valid
    assert PtpTimestamp(9_223_372_036, 854_775_807).valid
    assert not PtpTimestamp(9_223_372_036, 854_775_808).valid


def test_reserved_message_type_keeps_raw_body() -> None:
    message = decode(encode(0x5, b"\x01\x02\x03"))  # type: ignore[arg-type]
    assert message.body == ReservedBody(b"\x01\x02\x03")
    assert message.header.label == "reserved (0x5)"
    assert body_length(0x5) is None


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (b"", DecodeErrorReason.TRUNCATED),
        (b"\x00", DecodeErrorReason.TRUNCATED),
        (b"\x00\x01" + bytes(42), DecodeErrorReason.UNSUPPORTED_VERSION),
        (b"\x00\x03" + bytes(42), DecodeErrorReason.UNSUPPORTED_VERSION),
        (GOLDEN_SYNC[:30], DecodeErrorReason.TRUNCATED),
        (GOLDEN_SYNC[:40], DecodeErrorReason.TRUNCATED),
        (GOLDEN_SYNC[:2] + struct.pack(">H", 40) + GOLDEN_SYNC[4:], DecodeErrorReason.BAD_LENGTH),
        (GOLDEN_SYNC[:2] + struct.pack(">H", 20) + GOLDEN_SYNC[4:], DecodeErrorReason.BAD_LENGTH),
    ],
)
def test_decode_errors(raw: bytes, reason: DecodeErrorReason) -> None:
    with pytest.raises(DecodeError) as caught:
        decode(raw)
    assert caught.value.reason is reason
    assert caught.value.detail
    assert reason.description


@settings(max_examples=500, deadline=None)
@given(st.binary(max_size=120))
def test_random_bytes_only_raise_decode_error(raw: bytes) -> None:
    with contextlib.suppress(DecodeError):
        decode(raw)


@settings(max_examples=300, deadline=None)
@given(st.binary(min_size=32, max_size=120), st.sampled_from([t.value for t in MessageType] + [4, 5, 0xE]))
def test_random_bodies_behind_valid_headers(body: bytes, message_type: int) -> None:
    raw = bytes([message_type, 0x02]) + struct.pack(">H", len(body) + 2) + body
    with contextlib.suppress(DecodeError):
        assert decode(raw).header.message_type == message_type


@settings(max_examples=300, deadline=None)
@given(
    message_type=st.sampled_from(list(ptp.MessageType)),
    sequence=st.integers(0, 0xFFFF),
    domain=st.integers(0, 255),
    correction=st.integers(-(1 << 63), (1 << 63) - 1),
    interval=st.integers(-128, 127),
    flags=st.integers(0, 0xFFFF),
    seconds=st.integers(0, (1 << 48) - 1),
    nanos=st.integers(0, 999_999_999),
)
def test_round_trip_with_test_encoder(  # noqa: PLR0917 - one parameter per hypothesis strategy
    message_type: ptp.MessageType,
    sequence: int,
    domain: int,
    correction: int,
    interval: int,
    flags: int,
    seconds: int,
    nanos: int,
) -> None:
    stamp = seconds * 10**9 + nanos
    bodies = {
        ptp.MessageType.SYNC: ptp.sync_body(stamp),
        ptp.MessageType.DELAY_REQ: ptp.delay_req_body(stamp),
        ptp.MessageType.PDELAY_REQ: ptp.pdelay_req_body(stamp),
        ptp.MessageType.PDELAY_RESP: ptp.pdelay_resp_body(stamp, SLAVE),
        ptp.MessageType.FOLLOW_UP: ptp.follow_up_body(stamp),
        ptp.MessageType.DELAY_RESP: ptp.delay_resp_body(stamp, SLAVE),
        ptp.MessageType.PDELAY_RESP_FOLLOW_UP: ptp.pdelay_resp_follow_up_body(stamp, SLAVE),
        ptp.MessageType.ANNOUNCE: ptp.announce_body(ptp.AnnounceFields(GM.clock_identity, origin_ns=stamp)),
        ptp.MessageType.SIGNALING: ptp.signaling_body(SLAVE, b""),
        ptp.MessageType.MANAGEMENT: ptp.management_body(ptp.ManagementFields(SLAVE)),
    }
    header = ptp.Header(message_type, GM, sequence, domain, flags, correction, interval)
    message = decode(ptp.encode(header, bodies[message_type]))
    decoded = message.header
    assert (decoded.message_type, decoded.sequence_id, decoded.domain) == (message_type, sequence, domain)
    assert (decoded.correction_scaled, decoded.log_message_interval, decoded.flags) == (correction, interval, flags)
    timestamp = getattr(message.body, "origin", None) or getattr(message.body, "precise_origin", None)
    for name in ("receive", "request_receipt", "response_origin"):
        timestamp = timestamp or getattr(message.body, name, None)
    if timestamp is not None:
        assert timestamp.total_ns == stamp
