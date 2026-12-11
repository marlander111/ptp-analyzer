"""Name tables: known values named, unknown values reported as reserved, never an error."""

import pytest

from ptp_analyzer.codec import (
    Flag,
    MessageType,
    TlvType,
    clock_identity_text,
    describe_clock_accuracy,
    describe_clock_class,
    describe_time_source,
    message_label,
    message_type,
)
from ptp_analyzer.codec.enums import TWO_STEP_MASK, UNICAST_MASK


def test_message_labels() -> None:
    assert [member.label for member in MessageType] == [
        "Sync",
        "Delay_Req",
        "Pdelay_Req",
        "Pdelay_Resp",
        "Follow_Up",
        "Delay_Resp",
        "Pdelay_Resp_Follow_Up",
        "Announce",
        "Signaling",
        "Management",
    ]
    assert message_label(0xB) == "Announce"
    assert message_label(0xE) == "reserved (0xE)"
    assert message_type(0x9) is MessageType.DELAY_RESP
    assert message_type(0x4) is None


def test_event_messages() -> None:
    events = {member for member in MessageType if member.is_event}
    assert events == {MessageType.SYNC, MessageType.DELAY_REQ, MessageType.PDELAY_REQ, MessageType.PDELAY_RESP}


@pytest.mark.parametrize(
    ("value", "text"),
    [(0x21, "100 ns"), (0x22, "250 ns"), (0x17, "1 ps"), (0xFE, "unknown"), (0x55, "reserved (0x55)")],
)
def test_clock_accuracy(value: int, text: str) -> None:
    assert describe_clock_accuracy(value) == text


@pytest.mark.parametrize(
    ("value", "text"), [(0x20, "GNSS"), (0x40, "PTP"), (0xA0, "internal oscillator"), (0x77, "reserved (0x77)")]
)
def test_time_source(value: int, text: str) -> None:
    assert describe_time_source(value) == text


@pytest.mark.parametrize(
    ("value", "text"),
    [
        (6, "locked to primary reference"),
        (7, "holdover in specification"),
        (165, "T-BC/T-TSC holdover out of specification"),
        (248, "default (free-running)"),
        (250, "reserved or profile-specific"),
    ],
)
def test_clock_class(value: int, text: str) -> None:
    assert describe_clock_class(value) == text


def test_flags_and_tlv_types() -> None:
    assert int(Flag.TWO_STEP) == 0x0200
    assert int(Flag.UNICAST) == 0x0400
    assert int(TlvType.GRANT_UNICAST_TRANSMISSION) == 5


def test_clock_identity_text() -> None:
    assert clock_identity_text(bytes.fromhex("001b19fffe000001")) == "001b19.fffe.000001"


def test_flag_masks_are_plain_integers_of_their_flags() -> None:
    assert (TWO_STEP_MASK, UNICAST_MASK) == (Flag.TWO_STEP, Flag.UNICAST)
    assert type(TWO_STEP_MASK) is int
    assert type(UNICAST_MASK) is int
