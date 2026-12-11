"""PTPv2.x enumerations and name tables (IEEE 1588-2019, ITU-T G.8275.1/G.8275.2).

Values outside the tables are never an error: ``describe_*`` returns ``"reserved (0x..)"``.
"""

from __future__ import annotations

from enum import IntEnum, IntFlag


class MessageType(IntEnum):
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

    @property
    def label(self) -> str:
        return _MESSAGE_LABELS[self]

    @property
    def is_event(self) -> bool:
        return self.value < 0x8


_MESSAGE_LABELS = {
    MessageType.SYNC: "Sync",
    MessageType.DELAY_REQ: "Delay_Req",
    MessageType.PDELAY_REQ: "Pdelay_Req",
    MessageType.PDELAY_RESP: "Pdelay_Resp",
    MessageType.FOLLOW_UP: "Follow_Up",
    MessageType.DELAY_RESP: "Delay_Resp",
    MessageType.PDELAY_RESP_FOLLOW_UP: "Pdelay_Resp_Follow_Up",
    MessageType.ANNOUNCE: "Announce",
    MessageType.SIGNALING: "Signaling",
    MessageType.MANAGEMENT: "Management",
}
_MESSAGE_TYPES = {member.value: member for member in MessageType}


def message_label(value: int) -> str:
    """``"Sync"`` … or ``"reserved (0x5)"`` for the reserved message types."""
    member = _MESSAGE_TYPES.get(value)
    return member.label if member is not None else f"reserved (0x{value:X})"


def message_type(value: int) -> MessageType | None:
    return _MESSAGE_TYPES.get(value)


class Flag(IntFlag):
    """flagField as a 16-bit value: octet 0 is the high byte (1588-2019 Table 37)."""

    LEAP_61 = 0x0001
    LEAP_59 = 0x0002
    CURRENT_UTC_OFFSET_VALID = 0x0004
    PTP_TIMESCALE = 0x0008
    TIME_TRACEABLE = 0x0010
    FREQUENCY_TRACEABLE = 0x0020
    SYNCHRONIZATION_UNCERTAIN = 0x0040
    ALTERNATE_MASTER = 0x0100
    TWO_STEP = 0x0200
    UNICAST = 0x0400
    PROFILE_SPECIFIC_1 = 0x2000
    PROFILE_SPECIFIC_2 = 0x4000
    SECURITY = 0x8000


TWO_STEP_MASK = int(Flag.TWO_STEP)
"""``Flag.TWO_STEP`` as a plain ``int``: bit tests in per-message loops avoid ``IntFlag`` object creation."""
UNICAST_MASK = int(Flag.UNICAST)
"""``Flag.UNICAST`` as a plain ``int`` (see :data:`TWO_STEP_MASK`)."""


class TlvType(IntEnum):
    MANAGEMENT = 0x0001
    MANAGEMENT_ERROR_STATUS = 0x0002
    ORGANIZATION_EXTENSION = 0x0003
    REQUEST_UNICAST_TRANSMISSION = 0x0004
    GRANT_UNICAST_TRANSMISSION = 0x0005
    CANCEL_UNICAST_TRANSMISSION = 0x0006
    ACKNOWLEDGE_CANCEL_UNICAST_TRANSMISSION = 0x0007
    PATH_TRACE = 0x0008
    ALTERNATE_TIME_OFFSET_INDICATOR = 0x0009
    ENHANCED_ACCURACY_METRICS = 0x400B
    PAD = 0x8008


LOG_INTERVAL_UNSPECIFIED = 0x7F

CLOCK_ACCURACY: dict[int, str] = {
    0x17: "1 ps",
    0x18: "2.5 ps",
    0x19: "10 ps",
    0x1A: "25 ps",
    0x1B: "100 ps",
    0x1C: "250 ps",
    0x1D: "1 ns",
    0x1E: "2.5 ns",
    0x1F: "10 ns",
    0x20: "25 ns",
    0x21: "100 ns",
    0x22: "250 ns",
    0x23: "1 µs",
    0x24: "2.5 µs",
    0x25: "10 µs",
    0x26: "25 µs",
    0x27: "100 µs",
    0x28: "250 µs",
    0x29: "1 ms",
    0x2A: "2.5 ms",
    0x2B: "10 ms",
    0x2C: "25 ms",
    0x2D: "100 ms",
    0x2E: "250 ms",
    0x2F: "1 s",
    0x30: "10 s",
    0x31: "> 10 s",
    0xFE: "unknown",
}

TIME_SOURCE: dict[int, str] = {
    0x10: "atomic clock",
    0x20: "GNSS",
    0x30: "terrestrial radio",
    0x39: "serial time code",
    0x40: "PTP",
    0x50: "NTP",
    0x60: "hand set",
    0x90: "other",
    0xA0: "internal oscillator",
}

CLOCK_CLASS: dict[int, str] = {
    6: "locked to primary reference",
    7: "holdover in specification",
    13: "locked to application-specific time",
    14: "holdover in specification (application-specific)",
    52: "degradation alternative A",
    58: "degradation alternative A (application-specific)",
    135: "T-BC/T-TSC holdover in specification",
    140: "holdover out of specification, category 1",
    150: "holdover out of specification, category 2",
    160: "holdover out of specification, category 3",
    165: "T-BC/T-TSC holdover out of specification",
    187: "degradation alternative B",
    193: "degradation alternative B (application-specific)",
    248: "default (free-running)",
    255: "slave-only",
}


def _describe(table: dict[int, str], value: int) -> str:
    name = table.get(value)
    return name if name is not None else f"reserved (0x{value:02X})"


def describe_clock_accuracy(value: int) -> str:
    """``0x21`` → ``"100 ns"``; unknown → ``"reserved (0x55)"``."""
    return _describe(CLOCK_ACCURACY, value)


def describe_time_source(value: int) -> str:
    return _describe(TIME_SOURCE, value)


def describe_clock_class(value: int) -> str:
    name = CLOCK_CLASS.get(value)
    return name if name is not None else "reserved or profile-specific"
