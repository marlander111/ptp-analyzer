"""Built-in PTP profiles (design §7.4). P2 carries the identification data; checks and thresholds follow in P3."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ptp_analyzer.capture.decap import Transport


class DelayMechanism(StrEnum):
    E2E = "end-to-end"
    P2P = "peer-to-peer"


@dataclass(frozen=True, slots=True)
class Profile:
    name: str
    title: str
    delay_mechanism: DelayMechanism
    transports: frozenset[Transport]
    domain_min: int
    domain_max: int
    default_domain: int
    major_sdo_id: int
    l2_destinations: frozenset[bytes]
    unicast: bool
    """Unicast message transmission is the profile's normal mode."""

    def domain_in_range(self, domain: int) -> bool:
        return self.domain_min <= domain <= self.domain_max


MAC_PTP_FORWARDABLE = bytes.fromhex("011b19000000")
MAC_PTP_NON_FORWARDABLE = bytes.fromhex("0180c200000e")
_UDP = frozenset({Transport.UDPV4, Transport.UDPV6})
_ANY = frozenset(Transport)

DEFAULT_E2E = Profile(
    "default-e2e",
    "IEEE 1588 default delay request-response profile",
    DelayMechanism.E2E,
    _ANY,
    0,
    127,
    0,
    0,
    frozenset({MAC_PTP_FORWARDABLE}),
    unicast=False,
)
DEFAULT_P2P = Profile(
    "default-p2p",
    "IEEE 1588 default peer-to-peer profile",
    DelayMechanism.P2P,
    _ANY,
    0,
    127,
    0,
    0,
    frozenset({MAC_PTP_NON_FORWARDABLE, MAC_PTP_FORWARDABLE}),
    unicast=False,
)
G8275_1 = Profile(
    "g8275.1",
    "ITU-T G.8275.1 telecom profile, full timing support",
    DelayMechanism.E2E,
    frozenset({Transport.L2}),
    24,
    43,
    24,
    0,
    frozenset({MAC_PTP_FORWARDABLE, MAC_PTP_NON_FORWARDABLE}),
    unicast=False,
)
G8275_2 = Profile(
    "g8275.2",
    "ITU-T G.8275.2 telecom profile, partial timing support (unicast IP)",
    DelayMechanism.E2E,
    _UDP,
    44,
    63,
    44,
    0,
    frozenset(),
    unicast=True,
)
GPTP = Profile(
    "gptp",
    "IEEE 802.1AS generalized PTP",
    DelayMechanism.P2P,
    frozenset({Transport.L2}),
    0,
    127,
    0,
    1,
    frozenset({MAC_PTP_NON_FORWARDABLE}),
    unicast=False,
)

BUILTIN_PROFILES: tuple[Profile, ...] = (G8275_1, G8275_2, GPTP, DEFAULT_E2E, DEFAULT_P2P)
"""Also the tie-break order of the profile suggestion."""


def profile_by_name(name: str) -> Profile:
    for profile in BUILTIN_PROFILES:
        if profile.name == name:
            return profile
    choices = ", ".join(profile.name for profile in BUILTIN_PROFILES)
    raise ValueError(f"unknown profile {name!r} (choose from {choices})")
