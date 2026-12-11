"""Built-in PTP profiles (design §7.4): identification data, check policy and timing parameters.

Sources: IEEE 1588-2019 (default profiles, Annex I; timing rule 9.5.9.2), ITU-T G.8275.1 and G.8275.2
(message rates, clockClass values), IEEE 802.1AS-2020 (gPTP; timing rule 10.7.2.3).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ptp_analyzer.capture.decap import Transport
from ptp_analyzer.profiles.episode_policy import DEFAULT_EPISODE_POLICY, EpisodePolicy

LOG_INTERVAL_MIN = -128
LOG_INTERVAL_MAX = 127
PRIORITY_MAX = 255
DOMAIN_MAX = 255
CLOCK_CLASS_MAX = 255
MAJOR_SDO_ID_MAX = 15
MIN_RECEIPT_TIMEOUT = 2
"""IEEE 1588-2019 8.2.15.4: announceReceiptTimeout is at least 2."""


class DelayMechanism(StrEnum):
    E2E = "end-to-end"
    P2P = "peer-to-peer"


class ClockCategory(StrEnum):
    """What an announced clockClass means for the grandmaster's traceability (profile specific)."""

    LOCKED = "locked"
    DEFAULT = "default"
    HOLDOVER = "holdover"
    DEGRADED = "degraded"

    @property
    def rank(self) -> int:
        """Higher is worse; DEFAULT (free-running by design) ranks between LOCKED and HOLDOVER."""
        return _CATEGORY_RANK[self]


_CATEGORY_RANK = {
    ClockCategory.LOCKED: 0,
    ClockCategory.DEFAULT: 1,
    ClockCategory.HOLDOVER: 2,
    ClockCategory.DEGRADED: 3,
}


@dataclass(frozen=True, slots=True)
class ClockClassPolicy:
    """Assignment of clockClass values to categories; a value in no category is unexpected for the profile."""

    locked: frozenset[int]
    holdover: frozenset[int]
    degraded: frozenset[int]
    default: frozenset[int] = frozenset()

    def __post_init__(self) -> None:
        groups = {
            ClockCategory.LOCKED: self.locked,
            ClockCategory.HOLDOVER: self.holdover,
            ClockCategory.DEGRADED: self.degraded,
            ClockCategory.DEFAULT: self.default,
        }
        seen: dict[int, ClockCategory] = {}
        for category, values in groups.items():
            for value in values:
                if not 0 <= value <= CLOCK_CLASS_MAX:
                    raise ValueError(f"clockClass {value} is outside 0-{CLOCK_CLASS_MAX}")
                if value in seen:
                    raise ValueError(f"clockClass {value} is both {seen[value]} and {category}")
                seen[value] = category

    def category(self, clock_class: int) -> ClockCategory | None:
        if clock_class in self.locked:
            return ClockCategory.LOCKED
        if clock_class in self.holdover:
            return ClockCategory.HOLDOVER
        if clock_class in self.degraded:
            return ClockCategory.DEGRADED
        if clock_class in self.default:
            return ClockCategory.DEFAULT
        return None


class RateKind(StrEnum):
    """Message streams whose rate a profile constrains (log2 of the interval in seconds)."""

    ANNOUNCE = "announce"
    SYNC = "sync"
    DELAY_REQ = "delay_req"
    PDELAY_REQ = "pdelay_req"


@dataclass(frozen=True, slots=True)
class RateRange:
    """Permitted ``logMessageInterval`` values and the default (``None`` when the profile negotiates it)."""

    minimum: int
    maximum: int
    default: int | None = None

    def __post_init__(self) -> None:
        if not LOG_INTERVAL_MIN <= self.minimum <= self.maximum <= LOG_INTERVAL_MAX:
            raise ValueError(f"rate range {self.minimum}..{self.maximum} is empty or outside -128..127")
        if self.default is not None and not self.minimum <= self.default <= self.maximum:
            raise ValueError(f"default {self.default} is outside {self.minimum}..{self.maximum}")

    def contains(self, log_interval: int) -> bool:
        return self.minimum <= log_interval <= self.maximum

    def __str__(self) -> str:
        return str(self.minimum) if self.minimum == self.maximum else f"{self.minimum}..{self.maximum}"


@dataclass(frozen=True, slots=True)
class MessageRates:
    """Rate ranges per message kind; ``None`` = the profile does not use that message."""

    announce: RateRange | None
    sync: RateRange | None
    delay_req: RateRange | None
    pdelay_req: RateRange | None

    def get(self, kind: RateKind) -> RateRange | None:
        rate: RateRange | None = getattr(self, kind.value)
        return rate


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
    clock_classes: ClockClassPolicy
    rates: MessageRates
    priority1: int | None = None
    """Required priority1 value, ``None`` when any value is allowed."""
    interval_tolerance: float = 0.30
    """Permitted deviation of an inter-message interval from 2^logMessageInterval (fraction)."""
    interval_compliance: float = 0.90
    """Share of intervals that must lie within the tolerance."""
    receipt_timeout: int = 3
    """Missing messages, in intervals, after which a receiver times out (announceReceiptTimeout)."""
    episodes: EpisodePolicy = DEFAULT_EPISODE_POLICY
    """Episode detection parameters (design §7.6)."""

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("profile name must not be empty")
        if not 0 <= self.domain_min <= self.domain_max <= DOMAIN_MAX:
            raise ValueError(f"domain range {self.domain_min}-{self.domain_max} is empty or outside 0-255")
        if not self.domain_min <= self.default_domain <= self.domain_max:
            raise ValueError(f"default domain {self.default_domain} is outside {self.domain_min}-{self.domain_max}")
        if not 0 <= self.major_sdo_id <= MAJOR_SDO_ID_MAX:
            raise ValueError(f"majorSdoId {self.major_sdo_id} is outside 0-{MAJOR_SDO_ID_MAX}")
        if not self.transports:
            raise ValueError("a profile needs at least one transport")
        if self.priority1 is not None and not 0 <= self.priority1 <= PRIORITY_MAX:
            raise ValueError(f"priority1 {self.priority1} is outside 0-255")
        if not 0.0 < self.interval_tolerance < 1.0:
            raise ValueError(f"interval tolerance {self.interval_tolerance} must be between 0 and 1")
        if not 0.0 < self.interval_compliance <= 1.0:
            raise ValueError(f"interval compliance {self.interval_compliance} must be above 0 and at most 1")
        if self.receipt_timeout < MIN_RECEIPT_TIMEOUT:
            raise ValueError(f"receipt timeout {self.receipt_timeout} must be at least {MIN_RECEIPT_TIMEOUT}")

    def domain_in_range(self, domain: int) -> bool:
        return self.domain_min <= domain <= self.domain_max


MAC_PTP_FORWARDABLE = bytes.fromhex("011b19000000")
MAC_PTP_NON_FORWARDABLE = bytes.fromhex("0180c200000e")
_UDP = frozenset({Transport.UDPV4, Transport.UDPV6})
_ANY = frozenset(Transport)

IEEE1588_CLOCK_CLASSES = ClockClassPolicy(
    locked=frozenset({6, 13}),
    holdover=frozenset({7, 14}),
    degraded=frozenset({52, 58, 187, 193}),
    default=frozenset({248}),
)
"""IEEE 1588-2019 Table 4; 248 is the normal class of a grandmaster without an external reference."""

TELECOM_CLOCK_CLASSES = ClockClassPolicy(
    locked=frozenset({6}),
    holdover=frozenset({7, 135}),
    degraded=frozenset({140, 150, 160, 165, 248}),
)
"""ITU-T G.8275.1/G.8275.2 Table 2 (T-GM and T-BC); free-running (248) is a failure in a telecom network."""

_DEFAULT_ANNOUNCE = RateRange(0, 4, 1)
_DEFAULT_SYNC = RateRange(-1, 1, 0)
_DEFAULT_DELAY = RateRange(0, 5, 0)

DEFAULT_E2E = Profile(
    name="default-e2e",
    title="IEEE 1588 default delay request-response profile",
    delay_mechanism=DelayMechanism.E2E,
    transports=_ANY,
    domain_min=0,
    domain_max=127,
    default_domain=0,
    major_sdo_id=0,
    l2_destinations=frozenset({MAC_PTP_FORWARDABLE}),
    unicast=False,
    clock_classes=IEEE1588_CLOCK_CLASSES,
    rates=MessageRates(announce=_DEFAULT_ANNOUNCE, sync=_DEFAULT_SYNC, delay_req=_DEFAULT_DELAY, pdelay_req=None),
)
DEFAULT_P2P = Profile(
    name="default-p2p",
    title="IEEE 1588 default peer-to-peer profile",
    delay_mechanism=DelayMechanism.P2P,
    transports=_ANY,
    domain_min=0,
    domain_max=127,
    default_domain=0,
    major_sdo_id=0,
    l2_destinations=frozenset({MAC_PTP_NON_FORWARDABLE, MAC_PTP_FORWARDABLE}),
    unicast=False,
    clock_classes=IEEE1588_CLOCK_CLASSES,
    rates=MessageRates(announce=_DEFAULT_ANNOUNCE, sync=_DEFAULT_SYNC, delay_req=None, pdelay_req=_DEFAULT_DELAY),
)
G8275_1 = Profile(
    name="g8275.1",
    title="ITU-T G.8275.1 telecom profile, full timing support",
    delay_mechanism=DelayMechanism.E2E,
    transports=frozenset({Transport.L2}),
    domain_min=24,
    domain_max=43,
    default_domain=24,
    major_sdo_id=0,
    l2_destinations=frozenset({MAC_PTP_FORWARDABLE, MAC_PTP_NON_FORWARDABLE}),
    unicast=False,
    clock_classes=TELECOM_CLOCK_CLASSES,
    rates=MessageRates(
        announce=RateRange(-3, -3, -3), sync=RateRange(-4, -4, -4), delay_req=RateRange(-4, -4, -4), pdelay_req=None
    ),
    priority1=128,
)
G8275_2 = Profile(
    name="g8275.2",
    title="ITU-T G.8275.2 telecom profile, partial timing support (unicast IP)",
    delay_mechanism=DelayMechanism.E2E,
    transports=_UDP,
    domain_min=44,
    domain_max=63,
    default_domain=44,
    major_sdo_id=0,
    l2_destinations=frozenset(),
    unicast=True,
    clock_classes=TELECOM_CLOCK_CLASSES,
    rates=MessageRates(announce=RateRange(-3, 0), sync=RateRange(-7, 0), delay_req=RateRange(-7, 0), pdelay_req=None),
    priority1=128,
)
GPTP = Profile(
    name="gptp",
    title="IEEE 802.1AS generalized PTP",
    delay_mechanism=DelayMechanism.P2P,
    transports=frozenset({Transport.L2}),
    domain_min=0,
    domain_max=127,
    default_domain=0,
    major_sdo_id=1,
    l2_destinations=frozenset({MAC_PTP_NON_FORWARDABLE}),
    unicast=False,
    clock_classes=IEEE1588_CLOCK_CLASSES,
    rates=MessageRates(
        announce=RateRange(-3, 17, 0), sync=RateRange(-5, 5, -3), delay_req=None, pdelay_req=RateRange(-5, 5, 0)
    ),
)

BUILTIN_PROFILES: tuple[Profile, ...] = (G8275_1, G8275_2, GPTP, DEFAULT_E2E, DEFAULT_P2P)
"""Also the tie-break order of the profile suggestion."""


def profile_names() -> list[str]:
    return [profile.name for profile in BUILTIN_PROFILES]


def profile_by_name(name: str) -> Profile:
    for profile in BUILTIN_PROFILES:
        if profile.name == name:
            return profile
    raise ValueError(f"unknown profile {name!r} (choose from {', '.join(profile_names())})")
