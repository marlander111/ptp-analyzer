"""Profile suggestion per domain from observed traffic, with the reasons that support it (design §7.4).

Each built-in profile is first checked against hard constraints (transport, delay mechanism,
majorSdoId); the compatible ones are scored on soft evidence (domain range, destination address,
unicast use). The highest score wins; ties follow :data:`BUILTIN_PROFILES` order.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ptp_analyzer.capture.decap import Transport
from ptp_analyzer.codec.enums import UNICAST_MASK, MessageType
from ptp_analyzer.profiles.builtin import BUILTIN_PROFILES, DelayMechanism, Profile
from ptp_analyzer.profiles.conformance import profile_conflicts
from ptp_analyzer.streams.builder import StreamSet
from ptp_analyzer.streams.store import format_address

_E2E_TYPES = frozenset({MessageType.DELAY_REQ, MessageType.DELAY_RESP})
_P2P_TYPES = frozenset({MessageType.PDELAY_REQ, MessageType.PDELAY_RESP, MessageType.PDELAY_RESP_FOLLOW_UP})
# Evidence weights: specific facts outweigh generic ones; a contradicted expectation costs more than a match gains.
_SDO = 3
_DEFAULT_DOMAIN = 3
_NARROW_DOMAIN_RANGE = 2
_UNICAST = 2
_SPECIFIC_TRANSPORT = 2
_MISMATCH = 2
_WIDE_RANGE = 127


@dataclass(slots=True)
class DomainEvidence:
    domain: int
    major_sdo_id: int
    transports: set[Transport] = field(default_factory=set)
    mechanisms: set[DelayMechanism] = field(default_factory=set)
    unicast: bool = False
    l2_destinations: set[bytes] = field(default_factory=set)


@dataclass(frozen=True, slots=True)
class ProfileSuggestion:
    """The profile used for one ``(domain, majorSdoId)``: suggested from traffic or ``forced`` by the user."""

    domain: int
    major_sdo_id: int
    profile: Profile
    reasons: tuple[str, ...]
    caveats: tuple[str, ...]
    forced: bool = False


def collect_evidence(streams: StreamSet) -> list[DomainEvidence]:
    groups: dict[tuple[int, int], DomainEvidence] = {}
    for stream in streams.streams.values():
        key = (stream.key.domain, stream.key.major_sdo_id)
        evidence = groups.setdefault(key, DomainEvidence(*key))
        evidence.transports.add(stream.key.transport)
        if stream.key.message_type in _E2E_TYPES:
            evidence.mechanisms.add(DelayMechanism.E2E)
        if stream.key.message_type in _P2P_TYPES:
            evidence.mechanisms.add(DelayMechanism.P2P)
        if stream.key.destination is not None or any(value & UNICAST_MASK for value in stream.flags):
            evidence.unicast = True
        if stream.key.transport is Transport.L2:
            evidence.l2_destinations.update(mac for mac in stream.dst_macs if mac[0] & 1)
    return [groups[key] for key in sorted(groups)]


def _transports(values: set[Transport]) -> str:
    return "/".join(sorted(value.value for value in values))


@dataclass(slots=True)
class _Score:
    value: int = 0
    reasons: list[str] = field(default_factory=list)
    caveats: list[str] = field(default_factory=list)

    def reward(self, points: int, reason: str) -> None:
        self.value += points
        self.reasons.append(reason)

    def penalise(self, points: int, caveat: str) -> None:
        self.value -= points
        self.caveats.append(caveat)


def _compatible(profile: Profile, evidence: DomainEvidence) -> bool:
    """Hard constraints: transport, delay mechanism and majorSdoId must not contradict the profile."""
    return (
        evidence.transports <= profile.transports
        and (not evidence.mechanisms or evidence.mechanisms == {profile.delay_mechanism})
        and evidence.major_sdo_id == profile.major_sdo_id
    )


def _score_domain(profile: Profile, evidence: DomainEvidence, score: _Score) -> None:
    if evidence.domain == profile.default_domain:
        score.reward(_DEFAULT_DOMAIN, f"domain {evidence.domain} (profile default)")
    elif profile.domain_in_range(evidence.domain):
        narrow = profile.domain_max - profile.domain_min < _WIDE_RANGE
        score.reward(_NARROW_DOMAIN_RANGE if narrow else 0, f"domain {evidence.domain}")
    else:
        score.penalise(_MISMATCH, f"domain {evidence.domain} outside {profile.domain_min}-{profile.domain_max}")


def _score_addressing(profile: Profile, evidence: DomainEvidence, score: _Score) -> None:
    if profile.unicast and evidence.unicast:
        score.reward(_UNICAST, "unicast messages")
    elif profile.unicast:
        score.penalise(_MISMATCH, "no unicast messages")
    matched = evidence.l2_destinations & profile.l2_destinations
    if matched:
        score.reward(1, "destination " + ", ".join(format_address(mac) for mac in sorted(matched)))
    foreign = evidence.l2_destinations - profile.l2_destinations
    if foreign and profile.l2_destinations:
        score.caveats.append("unexpected destination " + ", ".join(format_address(mac) for mac in sorted(foreign)))


def _evaluate(profile: Profile, evidence: DomainEvidence) -> _Score | None:
    """Score a compatible profile; ``None`` when a hard constraint fails."""
    if not _compatible(profile, evidence):
        return None
    score = _Score(reasons=[f"{_transports(evidence.transports)} transport"])
    if len(profile.transports) == 1:
        score.value += _SPECIFIC_TRANSPORT
    if evidence.mechanisms:
        score.reward(1, f"{profile.delay_mechanism} delay mechanism")
    else:
        score.caveats.append("no delay-measurement messages seen")
    if profile.major_sdo_id:
        score.reward(_SDO, f"majorSdoId {profile.major_sdo_id}")
    _score_domain(profile, evidence, score)
    _score_addressing(profile, evidence, score)
    return score


def suggest_profile(evidence: DomainEvidence) -> ProfileSuggestion | None:
    best: tuple[_Score, Profile] | None = None
    for profile in BUILTIN_PROFILES:
        score = _evaluate(profile, evidence)
        if score is not None and (best is None or score.value > best[0].value):
            best = (score, profile)
    if best is None:
        return None
    score, profile = best
    return ProfileSuggestion(
        evidence.domain, evidence.major_sdo_id, profile, tuple(score.reasons), tuple(score.caveats)
    )


def suggest_profiles(streams: StreamSet) -> list[ProfileSuggestion]:
    """One suggestion per (domain, majorSdoId) that matches any built-in profile."""
    suggestions = (suggest_profile(evidence) for evidence in collect_evidence(streams))
    return [item for item in suggestions if item is not None]


def resolve_profiles(streams: StreamSet, forced: Profile | None = None) -> list[ProfileSuggestion]:
    """Profiles per ``(domain, majorSdoId)``: ``forced`` for every group if given, else the suggestions.

    A forced profile is applied even where the traffic contradicts it; the contradictions become caveats
    (and findings of the addressing check), so a misconfigured device can still be diagnosed.
    """
    if forced is None:
        return suggest_profiles(streams)
    resolved = []
    for evidence in collect_evidence(streams):
        conflicts = profile_conflicts(forced, streams, evidence.domain, evidence.major_sdo_id)
        resolved.append(
            ProfileSuggestion(
                evidence.domain,
                evidence.major_sdo_id,
                forced,
                ("selected by the user",),
                tuple(conflict.message for conflict in conflicts),
                forced=True,
            )
        )
    return resolved
