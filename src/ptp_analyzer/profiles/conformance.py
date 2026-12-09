"""Contradictions between a profile and the traffic of one domain, with frame evidence."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from ptp_analyzer.codec.enums import MessageType
from ptp_analyzer.profiles.builtin import DelayMechanism, Profile
from ptp_analyzer.streams.builder import StreamSet
from ptp_analyzer.streams.store import Stream

EVIDENCE_STREAMS = 20
"""First frames kept per conflict (one per offending stream)."""
_MECHANISM_TYPES = {
    DelayMechanism.E2E: frozenset({MessageType.DELAY_REQ, MessageType.DELAY_RESP}),
    DelayMechanism.P2P: frozenset({MessageType.PDELAY_REQ, MessageType.PDELAY_RESP, MessageType.PDELAY_RESP_FOLLOW_UP}),
}


class ConflictKind(StrEnum):
    TRANSPORT = "transport"
    DELAY_MECHANISM = "delay mechanism"
    MAJOR_SDO_ID = "majorSdoId"
    DOMAIN = "domain"


@dataclass(frozen=True, slots=True)
class ProfileConflict:
    kind: ConflictKind
    domain: int
    major_sdo_id: int
    message: str
    frames: tuple[int, ...]
    first_ns: int
    last_ns: int


def _conflict(
    kind: ConflictKind, domain: int, sdo: int, message: str, streams: Iterable[Stream]
) -> ProfileConflict | None:
    offending = sorted(streams, key=lambda stream: stream.frame_no[0])
    if not offending:
        return None
    frames = tuple(stream.frame_no[0] for stream in offending[:EVIDENCE_STREAMS])
    first = min(stream.first_ns for stream in offending)
    last = max(stream.last_ns for stream in offending)
    return ProfileConflict(kind, domain, sdo, message, frames, first, last)


def profile_conflicts(profile: Profile, streams: StreamSet, domain: int, major_sdo_id: int) -> list[ProfileConflict]:
    """Every way the traffic of ``(domain, majorSdoId)`` contradicts ``profile``; empty when it conforms."""
    group = [
        stream
        for stream in streams.streams.values()
        if stream.key.domain == domain and stream.key.major_sdo_id == major_sdo_id and stream.count
    ]
    candidates: list[ProfileConflict | None] = []
    foreign = [stream for stream in group if stream.key.transport not in profile.transports]
    names = ", ".join(sorted({str(stream.key.transport) for stream in foreign}))
    allowed = "/".join(sorted(str(value) for value in profile.transports))
    candidates.append(
        _conflict(
            ConflictKind.TRANSPORT,
            domain,
            major_sdo_id,
            f"{names} transport where {profile.name} allows {allowed}",
            foreign,
        )
    )
    other = DelayMechanism.P2P if profile.delay_mechanism is DelayMechanism.E2E else DelayMechanism.E2E
    wrong = [stream for stream in group if stream.key.message_type in _MECHANISM_TYPES[other]]
    candidates.append(
        _conflict(
            ConflictKind.DELAY_MECHANISM,
            domain,
            major_sdo_id,
            f"{other} delay messages where {profile.name} uses {profile.delay_mechanism}",
            wrong,
        )
    )
    if major_sdo_id != profile.major_sdo_id:
        candidates.append(
            _conflict(
                ConflictKind.MAJOR_SDO_ID,
                domain,
                major_sdo_id,
                f"majorSdoId {major_sdo_id} where {profile.name} uses {profile.major_sdo_id}",
                group,
            )
        )
    if not profile.domain_in_range(domain):
        candidates.append(
            _conflict(
                ConflictKind.DOMAIN,
                domain,
                major_sdo_id,
                f"domain {domain} outside {profile.domain_min}-{profile.domain_max} of {profile.name}",
                group,
            )
        )
    return [item for item in candidates if item is not None]
