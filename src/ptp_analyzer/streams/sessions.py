"""Ports and their relations: master ports, slave ports (linked to a master), peer-delay links (design §7.3)."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from ptp_analyzer.codec.enums import LOG_INTERVAL_UNSPECIFIED, MessageType
from ptp_analyzer.codec.messages import PortIdentity
from ptp_analyzer.streams.builder import StreamSet
from ptp_analyzer.streams.store import Stream

_MASTER_TYPES = frozenset({MessageType.ANNOUNCE, MessageType.SYNC, MessageType.FOLLOW_UP, MessageType.DELAY_RESP})
_PDELAY_RESPONSES = frozenset({MessageType.PDELAY_RESP, MessageType.PDELAY_RESP_FOLLOW_UP})


class Role(StrEnum):
    MASTER = "master"
    SLAVE = "slave"
    PEER = "peer"
    OTHER = "other"


class LinkMethod(StrEnum):
    REQUESTING_PORT = "requestingPortIdentity"
    DESTINATION = "destination address"


@dataclass(frozen=True, slots=True)
class PortKey:
    domain: int
    major_sdo_id: int
    port: PortIdentity


@dataclass(slots=True)
class PortActivity:
    """Everything one port sent in one domain. A port can hold several roles (gPTP: master + peer)."""

    key: PortKey
    streams: list[Stream] = field(default_factory=list)
    roles: set[Role] = field(default_factory=set)
    master: PortIdentity | None = None
    link: LinkMethod | None = None
    responses_received: int = 0
    """Delay_Resp messages (from any master) addressed to this port."""
    log_min_delay_req: int | None = None
    """logMinDelayReqInterval as granted in Delay_Resp to this port."""
    served: dict[PortIdentity, int] = field(default_factory=dict)
    """Masters: Delay_Resp count per requesting slave port."""

    def stream(self, message: MessageType) -> list[Stream]:
        return [item for item in self.streams if item.key.message_type == message]

    def count(self, message: MessageType) -> int:
        return sum(item.count for item in self.stream(message))


@dataclass(frozen=True, slots=True)
class PeerLink:
    domain: int
    major_sdo_id: int
    requester: PortIdentity
    responder: PortIdentity | None
    requests: int
    responses: int
    follow_ups: int


@dataclass(frozen=True, slots=True)
class Topology:
    ports: tuple[PortActivity, ...]
    peers: tuple[PeerLink, ...]

    def domains(self) -> list[int]:
        return sorted({item.key.domain for item in self.ports})

    def with_role(self, role: Role) -> list[PortActivity]:
        return [item for item in self.ports if role in item.roles]


def build_topology(streams: StreamSet) -> Topology:
    """Group streams by sending port and link slaves to masters and peers to each other."""
    activity: dict[PortKey, PortActivity] = {}
    for stream in streams.streams.values():
        key = PortKey(stream.key.domain, stream.key.major_sdo_id, stream.key.source)
        activity.setdefault(key, PortActivity(key)).streams.append(stream)
    for item in activity.values():
        item.streams.sort(key=lambda value: (value.key.message_type, value.key.destination or b""))
        types = {value.key.message_type for value in item.streams}
        if types & _MASTER_TYPES:
            item.roles.add(Role.MASTER)
        if MessageType.DELAY_REQ in types:
            item.roles.add(Role.SLAVE)
        if types & ({MessageType.PDELAY_REQ} | _PDELAY_RESPONSES):
            item.roles.add(Role.PEER)
        if not item.roles:
            item.roles.add(Role.OTHER)
    _link_slaves(activity, streams)
    peers = _peer_links(activity, streams)
    ordered = sorted(
        activity.values(), key=lambda value: (value.key.domain, value.key.major_sdo_id, str(value.key.port))
    )
    return Topology(tuple(ordered), tuple(peers))


def _link_slaves(activity: dict[PortKey, PortActivity], streams: StreamSet) -> None:
    """Link each slave port to the master that answers its Delay_Req (fallback: unicast destination)."""
    answers: dict[PortKey, Counter[PortIdentity]] = defaultdict(Counter)
    for master in activity.values():
        for stream in master.stream(MessageType.DELAY_RESP):
            for index, count in stream.requester_counts().items():
                requester = streams.ports[index]
                master.served[requester] = master.served.get(requester, 0) + count
                answers[PortKey(master.key.domain, master.key.major_sdo_id, requester)][master.key.port] += count
    for key, by_master in answers.items():
        slave = activity.get(key)
        if slave is not None and Role.SLAVE in slave.roles:
            slave.master = by_master.most_common(1)[0][0]
            slave.link = LinkMethod.REQUESTING_PORT
            slave.responses_received = by_master.total()
            master = activity[PortKey(key.domain, key.major_sdo_id, slave.master)]
            slave.log_min_delay_req = _granted_interval(master, streams.ports.index(key.port))
    for slave in activity.values():
        if Role.SLAVE in slave.roles and slave.master is None:
            _link_by_destination(slave, activity.values())


def _granted_interval(master: PortActivity, requester: int) -> int | None:
    """Most frequent logMessageInterval (logMinDelayReqInterval) in Delay_Resp to ``requester``."""
    intervals: Counter[int] = Counter()
    for stream in master.stream(MessageType.DELAY_RESP):
        for index, interval in zip(stream.requester, stream.log_interval, strict=True):
            if index == requester and interval != LOG_INTERVAL_UNSPECIFIED:
                intervals[interval] += 1
    return intervals.most_common(1)[0][0] if intervals else None


def _link_by_destination(slave: PortActivity, candidates: Iterable[PortActivity]) -> None:
    destinations = {stream.key.destination for stream in slave.stream(MessageType.DELAY_REQ)} - {None}
    if not destinations:
        return
    for candidate in candidates:
        if Role.MASTER in candidate.roles and candidate.key.domain == slave.key.domain:
            sources: set[bytes | None] = set()
            for stream in candidate.streams:
                sources |= stream.src_ips | stream.src_macs
            if destinations & sources:
                slave.master = candidate.key.port
                slave.link = LinkMethod.DESTINATION
                return


def _peer_links(activity: dict[PortKey, PortActivity], streams: StreamSet) -> list[PeerLink]:
    """One link per (requester, responder) pair; requests without any response form a link without responder."""
    requests: dict[tuple[int, int, PortIdentity], int] = {}
    for item in activity.values():
        count = item.count(MessageType.PDELAY_REQ)
        if count:
            requests[(item.key.domain, item.key.major_sdo_id, item.key.port)] = count
    replies: dict[tuple[int, int, PortIdentity, PortIdentity], list[int]] = {}
    for responder in activity.values():
        for slot, message in enumerate((MessageType.PDELAY_RESP, MessageType.PDELAY_RESP_FOLLOW_UP)):
            for stream in responder.stream(message):
                for index, count in stream.requester_counts().items():
                    pair = (responder.key.domain, responder.key.major_sdo_id, streams.ports[index], responder.key.port)
                    replies.setdefault(pair, [0, 0])[slot] += count
    links: list[PeerLink] = []
    answered: set[tuple[int, int, PortIdentity]] = set()
    for (domain, sdo, requester, replier), (responses, follow_ups) in replies.items():
        origin = (domain, sdo, requester)
        sent = 0 if origin in answered else requests.get(origin, 0)
        answered.add(origin)
        links.append(PeerLink(domain, sdo, requester, replier, sent, responses, follow_ups))
    for (domain, sdo, requester), count in requests.items():
        if (domain, sdo, requester) not in answered:
            links.append(PeerLink(domain, sdo, requester, None, count, 0, 0))
    return sorted(links, key=lambda link: (link.domain, str(link.requester), str(link.responder)))
