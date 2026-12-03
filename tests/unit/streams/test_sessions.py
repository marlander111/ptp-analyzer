"""Ports, roles, slave-to-master links and peer-delay links."""

from pathlib import Path

from ptp_analyzer.analysis import AnalysisOptions, load_capture
from ptp_analyzer.capture import Transport
from ptp_analyzer.codec import Flag, MessageType
from ptp_analyzer.codec.messages import PortIdentity
from ptp_analyzer.streams import LinkMethod, Role, StreamBuilder, Topology, build_topology
from tests.builders import cases, ptp
from tests.helpers import write
from tests.unit.streams.messages import GM, SLAVE, SLAVE2, add, message


def port(value: ptp.PortIdentity) -> PortIdentity:
    return PortIdentity(value.clock_identity, value.port_number)


def topology_of(tmp_path: Path, case: cases.BuiltCase) -> Topology:
    return load_capture(write(tmp_path, case.content, case.name + case.suffix), AnalysisOptions()).topology


def test_two_masters_three_slaves(tmp_path: Path) -> None:
    topology = topology_of(tmp_path, cases.two_masters_three_slaves())
    masters = {str(item.key.port) for item in topology.with_role(Role.MASTER)}
    assert masters == {"001b19.fffe.000001-1", "001b19.fffe.000002-1"}
    links = {str(item.key.port): str(item.master) for item in topology.with_role(Role.SLAVE)}
    assert links == {
        "020000.fffe.000011-1": "001b19.fffe.000001-1",
        "020000.fffe.000012-1": "001b19.fffe.000001-1",
        "020000.fffe.000013-1": "001b19.fffe.000002-1",
    }
    gm1 = next(item for item in topology.ports if str(item.key.port) == "001b19.fffe.000001-1")
    assert len(gm1.served) == 2
    slave = next(item for item in topology.with_role(Role.SLAVE) if str(item.key.port) == "020000.fffe.000011-1")
    assert slave.link is LinkMethod.REQUESTING_PORT
    assert slave.log_min_delay_req == -4
    assert slave.responses_received == slave.count(MessageType.DELAY_REQ)
    assert topology.domains() == [24]
    assert topology.peers == ()


def test_master_only_and_unanswered_slave(tmp_path: Path) -> None:
    assert topology_of(tmp_path, cases.master_only()).with_role(Role.SLAVE) == []
    (slave,) = topology_of(tmp_path, cases.no_delay_resp()).with_role(Role.SLAVE)
    assert slave.master is None
    assert slave.link is None
    assert slave.responses_received == 0


def test_peer_delay_links_both_directions(tmp_path: Path) -> None:
    topology = topology_of(tmp_path, cases.peer_delay_gptp())
    pairs = {(str(link.requester), str(link.responder)) for link in topology.peers}
    assert pairs == {
        ("020000.fffe.000011-1", "001b19.fffe.000001-1"),
        ("001b19.fffe.000001-1", "020000.fffe.000011-1"),
    }
    for link in topology.peers:
        assert link.requests == link.responses == link.follow_ups > 0
    gm = next(item for item in topology.ports if item.key.port == port(cases.GM.port))
    assert gm.roles == {Role.MASTER, Role.PEER}


def test_unanswered_pdelay_has_no_responder() -> None:
    builder = StreamBuilder()
    for index in range(3):
        add(builder, index + 1, message(ptp.MessageType.PDELAY_REQ, ptp.pdelay_req_body(0), index))
    (link,) = build_topology(builder.finish()).peers
    assert (link.requester, link.responder, link.requests, link.responses) == (port(GM), None, 3, 0)


def test_responses_without_visible_requests() -> None:
    builder = StreamBuilder()
    add(builder, 1, message(ptp.MessageType.PDELAY_RESP, ptp.pdelay_resp_body(0, SLAVE)))
    add(builder, 2, message(ptp.MessageType.PDELAY_RESP_FOLLOW_UP, ptp.pdelay_resp_follow_up_body(0, SLAVE)))
    (link,) = build_topology(builder.finish()).peers
    assert (link.requester, link.responder, link.requests, link.responses, link.follow_ups) == (
        port(SLAVE),
        port(GM),
        0,
        1,
        1,
    )


def test_unicast_slave_linked_by_destination_address() -> None:
    builder = StreamBuilder()
    gm_ip, slave_ip = b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x0b"
    sync = message(ptp.MessageType.SYNC, ptp.sync_body(0), flags=Flag.UNICAST)
    add(builder, 1, sync, transport=Transport.UDPV4, src_ip=gm_ip, dst_ip=slave_ip)
    request = message(ptp.MessageType.DELAY_REQ, ptp.delay_req_body(0), flags=Flag.UNICAST, source=SLAVE)
    add(builder, 2, request, transport=Transport.UDPV4, src_ip=slave_ip, dst_ip=gm_ip)
    other = message(ptp.MessageType.SYNC, ptp.sync_body(0), source=SLAVE2, domain=25)
    add(builder, 3, other)
    topology = build_topology(builder.finish())
    (slave,) = topology.with_role(Role.SLAVE)
    assert slave.master == port(GM)
    assert slave.link is LinkMethod.DESTINATION


def test_multicast_slave_without_answers_stays_unlinked() -> None:
    builder = StreamBuilder()
    add(builder, 1, message(ptp.MessageType.SYNC, ptp.sync_body(0)))
    add(builder, 2, message(ptp.MessageType.DELAY_REQ, ptp.delay_req_body(0), source=SLAVE))
    (slave,) = build_topology(builder.finish()).with_role(Role.SLAVE)
    assert slave.master is None


def test_unspecified_interval_is_not_a_granted_rate_and_requester_need_not_be_a_slave() -> None:
    builder = StreamBuilder()
    add(builder, 1, message(ptp.MessageType.DELAY_REQ, ptp.delay_req_body(0), source=SLAVE))
    response = message(ptp.MessageType.DELAY_RESP, ptp.delay_resp_body(0, SLAVE), log_message_interval=0x7F)
    add(builder, 2, response)
    add(builder, 3, message(ptp.MessageType.DELAY_RESP, ptp.delay_resp_body(0, SLAVE2), 1))
    topology = build_topology(builder.finish())
    (slave,) = topology.with_role(Role.SLAVE)
    assert slave.master == port(GM)
    assert slave.log_min_delay_req is None
    (master,) = topology.with_role(Role.MASTER)
    assert master.served == {port(SLAVE): 1, port(SLAVE2): 1}


def test_management_only_port_is_other() -> None:
    builder = StreamBuilder()
    add(builder, 1, message(ptp.MessageType.MANAGEMENT, ptp.management_body(ptp.ManagementFields(SLAVE))))
    (item,) = build_topology(builder.finish()).ports
    assert item.roles == {Role.OTHER}
