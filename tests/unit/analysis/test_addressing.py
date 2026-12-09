"""A3 addressing: group/individual addresses, unicast flag, identity changes and profile conformance."""

import ipaddress
from pathlib import Path

import pytest

from ptp_analyzer.analysis import AnalysisOptions, AnalysisRun, CheckStatus, run_analysis
from ptp_analyzer.analysis.addressing import is_multicast
from ptp_analyzer.model import Severity
from ptp_analyzer.profiles import G8275_1
from tests.builders import cases, net, ptp
from tests.builders.capture_files import Record
from tests.builders.scenarios import (
    GM,
    GM_MAC,
    SLAVE2,
    SLAVE_MAC,
    SYNC_INTERVAL,
    T0,
    frame,
    master,
    slave,
)
from tests.helpers import analyze_records, codes, finding, write


def addressing(tmp_path: Path, records: list[Record]) -> AnalysisRun:
    return analyze_records(tmp_path, records, only=("addressing",))


def udp_frame(ts_ns: int, destination: str, sequence_id: int, *, flags: int = 0) -> Record:
    payload = ptp.encode(ptp.Header(ptp.MessageType.SYNC, GM, sequence_id, 0, flags), ptp.sync_body())
    packet = net.ipv4_udp("10.0.0.1", destination, net.PTP_EVENT_PORT, net.PTP_EVENT_PORT, payload)
    return Record(ts_ns, net.ethernet(net.ipv4_multicast_mac("224.0.1.129"), GM_MAC, net.ETHERTYPE_IPV4, packet))


@pytest.mark.parametrize(
    ("address", "group"),
    [
        ("01:1b:19:00:00:00", True),
        ("03:00:00:00:00:01", True),
        ("33:33:00:00:01:81", True),
        ("11:22:33:44:55:66", True),
        ("00:1b:19:00:00:01", False),
        ("02:00:00:00:00:11", False),
    ],
)
def test_mac_group_bit(address: str, group: bool) -> None:
    assert is_multicast(net.mac(address)) is group


@pytest.mark.parametrize(
    ("address", "group"),
    [("224.0.1.129", True), ("239.255.0.1", True), ("10.0.0.1", False), ("ff0e::181", True), ("fe80::1", False)],
)
def test_ip_group_addresses(address: str, group: bool) -> None:
    assert is_multicast(ipaddress.ip_address(address).packed) is group


def test_healthy_summary(tmp_path: Path) -> None:
    run = addressing(tmp_path, master(20, vlans=lambda _index: (net.Vlan(100),)) + slave(20))
    assert run.findings == []
    summaries = sorted(check.summary for check in run.checks)
    assert summaries == [
        "00:1b:19:00:00:01 -> 01:1b:19:00:00:00, VLAN 100",
        "02:00:00:00:00:11 -> 01:1b:19:00:00:00",
    ]


def test_group_source_address_is_one_finding_per_port(tmp_path: Path) -> None:
    run = addressing(tmp_path, master(20, source_mac=lambda _index: "03:00:00:00:00:01"))
    item = finding(run, "ADDR_MULTICAST_SOURCE")
    assert item.message == (
        "port 001b19.fffe.000001-1: Sync, Follow_Up, Announce sent from group MAC address 03:00:00:00:00:01 "
        "(a source address must be individual)"
    )
    assert item.data["streams"] == 3
    assert item.frame_nos == (1, 2, 3)


def test_source_mac_and_vlan_changes(tmp_path: Path) -> None:
    records = master(
        40,
        source_mac=lambda index: GM_MAC if index < 20 else "00:1b:19:00:00:99",
        vlans=lambda index: () if index < 30 else (net.Vlan(100),),
    )
    run = addressing(tmp_path, records)
    assert codes(run) == {"ADDR_SOURCE_MAC_CHANGED", "ADDR_VLAN_CHANGED"}
    mac = finding(run, "ADDR_SOURCE_MAC_CHANGED")
    assert "sent from 2 MAC addresses 00:1b:19:00:00:01, 00:1b:19:00:00:99" in mac.message
    assert mac.data["addresses"] == ["00:1b:19:00:00:01", "00:1b:19:00:00:99"]
    vlan = finding(run, "ADDR_VLAN_CHANGED")
    assert "seen on 2 VLAN tag stacks untagged, 100" in vlan.message


def test_unicast_flag_on_a_group_address(tmp_path: Path) -> None:
    records = [
        frame(T0 + index * SYNC_INTERVAL, ptp.MessageType.SYNC, GM, index, ptp.sync_body(), flags=ptp.Flag.UNICAST)
        for index in range(10)
    ]
    item = finding(addressing(tmp_path, records), "ADDR_UNICAST_FLAG_MISMATCH")
    assert item.message.endswith("Sync to 01:1b:19:00:00:00 carry the unicastFlag although sent to a group address")


def test_individual_address_without_unicast_flag(tmp_path: Path) -> None:
    records = [
        frame(T0 + index * SYNC_INTERVAL, ptp.MessageType.SYNC, GM, index, ptp.sync_body(), destination=SLAVE_MAC)
        for index in range(10)
    ]
    item = finding(addressing(tmp_path, records), "ADDR_UNICAST_FLAG_MISMATCH")
    assert item.message.endswith("Sync sent to individual address 02:00:00:00:00:11 without the unicastFlag")


def test_unexpected_group_destinations(tmp_path: Path) -> None:
    l2 = [
        frame(
            T0 + index * SYNC_INTERVAL,
            ptp.MessageType.SYNC,
            GM,
            index,
            ptp.sync_body(),
            destination="01:00:5e:00:01:81",
        )
        for index in range(10)
    ]
    item = finding(addressing(tmp_path, l2), "ADDR_DESTINATION_UNEXPECTED")
    assert item.message.endswith("uses 01:1b:19:00:00:00, 01:80:c2:00:00:0e")
    udp = [udp_frame(T0 + index * SYNC_INTERVAL, "239.1.1.1", index) for index in range(10)]
    item = finding(addressing(tmp_path, udp), "ADDR_DESTINATION_UNEXPECTED")
    assert "sent to group address 239.1.1.1; PTP uses 224.0.1.129, 224.0.0.107, ff0X::181, ff02::6b" in item.message


def test_standard_ip_destinations_are_accepted(tmp_path: Path) -> None:
    for case in (cases.udp_ipv4(), cases.udp_ipv6_extensions(), cases.multicast_classes()):
        run = run_analysis(
            write(tmp_path, case.content, case.name + case.suffix), AnalysisOptions(only=("addressing",))
        )
        assert not codes(run, Severity.WARNING), case.name


def test_identity_change_on_the_same_mac(tmp_path: Path) -> None:
    restarted = ptp.PortIdentity.from_mac(GM_MAC, 2)
    records = master(20) + [
        frame(T0 + (20 + index) * SYNC_INTERVAL, ptp.MessageType.SYNC, restarted, index, ptp.sync_body())
        for index in range(20)
    ]
    run = addressing(tmp_path, records)
    item = finding(run, "ADDR_IDENTITY_CHANGED")
    assert item.message.startswith("MAC 00:1b:19:00:00:01 sent as port 001b19.fffe.000001-1 until frame")
    assert item.message.endswith("then as 001b19.fffe.000001-2 (restart or reconfiguration)")
    statuses = {str(check.port.port): check.status for check in run.checks}
    assert statuses == {"001b19.fffe.000001-1": CheckStatus.PASS, "001b19.fffe.000001-2": CheckStatus.WARN}


def test_concurrent_identities_on_one_mac_are_not_a_change(tmp_path: Path) -> None:
    second = ptp.PortIdentity.from_mac(GM_MAC, 2)
    records = master(20) + [
        frame(T0 + index * SYNC_INTERVAL + 5_000, ptp.MessageType.SYNC, second, index, ptp.sync_body())
        for index in range(20)
    ]
    assert "ADDR_IDENTITY_CHANGED" not in codes(addressing(tmp_path, records))


def test_clock_identity_not_derived_from_the_mac(tmp_path: Path) -> None:
    records = slave(10, port=SLAVE2, mac=SLAVE_MAC)
    item = finding(addressing(tmp_path, records), "ADDR_CLOCK_IDENTITY_MAC_MISMATCH")
    assert item.severity is Severity.INFO
    assert "derived from 02:00:00:00:00:12 but frames come from 02:00:00:00:00:11" in item.message


def test_forced_profile_conflicts_are_shared_by_the_ports(tmp_path: Path) -> None:
    case = cases.udp_ipv4()
    path = write(tmp_path, case.content, case.name + case.suffix)
    run = run_analysis(path, AnalysisOptions(only=("addressing",), profile=G8275_1))
    assert codes(run) == {"PROFILE_TRANSPORT_MISMATCH", "PROFILE_DOMAIN_OUT_OF_RANGE"}
    transport = finding(run, "PROFILE_TRANSPORT_MISMATCH")
    assert transport.message == "domain 0: UDPv4 transport where g8275.1 allows L2"
    assert finding(run, "PROFILE_DOMAIN_OUT_OF_RANGE").message == "domain 0 outside 24-43 of g8275.1"
    assert len(run.checks) == 2
    assert all(check.status is CheckStatus.WARN for check in run.checks)
    assert all(transport in check.findings for check in run.checks)


def test_many_unicast_destinations_are_counted(tmp_path: Path) -> None:
    targets = ["10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14"]
    records = [
        udp_frame(T0 + index * SYNC_INTERVAL, target, index, flags=ptp.Flag.UNICAST)
        for index, target in enumerate(targets * 3)
    ]
    (check,) = addressing(tmp_path, records).checks
    assert check.summary == "10.0.0.1 -> 4 unicast destinations"
