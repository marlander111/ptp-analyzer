import random

import pytest

from ptplab.inject import add_vlan_tag, host_rx_stalls, reencapsulate_udp6, remove_frames
from ptplab.pcap import Packet
from ptplab.ptp import parse_frame
from tests.builders import net, ptp
from tests.builders.synth import Endpoint, MasterSpec, Scenario, SlaveSpec, Transport, synthesize

GM = Endpoint("00:1b:19:00:00:01", "10.0.0.1")
SLAVE = Endpoint("02:00:00:00:00:11", "10.0.0.11")
T0 = 1_000 * 1_000_000_000
SECOND = 1_000_000_000


def traffic(seconds: float = 4.0, transport: Transport = Transport.L2) -> list[Packet]:
    domain = 24 if transport is Transport.L2 else 0
    scenario = Scenario(
        start_ns=T0,
        duration_ns=int(seconds * SECOND),
        transport=transport,
        masters=[MasterSpec(GM, domain=domain)],
        slaves=[SlaveSpec(SLAVE, GM, domain=domain)],
    )
    return [Packet(r.ts_ns, r.data, len(r.data)) for r in synthesize(scenario).records]


def test_host_rx_stalls_only_delays_received_frames_inside_window() -> None:
    packets = traffic()
    window = (T0 + SECOND, T0 + 3 * SECOND)
    result = host_rx_stalls(packets, SLAVE.mac, window, random.Random(1))
    assert result.stalls
    assert all(window[0] <= s.start_ns < s.end_ns <= window[1] for s in result.stalls)
    assert result.delayed_frames > 0
    assert 0 < result.max_delay_ns <= 15_000_000
    assert [p.ts_ns for p in result.packets] == sorted(p.ts_ns for p in result.packets)
    before = {(p.data, p.ts_ns) for p in packets if p.data[6:12] == net.mac(SLAVE.mac)}
    after = {(p.data, p.ts_ns) for p in result.packets if p.data[6:12] == net.mac(SLAVE.mac)}
    assert before == after
    outside = [p for p in packets if not window[0] <= p.ts_ns <= window[1]]
    assert set(outside) <= set(result.packets)


def test_host_rx_stalls_is_deterministic_for_a_seed() -> None:
    packets = traffic()
    window = (T0 + SECOND, T0 + 3 * SECOND)
    first = host_rx_stalls(packets, SLAVE.mac, window, random.Random(7))
    second = host_rx_stalls(packets, SLAVE.mac, window, random.Random(7))
    assert first.stalls == second.stalls
    assert first.packets == second.packets


def test_remove_frames_outage_and_random_sync_loss() -> None:
    packets = traffic(6.0)
    outage = (T0 + SECOND, T0 + SECOND + 600_000_000)
    lossy = (T0 + 3 * SECOND, T0 + 5 * SECOND)
    result = remove_frames(packets, GM.mac, outage, lossy, 0.5, random.Random(3))
    assert len(result.packets) + len(result.removed) == len(packets)
    in_outage = [r for r in result.removed if outage[0] <= r.ts_ns <= outage[1]]
    in_lossy = [r for r in result.removed if lossy[0] <= r.ts_ns <= lossy[1]]
    assert in_outage
    assert in_lossy
    assert len(in_outage) + len(in_lossy) == len(result.removed)
    assert {r.message_type for r in in_lossy} == {int(ptp.MessageType.SYNC)}
    assert all(r.source_port_identity == GM.port.text() for r in result.removed)
    gm = net.mac(GM.mac)
    assert not [p for p in result.packets if p.data[6:12] == gm and outage[0] <= p.ts_ns <= outage[1]]


def test_add_vlan_tag() -> None:
    packets = traffic(1.0)
    tagged = add_vlan_tag(packets, 100, 7)
    for original, packet in zip(packets, tagged, strict=True):
        parsed = parse_frame(packet.data)
        assert parsed is not None
        assert parsed.vlan_ids == (100,)
        assert packet.data[14] >> 5 == 7
        assert packet.orig_len == original.orig_len + 4
    with pytest.raises(ValueError, match="invalid VLAN"):
        add_vlan_tag(packets, 4095, 0)


def test_reencapsulate_udp6_counts() -> None:
    packets = traffic(3.0, Transport.UDPV4)
    noise = Packet(T0, net.ethernet("ff:ff:ff:ff:ff:ff", GM.mac, 0x0806, bytes(28)), 60)
    converted, count, dropped = reencapsulate_udp6([noise, *packets])
    assert (count, dropped) == (len(packets), 1)
    assert all((p := parse_frame(c.data)) is not None and p.transport == "UDPv6" for c in converted)
