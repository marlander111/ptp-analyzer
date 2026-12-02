import itertools

from ptplab.ptp import parse_frame
from tests.builders import ptp
from tests.builders.synth import (
    Endpoint,
    MasterSpec,
    PeerSpec,
    Scenario,
    SlaveSpec,
    Transport,
    queue_delay,
    synthesize,
)

GM = Endpoint("00:1b:19:00:00:01", "10.0.0.1", "fd00::1")
SLAVE = Endpoint("02:00:00:00:00:11", "10.0.0.11", "fd00::11")
T0 = 3_000 * 1_000_000_000
SECOND = 1_000_000_000


def counts(scenario: Scenario) -> dict[int, int]:
    result: dict[int, int] = {}
    for expected in synthesize(scenario).manifest:
        assert expected is not None
        result[expected.message_type] = result.get(expected.message_type, 0) + 1
    return result


def test_g8275_1_rates() -> None:
    scenario = Scenario(start_ns=T0, duration_ns=10 * SECOND, masters=[MasterSpec(GM)], slaves=[SlaveSpec(SLAVE, GM)])
    found = counts(scenario)
    assert found[ptp.MessageType.SYNC] == found[ptp.MessageType.FOLLOW_UP] == 160
    assert found[ptp.MessageType.ANNOUNCE] == 80
    assert found[ptp.MessageType.DELAY_REQ] == found[ptp.MessageType.DELAY_RESP]
    assert 100 <= found[ptp.MessageType.DELAY_REQ] <= 220


def test_records_sorted_manifest_aligned_and_deterministic() -> None:
    scenario = Scenario(
        start_ns=T0,
        duration_ns=3 * SECOND,
        transport=Transport.UDPV6,
        masters=[MasterSpec(GM)],
        slaves=[SlaveSpec(SLAVE, GM)],
        seed=5,
    )
    first, second = synthesize(scenario), synthesize(scenario)
    assert first == second
    times = [r.ts_ns for r in first.records]
    assert times == sorted(times)
    for record, expected in zip(first.records, first.manifest, strict=True):
        parsed = parse_frame(record.data)
        assert parsed is not None
        assert expected is not None
        assert (parsed.message_type, parsed.sequence_id, parsed.source_port_identity) == (
            expected.message_type,
            expected.sequence_id,
            expected.source,
        )


def test_randomised_delay_req_stays_within_two_periods() -> None:
    scenario = Scenario(start_ns=T0, duration_ns=20 * SECOND, slaves=[SlaveSpec(SLAVE, GM, respond=False)])
    times = [r.ts_ns for r in synthesize(scenario).records]
    gaps = [b - a for a, b in itertools.pairwise(times)]
    assert max(gaps) <= 125_000_000
    assert min(gaps) >= 1
    fixed = Scenario(
        start_ns=T0, duration_ns=2 * SECOND, slaves=[SlaveSpec(SLAVE, GM, respond=False, randomized=False)]
    )
    fixed_times = [r.ts_ns for r in synthesize(fixed).records]
    assert {b - a for a, b in itertools.pairwise(fixed_times)} == {62_500_000}


def test_one_step_unicast_and_correction() -> None:
    scenario = Scenario(
        start_ns=T0,
        duration_ns=SECOND,
        transport=Transport.UDPV4,
        masters=[MasterSpec(GM, two_step=False, unicast_to=SLAVE, correction_ns=3.0)],
    )
    syncs = [parse_frame(r.data) for r in synthesize(scenario).records]
    sync = next(f for f in syncs if f is not None and f.message_type == ptp.MessageType.SYNC)
    assert not sync.two_step
    assert sync.flags & ptp.Flag.UNICAST
    assert sync.dst_ip == SLAVE.ipv4
    assert sync.correction_ns == 3.0
    assert sync.timestamp_ns == T0
    assert counts(scenario).get(ptp.MessageType.FOLLOW_UP) is None


def test_peer_delay_both_directions() -> None:
    scenario = Scenario(start_ns=T0, duration_ns=2 * SECOND, peers=[PeerSpec(SLAVE, GM)])
    found = counts(scenario)
    assert found == {
        ptp.MessageType.PDELAY_REQ: 4,
        ptp.MessageType.PDELAY_RESP: 4,
        ptp.MessageType.PDELAY_RESP_FOLLOW_UP: 4,
    }


def test_queue_delay_shape() -> None:
    delay = queue_delay(T0, T0 + 2 * SECOND, 1_000_000)
    assert delay(T0 - 1, ptp.MessageType.SYNC) == 0
    assert delay(T0 + SECOND, ptp.MessageType.SYNC) == 1_000_000
    assert delay(T0 + SECOND // 2, ptp.MessageType.FOLLOW_UP) == 500_000
    assert delay(T0 + SECOND, ptp.MessageType.ANNOUNCE) == 0


def test_master_stop_and_drop_hook() -> None:
    def drop(_: int, message_type: int, sequence_id: int) -> bool:
        return message_type == ptp.MessageType.ANNOUNCE and sequence_id == 0

    scenario = Scenario(start_ns=T0, duration_ns=2 * SECOND, masters=[MasterSpec(GM, stop_ns=T0 + SECOND)], drop=drop)
    found = counts(scenario)
    assert found[ptp.MessageType.SYNC] == 16
    assert found[ptp.MessageType.ANNOUNCE] == 7
