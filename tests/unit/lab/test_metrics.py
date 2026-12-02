from pathlib import Path

from ptplab.metrics import (
    Sample,
    announce_changes,
    delay_pairs,
    forward_delta,
    inter_arrival,
    load_capture,
    response_time,
    reverse_delta,
    sequence_gaps,
    split_window,
)
from ptplab.ptp import MsgType
from tests.builders import ptp
from tests.builders.capture_files import pcap_bytes
from tests.builders.synth import Endpoint, MasterSpec, Scenario, SlaveSpec, synthesize

GM = Endpoint("00:1b:19:00:00:01")
SLAVE = Endpoint("02:00:00:00:00:11")
T0 = 2_000 * 1_000_000_000
SECOND = 1_000_000_000


def capture(tmp_path: Path, scenario: Scenario) -> Path:
    path = tmp_path / "c.pcap"
    path.write_bytes(pcap_bytes(synthesize(scenario).records))
    return path


def base(**kwargs: object) -> Scenario:
    scenario = Scenario(start_ns=T0, duration_ns=3 * SECOND, masters=[MasterSpec(GM)], slaves=[SlaveSpec(SLAVE, GM)])
    for key, value in kwargs.items():
        setattr(scenario, key, value)
    return scenario


def test_forward_and_reverse_delta_match_synthesised_path(tmp_path: Path) -> None:
    cap = load_capture(capture(tmp_path, base(path_delay_ns=12_000, turnaround_ns=150_000)))
    gm, slave = GM.port.text(), SLAVE.port.text()
    fwd = forward_delta(cap, gm, 24)
    assert fwd
    assert all(abs(s.value - 12.0) < 1e-6 for s in fwd)
    pairs = delay_pairs(cap, slave, 24)
    assert pairs
    assert all(p.resp is not None for p in pairs)
    assert all(abs(s.value - 12.0) < 1e-6 for s in reverse_delta(pairs))
    assert all(abs(s.value - 0.174) < 1e-9 for s in response_time(pairs))


def test_inter_arrival_and_sequence_gaps_with_wrap(tmp_path: Path) -> None:
    def drop(_: int, message_type: int, sequence_id: int) -> bool:
        return message_type == ptp.MessageType.SYNC and sequence_id in (65_535, 2, 3)

    cap = load_capture(capture(tmp_path, base(masters=[MasterSpec(GM, sequence_start=65_530)], drop=drop)))
    syncs = cap.from_source(MsgType.SYNC, GM.port.text())
    gaps = sequence_gaps(syncs)
    assert [g.missing for g in gaps] == [1, 2]
    assert inter_arrival(syncs)[0].value == 62.5


def test_announce_changes_is_run_length(tmp_path: Path) -> None:
    def degrade(t: int, fields: ptp.AnnounceFields) -> ptp.AnnounceFields:
        if t >= T0 + SECOND:
            return ptp.AnnounceFields(fields.grandmaster_identity, clock_class=7)
        return fields

    cap = load_capture(capture(tmp_path, base(announce_override=degrade)))
    states = announce_changes(cap, 24)
    assert [s.clock_class for s in states] == [6, 7]
    assert states[1].t_ns >= T0 + SECOND


def test_split_window_with_guard_and_transform() -> None:
    samples = [Sample(t, float(t), t) for t in (0, 5, 10, 20, 30)]
    stats = split_window(samples, [(9, 21)], guard_ns=4)
    assert stats.inside == [10.0, 20.0]
    assert stats.outside == [0.0, 30.0]
    assert (stats.inside_max, stats.outside_max, stats.outside_median) == (20.0, 30.0, 15.0)
    shifted = split_window(samples, [(9, 21)], guard_ns=0, transform=15.0)
    assert shifted.inside == [5.0, 5.0]
    empty = split_window([], [(0, 1)], 0)
    assert empty.outside_p99 != empty.outside_p99  # NaN
