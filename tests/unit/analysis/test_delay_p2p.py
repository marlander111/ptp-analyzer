"""A8 delay_p2p: Pdelay triples, turnaround, responders and requester timing."""

from pathlib import Path

from ptp_analyzer.analysis import AnalysisOptions, AnalysisRun, CheckStatus, run_analysis
from ptp_analyzer.model import Severity
from tests.builders import cases, ptp
from tests.builders.capture_files import Record
from tests.builders.scenarios import PEER_B, PEER_B_MAC, PEER_C, PEER_C_MAC, Responder, peer_delay
from tests.helpers import analyze_records, codes, finding, write


def peer(tmp_path: Path, records: list[Record]) -> AnalysisRun:
    return analyze_records(tmp_path, records, only=("delay_p2p",))


def test_healthy_link(tmp_path: Path) -> None:
    run = peer(tmp_path, peer_delay(40))
    assert run.findings == []
    (check,) = run.checks
    assert check.status is CheckStatus.PASS
    assert check.summary == (
        "Pdelay_Req 40 (log 0 declared) -> 001b19.fffe.00000b-1, 40/40 answered, response p99 200 µs, "
        "turnaround p50 50 µs"
    )


def test_one_step_turnaround_from_the_correction(tmp_path: Path) -> None:
    run = peer(tmp_path, peer_delay(10, two_step=False, correction_scaled=ptp.correction_scaled(30_000)))
    assert run.findings == []
    assert run.checks[0].summary.endswith("turnaround p50 30 µs")


def test_link_faults(tmp_path: Path) -> None:
    both = (Responder(PEER_B, PEER_B_MAC), Responder(PEER_C, PEER_C_MAC))
    multiple = finding(peer(tmp_path, peer_delay(40, responders=both)), "PDELAY_MULTIPLE_RESPONDERS")
    assert "answered by more than one port (001b19.fffe.00000b-1, 001b19.fffe.00000c-1)" in multiple.message
    negative = finding(
        peer(tmp_path, peer_delay(40, request_receipt=150_000, response_origin=100_000)), "PDELAY_TURNAROUND_NEGATIVE"
    )
    assert "worst -50 µs" in negative.message
    assert codes(peer(tmp_path, peer_delay(40, skip_follow_up={5, 6}))) == {"PDELAY_FUP_MISSING"}
    late = peer(tmp_path, peer_delay(40, late={10}))
    assert codes(late, Severity.WARNING) == {"PDELAY_RESP_LATE"}
    gap = finding(peer(tmp_path, peer_delay(40, pauses={20})), "PDELAY_REQ_GAP")
    assert gap.message.endswith("longer than 2.300 s (2.3 x 1.000 s), longest 4.000 s")


def test_no_responder_fails_and_missing_answers_warn(tmp_path: Path) -> None:
    none = peer(tmp_path, peer_delay(20, responders=()))
    assert finding(none, "PDELAY_NONE").severity is Severity.ERROR
    assert none.checks[0].status is CheckStatus.FAIL
    records = peer_delay(40)
    lost = [record for record in records if record.ts_ns != records[3 * 10 + 1].ts_ns]
    missing = peer(tmp_path, lost)
    assert "PDELAY_RESP_MISSING" in codes(missing)


def test_responses_to_an_unseen_requester(tmp_path: Path) -> None:
    hidden = ptp.PortIdentity.from_mac("00:1b:19:00:00:0d")
    answers = [record for record in peer_delay(10, requester=hidden) if record.data[14] & 0x0F != 0x02]
    run = peer(tmp_path, answers)
    item = finding(run, "PDELAY_ORPHAN")
    assert item.message.startswith("port 001b19.fffe.00000b-1: 10 Pdelay_Resp to 001b19.fffe.00000d-1")
    assert run.checks[0].summary == "answers ports not in the capture"


def test_builder_gptp_link_passes(tmp_path: Path) -> None:
    case = cases.peer_delay_gptp()
    path = write(tmp_path, case.content, case.name + case.suffix)
    run = run_analysis(path, AnalysisOptions(only=("delay_p2p",)))
    assert run.findings == []
    assert {check.status for check in run.checks} == {CheckStatus.PASS}
