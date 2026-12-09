"""Shared analysis infrastructure: check status, finding evidence, numeric helpers and sequence matching."""

import pytest

from ptp_analyzer.analysis import CheckResult, CheckStatus, FindingCode
from ptp_analyzer.analysis.evidence import (
    EVIDENCE_LIMIT,
    interval_ns,
    make_finding,
    median,
    median_step,
    messages,
    percentile,
    plural,
    sequence_step,
    usable_log,
)
from ptp_analyzer.analysis.matching import Event, match_by_sequence
from ptp_analyzer.codec.messages import PortIdentity
from ptp_analyzer.model import Severity
from ptp_analyzer.streams import PortKey

PORT = PortKey(24, 0, PortIdentity(bytes(8), 1))


@pytest.mark.parametrize(
    ("codes", "status"),
    [
        ((), CheckStatus.PASS),
        ((FindingCode.ANNOUNCE_CLOCK_CLASS_RECOVERED,), CheckStatus.PASS),
        ((FindingCode.SEQ_GAP, FindingCode.ANNOUNCE_MULTIPLE_GM), CheckStatus.WARN),
        ((FindingCode.SEQ_GAP, FindingCode.DRESP_NONE), CheckStatus.FAIL),
    ],
)
def test_status_is_the_worst_severity(codes: tuple[FindingCode, ...], status: CheckStatus) -> None:
    findings = tuple(make_finding(code, "test", "message") for code in codes)
    assert CheckResult("check", PORT, "summary", findings).status is status


def test_not_applicable_wins() -> None:
    result = CheckResult("check", PORT, "", (make_finding(FindingCode.DRESP_NONE, "t", "m"),), "1 message")
    assert result.status is CheckStatus.NOT_APPLICABLE


def test_make_finding_bounds_evidence_and_orders_times() -> None:
    frames = list(range(1, 30))
    item = make_finding(FindingCode.SEQ_GAP, "sequence", "text", frames=frames, start=50, end=10, lost=3)
    assert item.severity is Severity.WARNING
    assert item.frame_nos == tuple(range(1, EVIDENCE_LIMIT + 1))
    assert item.data == {"lost": 3, "frames_total": 29}
    assert (item.capture_ns_start, item.capture_ns_end) == (10, 50)
    small = make_finding(FindingCode.SEQ_GAP, "sequence", "text", frames=[3])
    assert "frames_total" not in small.data


def test_numeric_helpers() -> None:
    assert interval_ns(-4) == 62_500_000
    assert interval_ns(1) == 2_000_000_000
    assert interval_ns(-60) == 1
    assert usable_log(-24) == -24
    assert usable_log(24) == 24
    assert usable_log(-25) is None
    assert usable_log(0x7F) is None
    assert usable_log(None) is None
    assert sequence_step(65535, 0) == 1
    assert sequence_step(5, 5) == 0
    assert sequence_step(5, 4) == 65535
    assert percentile([1, 2, 3, 4], 0.5) == 2
    assert percentile([1, 2, 3, 4], 0.99) == 4
    assert percentile([7], 0.0) == 7
    assert median([3, 1, 2]) == 2
    assert median([1, 2, 3, 4]) == 2
    assert median_step([0, 10, 10, 30, 25]) == 10
    assert median_step([5]) is None
    assert plural(1, "gap") == "1 gap"
    assert plural(2, "gap") == "2 gaps"
    assert messages(2, "Delay_Req") == "2 Delay_Req"
    with pytest.raises(ValueError, match="empty"):
        percentile([], 0.5)
    with pytest.raises(ValueError, match="empty"):
        median([])


def test_matching_by_sequence_and_window() -> None:
    requests = [Event(100, 1, 1), Event(200, 2, 3), Event(300, 3, 5), Event(400, 1, 7)]
    responses = [
        Event(150, 1, 2, tag=10),
        Event(160, 1, 4, tag=11),
        Event(260, 2, 6, tag=12),
        Event(90, 3, 8, tag=13),
        Event(1000, 9, 9, tag=14),
    ]
    result = match_by_sequence(requests, responses, before_ns=5, after_ns=100)
    matched = {request.frame_no: [response.tag for response in found] for request, found in result.matched}
    assert matched == {1: [10, 11], 3: [12]}
    assert [event.frame_no for event in result.unanswered] == [5, 7]
    assert [event.tag for event in result.orphans] == [13, 14]


def test_reused_sequence_ids_never_match_old_responses() -> None:
    requests = [Event(0, 7, 1), Event(10_000, 7, 3)]
    responses = [Event(50, 7, 2, tag=1), Event(10_050, 7, 4, tag=2)]
    result = match_by_sequence(requests, responses, before_ns=0, after_ns=100)
    assert [[response.tag for response in found] for _, found in result.matched] == [[1], [2]]
    assert not result.orphans
