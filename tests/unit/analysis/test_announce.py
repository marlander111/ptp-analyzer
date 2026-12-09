"""A2 announce: clockClass categories, Announce content events and grandmaster changes per domain."""

from pathlib import Path

import pytest

from ptp_analyzer.analysis import AnalysisRun, CheckStatus
from ptp_analyzer.model import Severity
from tests.builders import ptp
from tests.builders.scenarios import (
    ANNOUNCE_INTERVAL,
    GM2,
    GM2_MAC,
    T0,
    TRACEABLE,
    AnnounceContent,
    announces,
    master,
    slave,
)
from tests.helpers import analyze_records, codes, finding

LOCKED = AnnounceContent()


def run(tmp_path: Path, contents: list[AnnounceContent], *, domain: int = 24) -> AnalysisRun:
    return analyze_records(tmp_path, announces(contents, domain=domain), only=("announce",))


def test_healthy_grandmaster(tmp_path: Path) -> None:
    result = analyze_records(tmp_path, master(40) + slave(40), only=("announce",))
    assert result.findings == []
    (check,) = result.checks
    assert check.status is CheckStatus.PASS
    assert check.summary == "GM 001b19.fffe.000001, clockClass 6 (locked to primary reference), 20 Announce"


def test_degradation_and_recovery(tmp_path: Path) -> None:
    untraceable = TRACEABLE & ~(ptp.Flag.TIME_TRACEABLE | ptp.Flag.FREQUENCY_TRACEABLE)
    contents = [LOCKED] * 10 + [AnnounceContent(7)] * 10 + [AnnounceContent(140, untraceable)] * 10 + [LOCKED] * 10
    result = analyze_records(tmp_path, announces(contents), only=("announce",))
    found = {item.code: item for item in result.findings}
    assert found["ANNOUNCE_CLOCK_CLASS_HOLDOVER"].severity is Severity.WARNING
    assert found["ANNOUNCE_CLOCK_CLASS_DEGRADED"].severity is Severity.ERROR
    assert found["ANNOUNCE_CLOCK_CLASS_RECOVERED"].severity is Severity.INFO
    assert found["ANNOUNCE_CLOCK_CLASS_HOLDOVER"].message.endswith("clockClass 6 -> 7 (holdover in specification)")
    assert found["ANNOUNCE_CLOCK_CLASS_DEGRADED"].frame_nos == (21,)
    assert found["ANNOUNCE_CLOCK_CLASS_DEGRADED"].capture_ns_start == T0 + 20 * ANNOUNCE_INTERVAL
    assert found["ANNOUNCE_TRACEABILITY_LOST"].message.endswith("timeTraceable and frequencyTraceable cleared")
    assert "ANNOUNCE_TRACEABILITY_RESTORED" in found
    assert "ANNOUNCE_CLOCK_QUALITY_CHANGED" not in found
    (check,) = result.checks
    assert check.status is CheckStatus.FAIL
    assert check.summary.endswith("clockClass 6 -> 7 -> 140 -> 6, traceability lost 1x, 40 Announce")


@pytest.mark.parametrize(
    ("domain", "clock_class", "code"),
    [
        (24, 248, "ANNOUNCE_CLOCK_CLASS_DEGRADED"),
        (24, 7, "ANNOUNCE_CLOCK_CLASS_HOLDOVER"),
        (24, 13, "ANNOUNCE_CLOCK_CLASS_UNEXPECTED"),
        (24, 255, "ANNOUNCE_CLOCK_CLASS_UNEXPECTED"),
        (0, 248, "ANNOUNCE_CLOCK_CLASS_DEFAULT"),
    ],
)
def test_state_since_capture_start(tmp_path: Path, domain: int, clock_class: int, code: str) -> None:
    result = run(tmp_path, [AnnounceContent(clock_class)] * 5, domain=domain)
    item = finding(result, code)
    expected = "not defined for this profile" if code.endswith("UNEXPECTED") else "since capture start"
    assert item.message.endswith(expected)


@pytest.mark.parametrize(
    ("classes", "codes_expected"),
    [
        ((140, 7), {"ANNOUNCE_CLOCK_CLASS_DEGRADED", "ANNOUNCE_CLOCK_CLASS_HOLDOVER"}),
        ((140, 150), {"ANNOUNCE_CLOCK_CLASS_DEGRADED"}),
        ((6, 13), {"ANNOUNCE_CLOCK_CLASS_UNEXPECTED"}),
    ],
)
def test_transitions_between_categories(tmp_path: Path, classes: tuple[int, int], codes_expected: set[str]) -> None:
    contents = [AnnounceContent(classes[0])] * 5 + [AnnounceContent(classes[1])] * 5
    assert codes(run(tmp_path, contents)) == codes_expected


def test_improvement_within_degraded_states(tmp_path: Path) -> None:
    contents = [AnnounceContent(140)] * 5 + [AnnounceContent(7)] * 5
    holdover = finding(run(tmp_path, contents), "ANNOUNCE_CLOCK_CLASS_HOLDOVER")
    assert holdover.message.endswith("(improved)")


def test_locked_to_locked_is_a_quality_change(tmp_path: Path) -> None:
    contents = [AnnounceContent(6)] * 5 + [AnnounceContent(13, clock_accuracy=0x22)] * 5
    item = finding(run(tmp_path, contents, domain=0), "ANNOUNCE_CLOCK_QUALITY_CHANGED")
    assert item.message == (
        "port 001b19.fffe.000001-1: clockClass 6 -> 13 (locked to application-specific time) (frame 6); "
        "clockAccuracy 0x21 -> 0x22 (frame 6)"
    )


def test_utc_offset_leap_and_priority(tmp_path: Path) -> None:
    contents = (
        [LOCKED] * 5
        + [AnnounceContent(flags=TRACEABLE | ptp.Flag.LEAP_61)] * 5
        + [AnnounceContent(utc_offset=38)] * 5
        + [AnnounceContent(utc_offset=39, priority1=100)] * 5
    )
    result = run(tmp_path, contents)
    found = {item.code: item.message for item in result.findings}
    assert found["ANNOUNCE_LEAP_PENDING"].endswith("leap61 (positive leap second) announced")
    assert found["ANNOUNCE_LEAP_SECOND_APPLIED"].endswith("currentUtcOffset 37 -> 38")
    assert found["ANNOUNCE_UTC_OFFSET_CHANGED"].endswith("38 -> 39 without a leap second announcement")
    assert found["ANNOUNCE_PRIORITY_CHANGED"].endswith("priority 128/128 -> 100/128")
    assert found["ANNOUNCE_PRIORITY1_PROFILE"].endswith("priority1 100 where g8275.1 requires 128")


def test_uncertainty_timescale_source_and_steps(tmp_path: Path) -> None:
    arbitrary = TRACEABLE & ~ptp.Flag.PTP_TIMESCALE
    contents = [AnnounceContent(flags=TRACEABLE | ptp.Flag.SYNCHRONIZATION_UNCERTAIN)] * 3 + [
        AnnounceContent(flags=arbitrary, time_source=0xA0, steps_removed=1)
    ] * 3
    result = run(tmp_path, contents)
    assert codes(result) == {
        "ANNOUNCE_SYNC_UNCERTAIN",
        "ANNOUNCE_TIMESCALE_CHANGED",
        "ANNOUNCE_TIME_SOURCE_CHANGED",
        "ANNOUNCE_STEPS_REMOVED_CHANGED",
    }
    assert finding(result, "ANNOUNCE_TIME_SOURCE_CHANGED").message.endswith("timeSource GNSS -> internal oscillator")


def test_uncertainty_set_later(tmp_path: Path) -> None:
    contents = [LOCKED] * 3 + [AnnounceContent(flags=TRACEABLE | ptp.Flag.SYNCHRONIZATION_UNCERTAIN)] * 3
    assert finding(run(tmp_path, contents), "ANNOUNCE_SYNC_UNCERTAIN").message.endswith("synchronizationUncertain set")


def test_repeated_events_are_aggregated(tmp_path: Path) -> None:
    contents = [state for _ in range(5) for state in (AnnounceContent(6), AnnounceContent(7))]
    holdover = finding(run(tmp_path, contents), "ANNOUNCE_CLOCK_CLASS_HOLDOVER")
    assert holdover.data["count"] == 5
    assert holdover.message.endswith("; and 2 more")
    assert "(frame 2)" in holdover.message
    summary = run(tmp_path, contents).checks[0].summary
    assert "clockClass 6 -> 7 -> 6 -> ... -> 6 -> 7 (9 changes)" in summary


def test_grandmaster_hand_over_between_ports(tmp_path: Path) -> None:
    gm2 = GM2.encode()[:8]
    first = announces([LOCKED] * 20)
    second = announces(
        [AnnounceContent(grandmaster=gm2)] * 20, port=GM2, mac=GM2_MAC, start_ns=T0 + 20 * ANNOUNCE_INTERVAL
    )
    back = announces([LOCKED] * 20, start_ns=T0 + 44 * ANNOUNCE_INTERVAL, first_sequence=20)
    result = analyze_records(tmp_path, first + second + back, only=("announce",))
    changes = [item for item in result.findings if item.code == "ANNOUNCE_GM_CHANGED"]
    assert [item.data["grandmaster"] for item in changes] == ["001b19.fffe.000002", "001b19.fffe.000001"]
    assert changes[0].message == (
        "domain 24: grandmaster changed 001b19.fffe.000001 -> 001b19.fffe.000002 "
        "(announced by port 001b19.fffe.000002-1)"
    )
    assert changes[1].message.endswith("after 625 ms without Announce)")
    assert changes[0].frame_nos == (20, 21)
    statuses = {str(check.port.port): check.status for check in result.checks}
    assert statuses == {"001b19.fffe.000001-1": CheckStatus.WARN, "001b19.fffe.000002-1": CheckStatus.WARN}


def test_grandmaster_change_on_one_port(tmp_path: Path) -> None:
    contents = [LOCKED] * 10 + [AnnounceContent(grandmaster=GM2.encode()[:8], steps_removed=1)] * 10
    result = run(tmp_path, contents)
    assert codes(result, Severity.WARNING) == {"ANNOUNCE_GM_CHANGED"}
    assert "ANNOUNCE_STEPS_REMOVED_CHANGED" not in codes(result)


def test_concurrent_grandmasters_are_no_change(tmp_path: Path) -> None:
    gm2 = GM2.encode()[:8]
    records = announces([LOCKED] * 30) + announces(
        [AnnounceContent(grandmaster=gm2)] * 30, port=GM2, mac=GM2_MAC, start_ns=T0 + 1_000
    )
    result = analyze_records(tmp_path, records, only=("announce",))
    assert codes(result) == {"ANNOUNCE_MULTIPLE_GM"}
    item = finding(result, "ANNOUNCE_MULTIPLE_GM")
    assert item.severity is Severity.INFO
    assert item.message.startswith("domain 24: 2 grandmasters announced at the same time")
    assert {check.status for check in result.checks} == {CheckStatus.PASS}
    assert all(item in check.findings for check in result.checks)


def test_unknown_enums_do_not_crash(tmp_path: Path) -> None:
    contents = [AnnounceContent(clock_accuracy=0x22, time_source=0x40)] * 3
    assert run(tmp_path, contents).findings == []


def test_same_grandmaster_resuming_before_a_change(tmp_path: Path) -> None:
    gm2 = GM2.encode()[:8]
    first = announces([LOCKED] * 10)
    resumed = announces([LOCKED] * 10, start_ns=T0 + 15 * ANNOUNCE_INTERVAL, first_sequence=10)
    copy = announces([LOCKED] * 3, start_ns=T0 + 16 * ANNOUNCE_INTERVAL + 1_000, first_sequence=40, domain=24)
    later = announces(
        [AnnounceContent(grandmaster=gm2)] * 10, port=GM2, mac=GM2_MAC, start_ns=T0 + 26 * ANNOUNCE_INTERVAL
    )
    result = analyze_records(tmp_path, first + resumed + copy + later, only=("announce",))
    changes = [item for item in result.findings if item.code == "ANNOUNCE_GM_CHANGED"]
    assert len(changes) == 1
    assert changes[0].data["previous"] == "001b19.fffe.000001"
