"""Text report: the per-session Checks section, findings by verbosity and the forced-profile header."""

from pathlib import Path

from ptp_analyzer.analysis import AnalysisOptions, run_analysis
from ptp_analyzer.model import Severity
from ptp_analyzer.profiles import G8275_1, Profile
from ptp_analyzer.report import TextReport, Verbosity
from tests.builders import cases
from tests.builders.capture_files import Record, pcap_bytes
from tests.builders.scenarios import DEFAULT_RESPONDER, Responder, master, ordered, slave
from tests.helpers import write


def report(
    path: Path,
    verbosity: Verbosity = Verbosity.NORMAL,
    *,
    profile: Profile | None = None,
    only: tuple[str, ...] = (),
) -> str:
    run = run_analysis(path, AnalysisOptions(only=only, profile=profile))
    return TextReport(run, display_path=path.name, verbosity=verbosity, fail_on=Severity.ERROR).render()


def capture(tmp_path: Path, records: list[Record], name: str = "c.pcap") -> Path:
    return write(tmp_path, pcap_bytes(ordered(records)), name)


def section(text: str, title: str) -> list[str]:
    lines = text.splitlines()
    start = next(index for index, line in enumerate(lines) if line.startswith(title))
    end = next((index for index in range(start + 1, len(lines)) if not lines[index]), len(lines))
    return lines[start + 1 : end]


def missing_answers(index: int) -> tuple[Responder, ...]:
    return () if index in (20, 21) else (DEFAULT_RESPONDER,)


def test_passing_sessions_are_collapsed(tmp_path: Path) -> None:
    text = report(capture(tmp_path, master(80) + slave(80)))
    assert section(text, "Checks") == [
        "Domain 24  master 001b19.fffe.000001-1",
        "  all checks PASS (announce, addressing, sequence, intervals, two_step, delay_e2e, capture_relation, "
        "correction)",
        "Domain 24  slave 020000.fffe.000011-1 -> master 001b19.fffe.000001-1",
        "  all checks PASS (addressing, sequence, delay_e2e, capture_relation)",
    ]
    assert section(text, "Findings (>= warning)") == ["  none (1 info finding, shown with -v)"]


def test_a_session_with_a_problem_is_expanded(tmp_path: Path) -> None:
    text = report(capture(tmp_path, master(80) + slave(80, responders=missing_answers)))
    rows = section(text, "Checks")
    assert rows[3:] == [
        "  addressing   PASS  02:00:00:00:00:11 -> 01:1b:19:00:00:00",
        "  sequence     PASS  Delay_Req 80: continuous",
        "  delay_e2e    WARN  Delay_Req 80 (log -4 granted), 78/80 answered, response p50 200 µs p99 200 µs, "
        "longest pause 62.5 ms",
        "  capture_relation PASS  delta_rev slave: MAD 0 ns, p99 0 ns",
    ]
    findings = section(text, "Findings (>= warning)")
    assert findings[0] == "  WARNING DRESP_MISSING  slave 020000.fffe.000011-1: 2 of 79 Delay_Req without Delay_Resp"
    assert findings[1].startswith("          at +1.323 s .. +1.385 s, frames ")


def test_verbose_expands_everything_and_shows_info(tmp_path: Path) -> None:
    case = cases.two_masters_three_slaves()
    path = write(tmp_path, case.content, case.name + case.suffix)
    normal = report(path)
    assert "  none (3 info findings, shown with -v)" in normal
    verbose = report(path, Verbosity.VERBOSE)
    assert "  all checks PASS" not in verbose
    assert "  announce     PASS  GM 001b19.fffe.000001" in verbose
    info = section(verbose, "Findings ---")
    assert info[0].startswith("  INFO    ANNOUNCE_MULTIPLE_GM  domain 24: 2 grandmasters announced at the same time")
    assert "Z)" in info[1]


def test_quiet_lists_only_failing_checks(tmp_path: Path) -> None:
    text = report(capture(tmp_path, master(80) + slave(80, responders=missing_answers)), Verbosity.QUIET)
    lines = text.splitlines()
    assert lines[:2] == [
        "Domain 24  slave 020000.fffe.000011-1 -> master 001b19.fffe.000001-1",
        "  delay_e2e    WARN  Delay_Req 80 (log -4 granted), 78/80 answered, response p50 200 µs p99 200 µs, "
        "longest pause 62.5 ms",
    ]
    assert lines[2].startswith("  WARNING DRESP_MISSING")
    assert lines[-1] == "Result    OK - no findings at or above 'error' (exit 0)"


def test_long_evidence_lists_name_the_total(tmp_path: Path) -> None:
    text = report(capture(tmp_path, master(80) + slave(64, responders=lambda _index: ())), Verbosity.VERBOSE)
    assert "... (64 in total)" in text
    assert "stream 020000.fffe.000011-1 Delay_Req d24 L2" in text


def test_forced_profile_header_lists_conflicts(tmp_path: Path) -> None:
    case = cases.udp_ipv4()
    text = report(write(tmp_path, case.content, case.name + case.suffix), profile=G8275_1)
    assert (
        "Profile   g8275.1 (forced for domain 0); conflicts: UDPv4 transport where g8275.1 allows L2; "
        "domain 0 outside 24-43 of g8275.1"
    ) in text
    assert "WARNING PROFILE_TRANSPORT_MISMATCH" in text


def test_only_selected_checks_are_listed(tmp_path: Path) -> None:
    text = report(capture(tmp_path, master(80) + slave(80)), Verbosity.VERBOSE, only=("sequence",))
    assert "Messages ---" not in text
    assert section(text, "Checks") == [
        "Domain 24  master 001b19.fffe.000001-1",
        "  sequence     PASS  Sync 80, Follow_Up 80, Announce 40: continuous",
        "Domain 24  slave 020000.fffe.000011-1 -> master 001b19.fffe.000001-1",
        "  sequence     PASS  Delay_Req 80: continuous",
    ]
