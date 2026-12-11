"""Text report: snapshot of the default layout, verbosity levels, result line and sanitising."""

from dataclasses import replace
from pathlib import Path

import pytest

from ptp_analyzer import __version__
from ptp_analyzer.analysis import AnalysisOptions, run_analysis
from ptp_analyzer.model import Severity
from ptp_analyzer.report import TextReport, Verbosity, clean
from ptp_analyzer.report.layout import RULE_WIDTH
from tests.builders import cases, ptp
from tests.builders.capture_files import PcapngBuilder, pcap_bytes
from tests.builders.synth import MasterSpec, Scenario, synthesize
from tests.helpers import write

SNAPSHOTS = Path(__file__).parent / "snapshots"


def render(path: Path, verbosity: Verbosity = Verbosity.NORMAL, fail_on: Severity = Severity.ERROR) -> str:
    run = run_analysis(path, AnalysisOptions())
    return TextReport(run, display_path=path.name, verbosity=verbosity, fail_on=fail_on).render()


def snapshot(name: str, text: str) -> None:
    expected = (SNAPSHOTS / f"{name}.txt").read_text(encoding="utf-8").replace("\r\n", "\n")
    assert text.replace(f"PTP Analyzer {__version__}", "PTP Analyzer VERSION") == expected


@pytest.mark.parametrize("name", ["two_masters_three_slaves", "peer_delay_gptp", "unusual_values"])
def test_default_layout_snapshot(tmp_path: Path, name: str) -> None:
    case = getattr(cases, name)()
    snapshot(name, render(write(tmp_path, case.content, case.name + case.suffix)))


def test_sections_are_ruled(tmp_path: Path) -> None:
    case = cases.udp_ipv4()
    lines = render(write(tmp_path, case.content, "c.pcap")).splitlines()
    headings = [line for line in lines if line.endswith("---")]
    assert [line.split(" ")[0] for line in headings] == ["Messages", "Domain", "Checks", "Findings"]
    assert all(len(line) == RULE_WIDTH for line in headings)
    assert lines[1] == "=" * RULE_WIDTH
    assert lines[-2] == "=" * RULE_WIDTH
    assert lines[-1].startswith("Result    OK")


def test_verbose_adds_interfaces_and_streams(tmp_path: Path) -> None:
    text = render(write(tmp_path, cases.pcapng_multi().content, "c.pcapng"), Verbosity.VERBOSE)
    assert "if 0 eth0: Ethernet, 1 ns, drops: interface 17 / OS 3" in text
    assert "if 2 eth2: Ethernet, 0.931 ns" in text
    assert "L2, to 01:1b:19:00:00:00, seq " in text
    assert "3 interfaces in 2 sections" in text
    signaling = render(write(tmp_path, cases.signaling_management().content, "s.pcap"), Verbosity.VERBOSE)
    assert "TLVs 0x0004 (1)" in signaling
    qinq = render(write(tmp_path, cases.qinq().content, "q.pcap"), Verbosity.VERBOSE)
    assert "VLAN 200/100" in qinq


def test_announce_history(tmp_path: Path) -> None:
    def degrade(moment: int, fields: ptp.AnnounceFields) -> ptp.AnnounceFields:
        return replace(fields, clock_class=7) if moment >= cases.T0 + cases.SECOND else fields

    scenario = Scenario(
        start_ns=cases.T0, duration_ns=2 * cases.SECOND, masters=[MasterSpec(cases.GM)], announce_override=degrade
    )
    path = write(tmp_path, pcap_bytes(synthesize(scenario).records), "a.pcap")
    normal = render(path)
    assert "clockClass 7 (holdover in specification)" in normal
    assert "(2 different Announce contents)" in normal
    verbose = render(path, Verbosity.VERBOSE)
    assert "clockClass 6 (locked to primary reference)" in verbose


def test_quiet_shows_only_warnings_and_result(tmp_path: Path) -> None:
    text = render(write(tmp_path, cases.ipv4_fragments().content, "c.pcap"), Verbosity.QUIET)
    assert text == "Result    OK - no findings at or above 'error' (exit 0)\n"
    text = render(write(tmp_path, cases.truncated_file().content, "t.pcap"), Verbosity.QUIET, Severity.WARNING)
    lines = text.splitlines()
    assert lines[0].startswith("  WARNING CAPTURE_TRUNCATED")
    assert lines[-1] == "Result    PROBLEMS - 1 warning at or above 'warning' (exit 1)"


def test_problems_and_frame_lists(tmp_path: Path) -> None:
    run = run_analysis(write(tmp_path, cases.snaplen_truncated().content, "s.pcap"), AnalysisOptions())
    report = TextReport(run, display_path="s.pcap", verbosity=Verbosity.NORMAL, fail_on=Severity.WARNING)
    assert [finding.code for finding in report.problems] == ["NO_PTP_TRAFFIC", "PTP_MESSAGE_TRUNCATED"]
    text = report.render()
    assert "frames 1, 2, 3, 4, 5, ..." in text
    assert "PROBLEMS - 1 error, 1 warning at or above 'warning' (exit 1)" in text
    verbose = TextReport(run, display_path="s.pcap", verbosity=Verbosity.VERBOSE, fail_on=Severity.ERROR).render()
    assert "frames 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, ..." in verbose


def test_control_characters_from_the_capture_are_neutralised(tmp_path: Path) -> None:
    builder = PcapngBuilder()
    builder.packet(builder.interface(name="eth0\x1b[31m\nfake line"), 1, b"\x00" * 20)
    path = write(tmp_path, builder.to_bytes(), "evil.pcapng")
    run = run_analysis(path, AnalysisOptions())
    # Windows forbids control characters in file names, so the hostile name arrives as the display path.
    text = TextReport(run, display_path="evil\x07.pcapng", verbosity=Verbosity.VERBOSE, fail_on=Severity.ERROR).render()
    assert "\x1b" not in text
    assert "\x07" not in text
    assert "eth0\\x1b[31m\\nfake line" in text
    assert "evil\\x07.pcapng" in text


@pytest.mark.parametrize(
    ("raw", "safe"),
    [
        ("plain", "plain"),
        ("tab\tkept", "tab\tkept"),
        ("a\nb\rc", "a\\nb\\rc"),
        ("\x00\x7f\x9b", "\\x00\\x7f\\x9b"),
        ("x" + chr(0x202E) + "y" + chr(0x2066) + "z" + chr(0x2028), "x\\u202ey\\u2066z\\u2028"),
        ("µs zażółć", "µs zażółć"),
    ],
)
def test_clean(raw: str, safe: str) -> None:
    assert clean(raw) == safe
