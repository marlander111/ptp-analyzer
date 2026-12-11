"""Text report: the Incidents section, the Quality line and incidents in the result line and exit status."""

from pathlib import Path

from ptp_analyzer.analysis import AnalysisOptions, run_analysis
from ptp_analyzer.cli import ExitCode, main
from ptp_analyzer.episodes import find_episodes
from ptp_analyzer.model import Severity
from ptp_analyzer.report import TextReport, Verbosity
from tests.builders.capture_files import Record, pcap_bytes
from tests.builders.scenarios import AnnounceContent, announces, master, ordered, slave
from tests.helpers import write

MS = 1_000_000


def capture(tmp_path: Path, records: list[Record]) -> Path:
    return write(tmp_path, pcap_bytes(ordered(records)), "c.pcap")


def report(
    path: Path, verbosity: Verbosity = Verbosity.NORMAL, fail_on: Severity = Severity.ERROR, *, episodes: bool = True
) -> TextReport:
    run = run_analysis(path, AnalysisOptions())
    found = find_episodes(run) if episodes else None
    return TextReport(run, display_path=path.name, verbosity=verbosity, fail_on=fail_on, episodes=found)


def section(text: str, title: str) -> list[str]:
    lines = text.splitlines()
    start = next(index for index, line in enumerate(lines) if line.startswith(title))
    end = next((index for index in range(start + 1, len(lines)) if not lines[index]), len(lines))
    return lines[start + 1 : end]


def burst(tmp_path: Path) -> Path:
    return capture(tmp_path, master(240, delay=lambda index: 3 * MS if 100 <= index < 112 else 0) + slave(230))


def spikes(tmp_path: Path, slots: tuple[int, ...]) -> Path:
    return capture(tmp_path, master(600, delay=lambda index: 3 * MS if index in slots else 0))


def test_warning_incident_by_default(tmp_path: Path) -> None:
    text = report(burst(tmp_path)).render()
    rows = section(text, "Incidents (>= warning)")
    assert rows[0].startswith("  #1 WARNING +6.253 s .. +6.941 s (687.5 ms)  2026-11-30T00:53:26.253000000Z")
    delta = next(row for row in rows if "delta_fwd" in row)
    assert delta.endswith("Sync from 001b19.fffe.000001-1 d24: 12 anomalies, worst +3 ms at frame 449 (threshold 1 ms)")
    assert text.index("Incidents (>= warning)") < text.index("Messages ---")


def test_spikes_are_only_listed_by_default(tmp_path: Path) -> None:
    text = report(spikes(tmp_path, (100, 400))).render()
    assert section(text, "Incidents (>= warning)") == [
        "  none",
        "  short spikes (info, single anomalies, details with -v): #1 +6.253 s, #2 +25.003 s",
    ]
    many = report(spikes(tmp_path, tuple(range(10, 600, 50)))).render()
    assert section(many, "Incidents (>= warning)")[1].endswith("#8 +22.503 s, ...")


def test_verbose_lists_every_episode(tmp_path: Path) -> None:
    text = report(spikes(tmp_path, (100,)), Verbosity.VERBOSE).render()
    rows = section(text, "Incidents ---")
    assert rows[0].startswith("  #1 INFO    +6.253 s .. +6.253 s (0 ns)")
    assert rows[1] == (
        "      E1 INFO    delta_fwd            Sync from 001b19.fffe.000001-1 d24 +6.253 s .. +6.253 s: 1 anomaly, "
        "worst +3 ms at frame 251, baseline +0 ns MAD 0 ns threshold 1 ms; frames 251"
    )


def test_events_conditions_and_skipped_series(tmp_path: Path) -> None:
    outage = report(capture(tmp_path, master(240, skip=set(range(100, 110)))), Verbosity.NORMAL).render()
    gap = next(row for row in section(outage, "Incidents (>= warning)") if "SEQ_GAP" in row and "Sync" in row)
    assert gap.endswith("Sync from 001b19.fffe.000001-1 d24: 1 occurrence over 687.5 ms, from frame 251")
    holdover = [AnnounceContent()] * 40 + [AnnounceContent(7)] * 40 + [AnnounceContent()] * 40
    held = report(capture(tmp_path, announces(holdover))).render()
    row = next(row for row in section(held, "Incidents (>= warning)") if "HOLDOVER" in row)
    assert row.endswith("Announce from 001b19.fffe.000001-1 d24: held 5.000 s from frame 41")
    short = report(capture(tmp_path, master(20) + slave(20)), Verbosity.VERBOSE).render()
    assert "  not evaluated: 5 series (too few samples)" in section(short, "Incidents ---")


def test_quiet_lines_and_result(tmp_path: Path) -> None:
    quiet = report(burst(tmp_path), Verbosity.QUIET, Severity.WARNING)
    lines = quiet.render().splitlines()
    assert lines[0] == "Incident #1 WARNING +6.253 s .. +6.941 s (687.5 ms): delta_fwd (1 subject)"
    assert lines[-1] == "Result    PROBLEMS - 1 incident at or above 'warning' (exit 1)"
    assert quiet.failed
    assert quiet.problems == []
    default = report(burst(tmp_path), Verbosity.QUIET)
    assert not default.failed
    assert default.render().splitlines()[-1] == "Result    OK - no findings at or above 'error' (exit 0)"


def test_no_section_without_episodes_or_inputs(tmp_path: Path) -> None:
    path = burst(tmp_path)
    assert "Incidents" not in report(path, episodes=False).render()
    run = run_analysis(path, AnalysisOptions(only=("inventory",)))
    text = TextReport(
        run, display_path="c.pcap", verbosity=Verbosity.NORMAL, fail_on=Severity.ERROR, episodes=find_episodes(run)
    ).render()
    assert "Incidents" not in text
    assert "Quality" not in text


def test_quality_line_in_the_header(tmp_path: Path) -> None:
    text = report(burst(tmp_path)).render()
    assert "\nQuality   resolution 1 ns; time order OK; no silence; Sync interval jitter 0 ns (MAD)\n" in text


def test_cli_exit_status_counts_incidents_only_from_warning(tmp_path: Path) -> None:
    path = burst(tmp_path)
    assert main([str(path), "-q"]) == ExitCode.OK
    assert main([str(path), "-q", "--fail-on", "warning"]) == ExitCode.PROBLEMS
