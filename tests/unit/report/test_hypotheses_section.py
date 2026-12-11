"""Text report: the Hypotheses section, per-incident hypothesis lines, the capture point and quiet lines."""

from pathlib import Path

from ptp_analyzer.analysis import AnalysisOptions, run_analysis
from ptp_analyzer.cli import ExitCode, main
from ptp_analyzer.diagnosis import (
    CapturePoint,
    Diagnosis,
    Evidence,
    Hypothesis,
    HypothesisResult,
    IncidentDiagnosis,
    Signal,
    SignalState,
    Strength,
    Variant,
    diagnose,
)
from ptp_analyzer.episodes import find_episodes
from ptp_analyzer.model import Severity
from ptp_analyzer.report import TextReport, Verbosity
from ptp_analyzer.report import hypotheses as section_text
from tests.builders.capture_files import pcap_bytes
from tests.builders.scenarios import master, ordered, slave
from tests.helpers import write

MS = 1_000_000
SLAVE, MIRROR, MASTER = CapturePoint.SLAVE, CapturePoint.MIRROR, CapturePoint.MASTER


def burst(tmp_path: Path) -> Path:
    records = master(240, delay=lambda index: 3 * MS if 100 <= index < 112 else 0) + slave(230)
    return write(tmp_path, pcap_bytes(ordered(records)), "c.pcap")


def render(path: Path, point: CapturePoint, verbosity: Verbosity = Verbosity.NORMAL) -> str:
    run = run_analysis(path, AnalysisOptions())
    episodes = find_episodes(run)
    return TextReport(
        run,
        display_path=path.name,
        verbosity=verbosity,
        fail_on=Severity.ERROR,
        episodes=episodes,
        diagnosis=diagnose(run, episodes, point),
    ).render()


def section(text: str, title: str) -> list[str]:
    lines = text.splitlines()
    start = next(index for index, line in enumerate(lines) if line.startswith(title))
    end = next((index for index in range(start + 1, len(lines)) if not lines[index]), len(lines))
    return lines[start + 1 : end]


def evidence(number: int, name: str = "delta_fwd", subject: str = "Sync from a d24") -> Evidence:
    return Evidence(Signal.FORWARD, name, subject, 2, number, 100 + number)


def result(
    hypothesis: Hypothesis,
    strength: Strength,
    points: tuple[CapturePoint, ...] = (SLAVE,),
    incidents: tuple[int, ...] = (1,),
    items: tuple[Evidence, ...] = (),
) -> HypothesisResult:
    return HypothesisResult(hypothesis, strength, points, 4, items, incidents)


def made(point: CapturePoint, *results: HypothesisResult, unexplained: tuple[int, ...] = ()) -> Diagnosis:
    state = SignalState(Signal.FORWARD, Variant.MULTI, 9, (), False, None)
    incidents = [IncidentDiagnosis(1, (state,), tuple(results))] if results else []
    incidents += [IncidentDiagnosis(number, (), ()) for number in unexplained]
    return Diagnosis(point, tuple(incidents), tuple(results))


def test_section_comes_before_incidents_with_the_capture_point_in_the_header(tmp_path: Path) -> None:
    text = render(burst(tmp_path), SLAVE)
    assert "\nTaken at  slave\n" in text
    assert text.index("Hypotheses ---") < text.index("Incidents (>= warning)")
    assert section(text, "Hypotheses ---") == [
        "  1. path_forward     moderate  network path master -> slave",
        "     incident #1",
        "  2. slave_host       moderate  slave host (CPU, interrupts, network stack)",
        "     incident #1",
    ]
    incident = section(text, "Incidents (>= warning)")
    assert incident[1] == "      hypotheses: path_forward (moderate), slave_host (moderate)"


def test_unknown_names_where_each_hypothesis_holds(tmp_path: Path) -> None:
    text = render(burst(tmp_path), CapturePoint.UNKNOWN)
    assert "\nTaken at  unknown (each hypothesis names where it holds; set --capture-point slave|mirror|master)\n" in (
        text
    )
    rows = section(text, "Hypotheses ---")
    assert rows[:2] == [
        "  1. path_forward     strong    network path master -> slave",
        "     incident #1; if captured on mirror",
    ]
    assert rows[2:4] == [
        "  2. master_overload  strong    master or boundary clock overloaded",
        "     incident #1; if captured on master",
    ]
    assert "hypotheses: path_forward (strong @mirror), master_overload (strong @master)" in text


def test_verbose_shows_weak_hypotheses_evidence_and_signals(tmp_path: Path) -> None:
    text = render(burst(tmp_path), SLAVE, Verbosity.VERBOSE)
    rows = section(text, "Hypotheses ---")
    assert rows[2].startswith("       delta_fwd Sync from 001b19.fffe.000001-1 d24: 12 anomalies (E")
    assert "      signals: forward/single 12" in text


def test_no_incident_no_hypotheses(tmp_path: Path) -> None:
    path = write(tmp_path, pcap_bytes(ordered(master(200) + slave(190))), "h.pcap")
    assert section(render(path, SLAVE), "Hypotheses ---") == ["  none (no incident at or above warning)"]


def test_weak_hypotheses_are_counted_unless_nothing_else() -> None:
    strong = result(Hypothesis.SLAVE_PTP_APP, Strength.STRONG)
    weak = [result(Hypothesis.SLAVE_HOST, Strength.WEAK), result(Hypothesis.SOURCE, Strength.WEAK)]
    text = section_text.section(made(SLAVE, strong, *weak), Verbosity.NORMAL)
    assert text.splitlines()[-1] == "  + 2 weak hypotheses (side effects), shown with -v"
    one = section_text.section(made(SLAVE, strong, weak[0]), Verbosity.NORMAL)
    assert one.splitlines()[-1] == "  + 1 weak hypothesis (side effects), shown with -v"
    only_weak = section_text.section(made(SLAVE, *weak), Verbosity.NORMAL)
    assert "  1. slave_host       weak      slave host (CPU, interrupts, network stack)" in only_weak
    assert "weak hypotheses" not in only_weak


def test_unexplained_incidents_are_named() -> None:
    text = section_text.section(made(SLAVE, unexplained=(4, 6)), Verbosity.NORMAL)
    assert text.splitlines()[1:] == ["  unexplained: incidents #4, #6 (no rule matches)"]
    single = section_text.section(made(SLAVE, unexplained=(4,)), Verbosity.NORMAL)
    assert single.splitlines()[-1] == "  unexplained: incident #4 (no rule matches)"
    lines = section_text.incident_lines(IncidentDiagnosis(4, (), ()), SLAVE, Verbosity.VERBOSE)
    assert lines == ["      hypotheses: none (no rule matches)", "      signals: none"]


def test_evidence_is_grouped_and_limited() -> None:
    items = tuple(evidence(number, subject=f"Sync from m{number % 6} d24") for number in range(1, 13))
    text = section_text.section(
        made(SLAVE, result(Hypothesis.SLAVE_HOST, Strength.STRONG, items=items)), Verbosity.VERBOSE
    )
    lines = text.splitlines()
    assert lines[3] == "       delta_fwd Sync from m1 d24: 4 anomalies (E1, E7, frame 101)"
    assert lines[-1] == "       ... (2 more)"
    capture = Evidence(Signal.CAPTURE, "RELATION_CAPTURE_CLOCK_STEP", "capture", 1, None, None)
    clock = section_text.section(
        made(SLAVE, result(Hypothesis.CAPTURE_ARTIFACT, Strength.STRONG, items=(capture,))), Verbosity.VERBOSE
    )
    assert clock.splitlines()[3] == "       RELATION_CAPTURE_CLOCK_STEP capture: 1 anomaly (capture)"


def test_capture_points_in_words() -> None:
    every = result(Hypothesis.MASTER_OVERLOAD, Strength.WEAK, (SLAVE, MIRROR, MASTER), (2, 4))
    text = section_text.section(made(CapturePoint.UNKNOWN, every), Verbosity.NORMAL)
    assert "     incidents #2, #4; if captured on slave, mirror or master" in text
    two = result(Hypothesis.PATH_REVERSE, Strength.STRONG, (SLAVE, MIRROR))
    assert section_text.quiet_lines(made(CapturePoint.UNKNOWN, two)) == [
        "Hypothesis path_reverse strong: network path slave -> master (incident #1, if captured on slave or mirror)"
    ]


def test_quiet_mode_lists_firm_hypotheses_first(tmp_path: Path) -> None:
    lines = render(burst(tmp_path), MIRROR, Verbosity.QUIET).splitlines()
    assert lines[0] == "Hypothesis path_forward strong: network path master -> slave (incident #1)"
    assert lines[1].startswith("Incident #1 WARNING")
    weak_only = made(SLAVE, result(Hypothesis.SOURCE, Strength.WEAK))
    assert section_text.quiet_lines(weak_only) == []


def test_capture_point_option(tmp_path: Path) -> None:
    path = burst(tmp_path)
    assert main([str(path), "--capture-point", "master", "-q"]) == ExitCode.OK
    assert main([str(path), "--capture-point", "switch"]) == ExitCode.USAGE
    assert main([str(path), "--capture-point", "mirror", "-q", "--fail-on", "warning"]) == ExitCode.PROBLEMS


def test_hypotheses_never_change_the_exit_code(tmp_path: Path) -> None:
    path = burst(tmp_path)
    codes = {main([str(path), "-q", "--capture-point", point.value]) for point in CapturePoint}
    assert codes == {ExitCode.OK}


def test_report_without_diagnosis_is_unchanged(tmp_path: Path) -> None:
    run = run_analysis(burst(tmp_path), AnalysisOptions())
    text = TextReport(
        run, display_path="c.pcap", verbosity=Verbosity.NORMAL, fail_on=Severity.ERROR, episodes=find_episodes(run)
    ).render()
    assert "Hypotheses" not in text
    assert "Taken at" not in text
    assert "hypotheses:" not in text
