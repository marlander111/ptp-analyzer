"""The verdict against --fail-on, shared by the text and JSON reports."""

import dataclasses
from pathlib import Path

from ptp_analyzer.analysis import AnalysisOptions, run_analysis
from ptp_analyzer.analysis.base import AnalyzerResult
from ptp_analyzer.episodes import find_episodes
from ptp_analyzer.model.findings import Finding, Severity
from ptp_analyzer.report.outcome import Outcome
from tests.builders import cases
from tests.helpers import write


def finding(severity: Severity) -> Finding:
    return Finding("X", severity, "extra", None, (), None, None, "x")


def test_clean_capture(tmp_path: Path) -> None:
    run = run_analysis(write(tmp_path, cases.udp_ipv4().content, "c.pcap"), AnalysisOptions(only=("sequence",)))
    outcome = Outcome.evaluate(run, None, Severity.ERROR)
    assert not outcome.failed
    assert outcome.problems == ()
    assert outcome.problem_incidents == ()


def test_thresholds_and_highest(tmp_path: Path) -> None:
    base = run_analysis(write(tmp_path, cases.udp_ipv4().content, "c.pcap"), AnalysisOptions(only=("sequence",)))
    extra = AnalyzerResult(findings=(finding(Severity.INFO), finding(Severity.WARNING)))
    run = dataclasses.replace(base, results={**base.results, "extra": extra})
    lenient = Outcome.evaluate(run, None, Severity.ERROR)
    strict = Outcome.evaluate(run, None, Severity.WARNING)
    assert lenient.highest is Severity.WARNING
    assert not lenient.failed
    assert strict.failed
    assert [item.severity for item in strict.problems] == [Severity.WARNING]


def test_incidents_count(tmp_path: Path) -> None:
    run = run_analysis(write(tmp_path, cases.episode_1pct().content, "c.pcap"), AnalysisOptions())
    episodes = find_episodes(run)
    assert episodes.incidents
    outcome = Outcome.evaluate(run, episodes, Severity.WARNING)
    assert outcome.problem_incidents == tuple(item for item in episodes.incidents if item.severity >= Severity.WARNING)
    assert outcome.highest is not None
    assert outcome.highest >= max(item.severity for item in episodes.incidents)
