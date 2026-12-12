"""The run's verdict against ``--fail-on`` (design §7.8), shared by every report format."""

from __future__ import annotations

from dataclasses import dataclass

from ptp_analyzer.analysis.pipeline import AnalysisRun
from ptp_analyzer.episodes import EpisodeResult, Incident
from ptp_analyzer.model.findings import Finding, Severity


@dataclass(frozen=True, slots=True)
class Outcome:
    fail_on: Severity
    problems: tuple[Finding, ...]
    problem_incidents: tuple[Incident, ...]
    highest: Severity | None
    """Highest severity among all findings and incidents; ``None`` when there are none."""

    @classmethod
    def evaluate(cls, run: AnalysisRun, episodes: EpisodeResult | None, fail_on: Severity) -> Outcome:
        findings = run.findings
        incidents = () if episodes is None else episodes.incidents
        severities = [finding.severity for finding in findings] + [incident.severity for incident in incidents]
        return cls(
            fail_on,
            tuple(finding for finding in findings if finding.severity >= fail_on),
            tuple(incident for incident in incidents if incident.severity >= fail_on),
            max(severities) if severities else None,
        )

    @property
    def failed(self) -> bool:
        return bool(self.problems or self.problem_incidents)


__all__ = ["Outcome"]
