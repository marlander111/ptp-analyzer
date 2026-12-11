"""Analyzer contract (design §7.5): pure functions over an :class:`AnalysisContext`, no I/O, no logging."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Protocol

from ptp_analyzer.analysis.checks import CheckResult
from ptp_analyzer.capture.records import CaptureInfo
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.model.series import MetricSeries, PointEvent
from ptp_analyzer.profiles.builtin import Profile
from ptp_analyzer.profiles.suggest import ProfileSuggestion
from ptp_analyzer.streams.builder import StreamSet
from ptp_analyzer.streams.sessions import Topology


@dataclass(frozen=True, slots=True)
class AnalysisContext:
    """Everything known about one capture before any analyzer runs."""

    path: Path
    capture: CaptureInfo
    streams: StreamSet
    topology: Topology
    profiles: tuple[ProfileSuggestion, ...]

    def profile_for(self, domain: int, major_sdo_id: int) -> Profile | None:
        """The profile applied to a domain (forced or suggested); ``None`` when no profile matches."""
        for item in self.profiles:
            if item.domain == domain and item.major_sdo_id == major_sdo_id:
                return item.profile
        return None


@dataclass(frozen=True, slots=True)
class AnalyzerResult:
    """``findings`` lists every finding once; ``checks`` refer to the findings that decide each status.

    ``series`` and ``events`` feed episode detection (design §7.6) and never change ``findings``; ``summary``
    is a one-line result for analyzers that judge the whole capture rather than port sessions.
    """

    findings: tuple[Finding, ...]
    checks: tuple[CheckResult, ...] = ()
    series: tuple[MetricSeries, ...] = ()
    events: tuple[PointEvent, ...] = ()
    summary: str = ""


class Analyzer(Protocol):
    """A check. ``name`` is the CLI identifier (``--only``/``--skip``) and the ``Finding.analyzer`` value."""

    name: ClassVar[str]
    title: ClassVar[str]

    def analyze(self, context: AnalysisContext) -> AnalyzerResult: ...
