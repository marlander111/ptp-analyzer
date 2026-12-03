"""Analyzer contract (design §7.5): pure functions over an :class:`AnalysisContext`, no I/O, no logging."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Protocol

from ptp_analyzer.capture.records import CaptureInfo
from ptp_analyzer.model.findings import Finding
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


@dataclass(frozen=True, slots=True)
class AnalyzerResult:
    findings: tuple[Finding, ...]


class Analyzer(Protocol):
    """A check. ``name`` is the CLI identifier (``--only``/``--skip``) and the ``Finding.analyzer`` value."""

    name: ClassVar[str]
    title: ClassVar[str]

    def analyze(self, context: AnalysisContext) -> AnalyzerResult: ...
