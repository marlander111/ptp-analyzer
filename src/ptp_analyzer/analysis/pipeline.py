"""Capture → decapsulation → decoding → streams → analyzers, in one streaming pass over the file."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ptp_analyzer.analysis.base import AnalysisContext, AnalyzerResult
from ptp_analyzer.analysis.checks import CheckResult
from ptp_analyzer.analysis.registry import select_analyzers
from ptp_analyzer.capture.decap import PTP_UDP_PORTS, Frame, decapsulate
from ptp_analyzer.capture.reader import CaptureReader
from ptp_analyzer.capture.records import DEFAULT_MAX_BLOCK_SIZE
from ptp_analyzer.codec.decoder import DecodeError, decode
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.profiles.builtin import Profile
from ptp_analyzer.profiles.suggest import resolve_profiles
from ptp_analyzer.streams.builder import StreamBuilder
from ptp_analyzer.streams.sessions import build_topology


@dataclass(frozen=True, slots=True)
class AnalysisOptions:
    udp_ports: frozenset[int] = PTP_UDP_PORTS
    max_block_size: int = DEFAULT_MAX_BLOCK_SIZE
    only: tuple[str, ...] = ()
    skip: tuple[str, ...] = ()
    profile: Profile | None = None
    """Profile forced for every domain (``--profile``/``--profile-file``); ``None`` = suggest per domain."""


@dataclass(frozen=True, slots=True)
class AnalysisRun:
    context: AnalysisContext
    results: dict[str, AnalyzerResult] = field(default_factory=dict)

    @property
    def findings(self) -> list[Finding]:
        return [finding for result in self.results.values() for finding in result.findings]

    @property
    def checks(self) -> list[CheckResult]:
        """All check results in analyzer registry order."""
        return [check for result in self.results.values() for check in result.checks]


def load_capture(path: Path, options: AnalysisOptions) -> AnalysisContext:
    """Read and decode the whole capture. Raises :class:`CaptureError` only for unreadable input."""
    builder = StreamBuilder()
    with CaptureReader(path, max_block_size=options.max_block_size) as reader:
        for packet in reader:
            outcome = decapsulate(packet, options.udp_ports)
            if not isinstance(outcome, Frame):
                builder.skip(packet.frame_no, packet.capture_ns, outcome)
                continue
            try:
                message = decode(outcome.payload)
            except DecodeError as error:
                builder.decode_error(outcome, error.reason)
                continue
            builder.add(outcome, message)
        info = reader.info
    streams = builder.finish()
    profiles = tuple(resolve_profiles(streams, options.profile))
    return AnalysisContext(path, info, streams, build_topology(streams), profiles)


def run_analysis(path: Path, options: AnalysisOptions) -> AnalysisRun:
    analyzers = select_analyzers(options.only, options.skip)  # validate before reading the file
    context = load_capture(path, options)
    return AnalysisRun(context, {analyzer.name: analyzer.analyze(context) for analyzer in analyzers})
