"""Analyzers, their registry, per-session check results and the analysis pipeline (design §7.5)."""

from ptp_analyzer.analysis.base import AnalysisContext, Analyzer, AnalyzerResult
from ptp_analyzer.analysis.checks import CheckResult, CheckStatus
from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.pipeline import AnalysisOptions, AnalysisRun, load_capture, run_analysis
from ptp_analyzer.analysis.registry import ANALYZERS, analyzer_names, select_analyzers

__all__ = [
    "ANALYZERS",
    "AnalysisContext",
    "AnalysisOptions",
    "AnalysisRun",
    "Analyzer",
    "AnalyzerResult",
    "CheckResult",
    "CheckStatus",
    "FindingCode",
    "analyzer_names",
    "load_capture",
    "run_analysis",
    "select_analyzers",
]
