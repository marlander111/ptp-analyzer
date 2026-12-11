"""Report rendering (design §7.8)."""

from ptp_analyzer.report.layout import Verbosity
from ptp_analyzer.report.sanitize import clean
from ptp_analyzer.report.text import TextReport

__all__ = ["TextReport", "Verbosity", "clean"]
