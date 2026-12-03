"""Immutable domain model shared by all layers. Times are integer nanoseconds."""

from ptp_analyzer.model.findings import Finding, Severity
from ptp_analyzer.model.time import NS_PER_SECOND, TimestampNs, fits_int64, format_utc, offset_seconds

__all__ = ["NS_PER_SECOND", "Finding", "Severity", "TimestampNs", "fits_int64", "format_utc", "offset_seconds"]
