"""Exact time handling: integer nanoseconds since the Unix epoch, never floats."""

from __future__ import annotations

import datetime as dt

type TimestampNs = int
"""Nanoseconds since 1970-01-01T00:00:00Z (capture clock or PTP timescale, as documented by the user)."""

NS_PER_SECOND = 1_000_000_000
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1


def fits_int64(value: int) -> bool:
    """Whether a nanosecond value is representable (1677-09-21 .. 2262-04-11 as a Unix time)."""
    return INT64_MIN <= value <= INT64_MAX


_EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.UTC)


def format_utc(timestamp: TimestampNs) -> str:
    """ISO 8601 UTC with nanosecond precision, e.g. ``2026-12-02T11:37:26.506123456Z``.

    Negative timestamps (before the epoch) are supported; fractional digits are always nine.
    """
    seconds, nanos = divmod(timestamp, NS_PER_SECOND)
    moment = _EPOCH + dt.timedelta(seconds=seconds)
    return f"{moment:%Y-%m-%dT%H:%M:%S}.{nanos:09d}Z"


def offset_seconds(timestamp: TimestampNs, origin: TimestampNs) -> str:
    """Signed offset ``timestamp - origin`` in seconds with nanosecond precision, e.g. ``+12.000000250``."""
    delta = timestamp - origin
    sign = "-" if delta < 0 else "+"
    seconds, nanos = divmod(abs(delta), NS_PER_SECOND)
    return f"{sign}{seconds}.{nanos:09d}"


_NS_PER_US = 1_000
_NS_PER_MS = 1_000_000


def format_duration(nanoseconds: int) -> str:
    """Human-readable signed duration with an adaptive unit: ``850 ns``, ``12.5 µs``, ``62.5 ms``, ``19.875 s``."""
    sign = "-" if nanoseconds < 0 else ""
    value = abs(nanoseconds)
    if value < _NS_PER_US:
        return f"{sign}{value} ns"
    if value < _NS_PER_MS:
        return f"{sign}{value / _NS_PER_US:.4g} µs"
    if value < NS_PER_SECOND:
        return f"{sign}{value / _NS_PER_MS:.4g} ms"
    return f"{sign}{value / NS_PER_SECOND:.3f} s"
