"""Findings: the single result type produced by analyzers (design §7.5)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import IntEnum
from types import MappingProxyType

from ptp_analyzer.model.time import TimestampNs

_CODE_PATTERN = re.compile(r"[A-Z][A-Z0-9_]*")


class Severity(IntEnum):
    """Ordered severity; comparisons follow the numeric value (INFO < WARNING < ERROR)."""

    INFO = 10
    WARNING = 20
    ERROR = 30

    @classmethod
    def parse(cls, name: str) -> Severity:
        """Case-insensitive lookup by name (``"warning"`` → ``Severity.WARNING``)."""
        try:
            return cls[name.strip().upper()]
        except KeyError:
            choices = ", ".join(member.name.lower() for member in cls)
            raise ValueError(f"unknown severity {name!r} (choose from {choices})") from None


@dataclass(frozen=True, slots=True)
class Finding:
    """One observed problem or noteworthy fact, always with evidence.

    ``code`` is part of the stable API (upper snake case). ``frame_nos`` use Wireshark numbering.
    ``data`` holds structured details; it is copied into a read-only mapping.
    """

    code: str
    severity: Severity
    analyzer: str
    stream_id: str | None
    frame_nos: tuple[int, ...]
    capture_ns_start: TimestampNs | None
    capture_ns_end: TimestampNs | None
    message: str
    data: Mapping[str, object] = field(default_factory=dict, hash=False)

    def __post_init__(self) -> None:
        if not _CODE_PATTERN.fullmatch(self.code):
            raise ValueError(f"finding code must be upper snake case, got {self.code!r}")
        if not self.analyzer:
            raise ValueError("finding analyzer must not be empty")
        if any(number < 1 for number in self.frame_nos):
            raise ValueError("frame numbers start at 1")
        start, end = self.capture_ns_start, self.capture_ns_end
        if start is not None and end is not None and end < start:
            raise ValueError("capture_ns_end precedes capture_ns_start")
        object.__setattr__(self, "frame_nos", tuple(self.frame_nos))
        object.__setattr__(self, "data", MappingProxyType(dict(self.data)))
