"""Layout primitives shared by the text report sections: widths, headings, labelled fields, verbosity."""

from __future__ import annotations

from enum import IntEnum

from ptp_analyzer.model.time import NS_PER_SECOND

LABEL_WIDTH = 10
RULE_WIDTH = 79


class Verbosity(IntEnum):
    QUIET = 0
    NORMAL = 1
    VERBOSE = 2


def heading(title: str) -> str:
    """Section heading ruled to :data:`RULE_WIDTH`, e.g. ``Findings ----...``."""
    return f"{title} ".ljust(RULE_WIDTH, "-")


def field(label: str, value: str) -> str:
    return f"{label:<{LABEL_WIDTH}}{value}"


def plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def offset(nanoseconds: int) -> str:
    """Time since the start of the capture, e.g. ``+20.286 s``."""
    return f"+{nanoseconds / NS_PER_SECOND:.3f} s"
