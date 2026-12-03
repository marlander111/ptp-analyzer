"""Neutralise control characters in text that originates from the capture (design §8)."""

from __future__ import annotations

import re

_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def clean(text: str) -> str:
    """Replace C0/C1 controls, DEL, line separators and bidi overrides with ``\\xNN``/``\\uNNNN`` escapes.

    Tab is kept; newlines are escaped so a value never spans several report lines.
    """
    return _CONTROL.sub(lambda match: match.group().encode("unicode_escape").decode("ascii"), text)
