"""Controlled conversion of free-form values (``Finding.data``) into JSON-compatible values."""

from __future__ import annotations

import math
from collections.abc import Mapping, Set
from enum import Enum

type JsonValue = bool | int | float | str | list[JsonValue] | dict[str, JsonValue] | None

MAX_DEPTH = 16
"""Nesting deeper than this is rendered as text, so hostile or cyclic structures cannot recurse unbounded."""


def to_json(value: object, depth: int = 0) -> JsonValue:
    """Convert ``value`` to a JSON value.

    Enums become their value (``IntEnum`` → int, ``StrEnum`` → str), bytes become lower-case hex, sets become
    sorted lists, NaN and infinities become ``None`` and anything else becomes ``str(value)``.
    """
    if isinstance(value, Enum):
        value = value.value
    if value is None or isinstance(value, bool | int | float | str | bytes | bytearray | memoryview):
        return _scalar(value)
    if depth >= MAX_DEPTH:
        return str(value)
    if isinstance(value, Mapping):
        return {str(to_json(key, depth + 1)): to_json(item, depth + 1) for key, item in value.items()}
    if isinstance(value, Set):
        return sorted((to_json(item, depth + 1) for item in value), key=_sort_key)
    if isinstance(value, list | tuple):
        return [to_json(item, depth + 1) for item in value]
    return str(value)


def _scalar(value: bool | int | float | str | bytes | bytearray | memoryview | None) -> JsonValue:
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).hex()
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, int) and not isinstance(value, bool):
        return int(value)
    return value


def _sort_key(value: JsonValue) -> tuple[str, str]:
    return (type(value).__name__, repr(value))


__all__ = ["MAX_DEPTH", "JsonValue", "to_json"]
