"""Custom profiles from TOML (``--profile-file``): a built-in base with selected fields overridden.

Example::

    base = "g8275.1"
    name = "operator-x"
    domain_min = 24
    domain_max = 24
    receipt_timeout = 4

    [clock_classes]
    holdover = [7, 135, 140]
    degraded = [150, 160, 165, 248]

    [rates.sync]
    min = -5
    max = -4

Every problem is reported as :class:`ProfileFileError` naming the file, the key and the reason.
"""

from __future__ import annotations

import dataclasses
import re
import tomllib
from collections.abc import Callable, Mapping
from pathlib import Path

from ptp_analyzer.capture.decap import Transport
from ptp_analyzer.profiles.builtin import (
    CLOCK_CLASS_MAX,
    DOMAIN_MAX,
    LOG_INTERVAL_MAX,
    LOG_INTERVAL_MIN,
    MAJOR_SDO_ID_MAX,
    MIN_RECEIPT_TIMEOUT,
    PRIORITY_MAX,
    ClockClassPolicy,
    DelayMechanism,
    MessageRates,
    Profile,
    RateKind,
    RateRange,
    profile_by_name,
    profile_names,
)

MAX_FILE_SIZE = 64 * 1024
_MAC_PATTERN = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
_MECHANISMS = {
    "e2e": DelayMechanism.E2E,
    "end-to-end": DelayMechanism.E2E,
    "p2p": DelayMechanism.P2P,
    "peer-to-peer": DelayMechanism.P2P,
}
_TRANSPORTS = {member.value.lower(): member for member in Transport}
_CATEGORIES = ("locked", "holdover", "degraded", "default")
_RATE_KEYS = ("min", "max", "default")
RECEIPT_TIMEOUT_MAX = 255
"""announceReceiptTimeout is an UInteger8."""


class ProfileFileError(ValueError):
    """A custom profile file that cannot be used; the message is meant for the user as is."""


class _FieldError(ValueError):
    """Invalid value for one key; converted to :class:`ProfileFileError` with the file name."""

    def __init__(self, key: str, reason: str) -> None:
        super().__init__(f"{key}: {reason}")


def _type_name(value: object) -> str:
    return {bool: "boolean", int: "integer", float: "float", str: "string", list: "array", dict: "table"}.get(
        type(value), type(value).__name__
    )


def _integer(key: str, value: object, low: int, high: int) -> int:
    if type(value) is not int:
        raise _FieldError(key, f"expected an integer, got {_type_name(value)}")
    if not low <= value <= high:
        raise _FieldError(key, f"{value} is outside {low}..{high}")
    return value


def _string(key: str, value: object) -> str:
    if type(value) is not str or not value.strip():
        raise _FieldError(key, f"expected a non-empty string, got {_type_name(value)}")
    return value.strip()


def _fraction(key: str, value: object, *, inclusive_one: bool) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise _FieldError(key, f"expected a number, got {_type_name(value)}")
    number = float(value)
    if not (0.0 < number <= 1.0 if inclusive_one else 0.0 < number < 1.0):
        bounds = "above 0 and at most 1" if inclusive_one else "between 0 and 1 (exclusive)"
        raise _FieldError(key, f"{value} must be {bounds}")
    return number


def _array(key: str, value: object) -> list[object]:
    if type(value) is not list:
        raise _FieldError(key, f"expected an array, got {_type_name(value)}")
    return value


def _table(key: str, value: object) -> dict[str, object]:
    if type(value) is not dict:
        raise _FieldError(key, f"expected a table, got {_type_name(value)}")
    return value


def _unknown_keys(prefix: str, table: Mapping[str, object], allowed: tuple[str, ...]) -> None:
    unknown = sorted(set(table) - set(allowed))
    if unknown:
        raise _FieldError(prefix + unknown[0], f"unknown key (allowed: {', '.join(allowed)})")


def _mac(key: str, value: object) -> bytes:
    text = _string(key, value).replace("-", ":").lower()
    if not _MAC_PATTERN.fullmatch(text):
        raise _FieldError(key, f"{value!r} is not a MAC address like 01:1b:19:00:00:00")
    return bytes.fromhex(text.replace(":", ""))


def _mechanism(_profile: Profile, value: object) -> object:
    text = _string("delay_mechanism", value).lower()
    if text not in _MECHANISMS:
        raise _FieldError("delay_mechanism", f"{value!r} is not one of e2e, p2p")
    return _MECHANISMS[text]


def _transports(_profile: Profile, value: object) -> object:
    items = _array("transports", value)
    if not items:
        raise _FieldError("transports", "needs at least one of L2, UDPv4, UDPv6")
    result = set()
    for index, item in enumerate(items):
        key = f"transports[{index}]"
        text = _string(key, item).lower()
        if text not in _TRANSPORTS:
            raise _FieldError(key, f"{item!r} is not one of L2, UDPv4, UDPv6")
        result.add(_TRANSPORTS[text])
    return frozenset(result)


def _destinations(_profile: Profile, value: object) -> object:
    items = _array("l2_destinations", value)
    return frozenset(_mac(f"l2_destinations[{index}]", item) for index, item in enumerate(items))


def _priority1(_profile: Profile, value: object) -> object:
    if value is False:
        return None
    if value is True:
        raise _FieldError("priority1", "use an integer 0..255, or false to accept any value")
    return _integer("priority1", value, 0, PRIORITY_MAX)


def _unicast(_profile: Profile, value: object) -> object:
    if type(value) is not bool:
        raise _FieldError("unicast", f"expected a boolean, got {_type_name(value)}")
    return value


def _clock_classes(profile: Profile, value: object) -> object:
    table = _table("clock_classes", value)
    _unknown_keys("clock_classes.", table, _CATEGORIES)
    groups: dict[str, frozenset[int]] = {}
    for name in _CATEGORIES:
        if name not in table:
            groups[name] = getattr(profile.clock_classes, name)
            continue
        key = f"clock_classes.{name}"
        items = _array(key, table[name])
        groups[name] = frozenset(_integer(f"{key}[{i}]", item, 0, CLOCK_CLASS_MAX) for i, item in enumerate(items))
    try:
        return ClockClassPolicy(**groups)
    except ValueError as error:
        raise _FieldError("clock_classes", str(error)) from None


def _rate(key: str, base: RateRange | None, value: object) -> RateRange | None:
    if value is False:
        return None
    table = _table(key, value)
    _unknown_keys(key + ".", table, _RATE_KEYS)
    bounds = {name: _integer(f"{key}.{name}", table[name], LOG_INTERVAL_MIN, LOG_INTERVAL_MAX) for name in table}
    minimum = bounds.get("min", base.minimum if base else None)
    maximum = bounds.get("max", base.maximum if base else None)
    if minimum is None or maximum is None:
        raise _FieldError(key, "the base profile does not use this message: give both min and max")
    default = bounds.get("default")
    if "default" not in bounds and base is not None and base.default is not None and minimum <= base.default <= maximum:
        default = base.default
    try:
        return RateRange(minimum, maximum, default)
    except ValueError as error:
        raise _FieldError(key, str(error)) from None


def _rates(profile: Profile, value: object) -> object:
    table = _table("rates", value)
    kinds = tuple(kind.value for kind in RateKind)
    _unknown_keys("rates.", table, kinds)
    ranges = {
        kind.value: _rate(f"rates.{kind.value}", profile.rates.get(kind), table[kind.value])
        if kind.value in table
        else profile.rates.get(kind)
        for kind in RateKind
    }
    return MessageRates(**ranges)


def _simple(key: str, parse: Callable[[str, object], object]) -> Callable[[Profile, object], object]:
    return lambda _profile, value: parse(key, value)


_FIELDS: dict[str, Callable[[Profile, object], object]] = {
    "name": _simple("name", _string),
    "title": _simple("title", _string),
    "delay_mechanism": _mechanism,
    "transports": _transports,
    "domain_min": _simple("domain_min", lambda key, value: _integer(key, value, 0, DOMAIN_MAX)),
    "domain_max": _simple("domain_max", lambda key, value: _integer(key, value, 0, DOMAIN_MAX)),
    "default_domain": _simple("default_domain", lambda key, value: _integer(key, value, 0, DOMAIN_MAX)),
    "major_sdo_id": _simple("major_sdo_id", lambda key, value: _integer(key, value, 0, MAJOR_SDO_ID_MAX)),
    "l2_destinations": _destinations,
    "unicast": _unicast,
    "priority1": _priority1,
    "interval_tolerance": _simple("interval_tolerance", lambda key, value: _fraction(key, value, inclusive_one=False)),
    "interval_compliance": _simple("interval_compliance", lambda key, value: _fraction(key, value, inclusive_one=True)),
    "receipt_timeout": _simple(
        "receipt_timeout", lambda key, value: _integer(key, value, MIN_RECEIPT_TIMEOUT, RECEIPT_TIMEOUT_MAX)
    ),
    "clock_classes": _clock_classes,
    "rates": _rates,
}
_ALLOWED = ("base", *_FIELDS)


def parse_profile(document: Mapping[str, object], *, source: str) -> Profile:
    """Build a profile from a parsed TOML document; ``source`` names the file in messages and defaults."""
    try:
        _unknown_keys("", document, _ALLOWED)
        if "base" not in document:
            choices = ", ".join(profile_names())
            raise _FieldError("base", f"missing; name the built-in profile to start from ({choices})")
        base_name = _string("base", document["base"])
        try:
            base = profile_by_name(base_name)
        except ValueError as error:
            raise _FieldError("base", str(error)) from None
        stem = Path(source).stem or base.name
        changes: dict[str, object] = {"name": stem, "title": f"{base.title}, customised in {Path(source).name}"}
        changes.update({key: _FIELDS[key](base, value) for key, value in document.items() if key != "base"})
        return dataclasses.replace(base, **changes)  # type: ignore[arg-type]
    except _FieldError as error:
        raise ProfileFileError(f"{source}: {error}") from None
    except ValueError as error:
        raise ProfileFileError(f"{source}: {error}") from None


def load_profile_file(path: Path) -> Profile:
    """Read and validate a custom profile. Raises :class:`ProfileFileError` for any problem."""
    source = str(path)
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_FILE_SIZE + 1)
    except OSError as error:
        raise ProfileFileError(f"{source}: cannot read profile file ({error.strerror or error})") from None
    if len(raw) > MAX_FILE_SIZE:
        raise ProfileFileError(f"{source}: profile file is larger than {MAX_FILE_SIZE // 1024} KiB")
    try:
        document = tomllib.loads(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise ProfileFileError(f"{source}: profile file is not UTF-8 text") from None
    except tomllib.TOMLDecodeError as error:
        raise ProfileFileError(f"{source}: invalid TOML: {error}") from None
    return parse_profile(document, source=source)
