"""Custom profiles from TOML: overrides, defaults and every reported error."""

from pathlib import Path

import pytest

from ptp_analyzer.capture.decap import Transport
from ptp_analyzer.profiles import (
    G8275_1,
    GPTP,
    ClockCategory,
    DelayMechanism,
    ProfileFileError,
    RateKind,
    RateRange,
    load_profile_file,
    parse_profile,
)
from ptp_analyzer.profiles.loader import MAX_FILE_SIZE
from tests.paths import REPO_ROOT

OPERATOR = """
base = "g8275.1"
name = "operator-x"
title = "Operator X"
domain_min = 24
domain_max = 24
receipt_timeout = 4
interval_tolerance = 0.25
interval_compliance = 1
priority1 = false
l2_destinations = ["01-1B-19-00-00-00"]

[clock_classes]
holdover = [7, 135, 140]
degraded = [150, 160, 165, 248]

[rates.sync]
min = -5
max = -4
"""


def test_overrides_merge_with_the_base(tmp_path: Path) -> None:
    profile = load_profile_file(_write(tmp_path, OPERATOR))
    assert profile.name == "operator-x"
    assert profile.title == "Operator X"
    assert (profile.domain_min, profile.domain_max, profile.default_domain) == (24, 24, 24)
    assert profile.receipt_timeout == 4
    assert profile.interval_tolerance == 0.25
    assert profile.interval_compliance == 1.0
    assert profile.priority1 is None
    assert profile.l2_destinations == frozenset({bytes.fromhex("011b19000000")})
    assert profile.clock_classes.category(140) is ClockCategory.HOLDOVER
    assert profile.clock_classes.category(6) is ClockCategory.LOCKED
    assert profile.rates.get(RateKind.SYNC) == RateRange(-5, -4, -4)
    assert profile.rates.get(RateKind.ANNOUNCE) == G8275_1.rates.get(RateKind.ANNOUNCE)
    assert profile.transports == G8275_1.transports


def test_defaults_name_and_title_from_the_file(tmp_path: Path) -> None:
    profile = load_profile_file(_write(tmp_path, 'base = "gptp"\n', "lab-bench.toml"))
    assert profile.name == "lab-bench"
    assert profile.title == f"{GPTP.title}, customised in lab-bench.toml"
    assert profile.major_sdo_id == 1


def test_mechanism_transports_and_rates(tmp_path: Path) -> None:
    text = """
base = "default-e2e"
delay_mechanism = "p2p"
transports = ["udpv4", "UDPv6"]
unicast = true
priority1 = 100
[rates]
delay_req = false
pdelay_req = { min = 0, max = 2 }
announce = { default = 2 }
"""
    profile = load_profile_file(_write(tmp_path, text))
    assert profile.delay_mechanism is DelayMechanism.P2P
    assert profile.transports == frozenset({Transport.UDPV4, Transport.UDPV6})
    assert profile.unicast is True
    assert profile.priority1 == 100
    assert profile.rates.get(RateKind.DELAY_REQ) is None
    assert profile.rates.get(RateKind.PDELAY_REQ) == RateRange(0, 2)
    assert profile.rates.get(RateKind.ANNOUNCE) == RateRange(0, 4, 2)


def test_narrowed_range_drops_a_default_outside_it() -> None:
    profile = parse_profile({"base": "default-e2e", "rates": {"sync": {"min": 1}}}, source="x.toml")
    assert profile.rates.get(RateKind.SYNC) == RateRange(1, 1)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('name = "x"\n', "base: missing; name the built-in profile"),
        ('base = "g8275.3"\n', "base: unknown profile 'g8275.3'"),
        ('base = "g8275.1"\ncolour = "red"\n', "colour: unknown key"),
        ('base = "g8275.1"\ndomain_min = "24"\n', "domain_min: expected an integer, got string"),
        ('base = "g8275.1"\ndomain_min = true\n', "domain_min: expected an integer, got boolean"),
        ('base = "g8275.1"\ndomain_max = 300\n', "domain_max: 300 is outside 0..255"),
        ('base = "g8275.1"\ndomain_min = 50\n', "domain range 50-43"),
        ('base = "g8275.1"\nreceipt_timeout = 1\n', "receipt_timeout: 1 is outside 2..255"),
        ('base = "g8275.1"\ninterval_tolerance = 1\n', "interval_tolerance: 1 must be between 0 and 1"),
        ('base = "g8275.1"\ninterval_compliance = "x"\n', "interval_compliance: expected a number"),
        ('base = "g8275.1"\npriority1 = true\n', "priority1: use an integer 0..255, or false"),
        ('base = "g8275.1"\nunicast = 1\n', "unicast: expected a boolean, got integer"),
        ('base = "g8275.1"\nname = ""\n', "name: expected a non-empty string"),
        ('base = "g8275.1"\ndelay_mechanism = "both"\n', "delay_mechanism: 'both' is not one of e2e, p2p"),
        ('base = "g8275.1"\ntransports = []\n', "transports: needs at least one"),
        ('base = "g8275.1"\ntransports = ["ip"]\n', "transports[0]: 'ip' is not one of"),
        ('base = "g8275.1"\ntransports = "L2"\n', "transports: expected an array, got string"),
        ('base = "g8275.1"\nl2_destinations = ["01:1b:19"]\n', "l2_destinations[0]: '01:1b:19' is not a MAC"),
        ('base = "g8275.1"\nclock_classes = 6\n', "clock_classes: expected a table, got integer"),
        ('base = "g8275.1"\n[clock_classes]\nhold = [7]\n', "clock_classes.hold: unknown key"),
        ('base = "g8275.1"\n[clock_classes]\nholdover = [7, 6]\n', "clockClass 6 is both locked and holdover"),
        ('base = "g8275.1"\n[clock_classes]\nholdover = [999]\n', "clock_classes.holdover[0]: 999 is outside"),
        ('base = "g8275.1"\n[rates]\nfollow_up = false\n', "rates.follow_up: unknown key"),
        ('base = "g8275.1"\n[rates.pdelay_req]\nmin = -3\n', "rates.pdelay_req: the base profile does not use"),
        ('base = "g8275.1"\n[rates.sync]\nmin = 2\n', "rates.sync: rate range 2..-4 is empty"),
        ('base = "g8275.1"\n[rates.sync]\nstep = 1\n', "rates.sync.step: unknown key"),
        ('base = "g8275.1"\n[rates.sync]\nmin = 200\n', "rates.sync.min: 200 is outside -128..127"),
        ('base = "g8275.1\n', "invalid TOML"),
    ],
)
def test_errors_name_file_key_and_reason(tmp_path: Path, text: str, message: str) -> None:
    path = _write(tmp_path, text)
    with pytest.raises(ProfileFileError) as raised:
        load_profile_file(path)
    assert str(raised.value).startswith(f"{path}: ")
    assert message in str(raised.value)


def test_unreadable_files(tmp_path: Path) -> None:
    with pytest.raises(ProfileFileError, match="cannot read profile file"):
        load_profile_file(tmp_path / "missing.toml")
    with pytest.raises(ProfileFileError, match="cannot read profile file"):
        load_profile_file(tmp_path)
    big = tmp_path / "big.toml"
    big.write_bytes(b"#" * (MAX_FILE_SIZE + 1))
    with pytest.raises(ProfileFileError, match="larger than 64 KiB"):
        load_profile_file(big)
    binary = tmp_path / "binary.toml"
    binary.write_bytes(b"base = '\xff'\n")
    with pytest.raises(ProfileFileError, match="not UTF-8"):
        load_profile_file(binary)


def _write(tmp_path: Path, text: str, name: str = "custom.toml") -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


def test_readme_example_loads(tmp_path: Path) -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    example = readme.split("```toml\n", 1)[1].split("```", 1)[0]
    profile = load_profile_file(_write(tmp_path, example, "op.toml"))
    assert profile.name == "operator-x"
    assert profile.clock_classes.category(140) is ClockCategory.HOLDOVER
