"""Report identity: the input file, the options that change the result and the fingerprint over both."""

import dataclasses
import hashlib
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from ptp_analyzer.report.schema import load_schema
from ptp_analyzer.report.settings import SCHEMA_VERSION, Format, InputFile, ReportSettings, file_sha256, fingerprint

SETTINGS = ReportSettings(
    only=(),
    skip=(),
    profile=None,
    profile_file=None,
    profile_file_sha256=None,
    capture_point="unknown",
    fail_on="error",
    udp_ports=(319, 320),
    max_block_size=262144,
    formats=Format.ALL,
)
SOURCE = InputFile("dir/c.pcap", "c.pcap", 100, 1_700_000_000_000_000_000)


def test_schema_version_matches_the_shipped_schema() -> None:
    assert load_schema()["properties"]["schema_version"] == {"const": SCHEMA_VERSION}


def test_formats_are_ordered() -> None:
    assert Format.ALL == ("text", "json")


def test_settings_to_json_lists_every_field() -> None:
    document = SETTINGS.to_json()
    assert set(document) == {field.name for field in dataclasses.fields(ReportSettings)}
    assert document["udp_ports"] == [319, 320]
    assert document["formats"] == ["text", "json"]


def test_input_file_stat(tmp_path: Path) -> None:
    path = tmp_path / "x.pcap"
    path.write_bytes(b"12345")
    os.utime(path, ns=(1, 2_000_000_000))
    source = InputFile.stat(path)
    assert source == InputFile(str(path), "x.pcap", 5, 2_000_000_000)


def test_input_file_stat_of_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        InputFile.stat(tmp_path / "missing.pcap")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows file names are always Unicode")
def test_undecodable_file_names_become_printable(tmp_path: Path) -> None:
    path = Path(os.fsdecode(os.fsencode(tmp_path) + b"/h\xff.pcap"))
    path.write_bytes(b"x")
    source = InputFile.stat(path)
    assert source.name == "h\\udcff.pcap"
    source.path.encode("utf-8")


def test_file_sha256(tmp_path: Path) -> None:
    path = tmp_path / "p.toml"
    content = b"base = 'g8275.1'\n" * 100_000
    path.write_bytes(content)
    assert file_sha256(path) == hashlib.sha256(content).hexdigest()


def test_fingerprint_is_stable_and_hex() -> None:
    first = fingerprint(SOURCE, SETTINGS)
    assert first == fingerprint(SOURCE, dataclasses.replace(SETTINGS))
    assert len(first) == 64
    int(first, 16)


def test_fingerprint_ignores_the_directory_of_the_input() -> None:
    moved = dataclasses.replace(SOURCE, path="elsewhere/c.pcap")
    assert fingerprint(moved, SETTINGS) == fingerprint(SOURCE, SETTINGS)


@pytest.mark.parametrize(
    "source",
    [
        dataclasses.replace(SOURCE, name="d.pcap"),
        dataclasses.replace(SOURCE, size=101),
        dataclasses.replace(SOURCE, mtime_ns=SOURCE.mtime_ns + 1),
    ],
    ids=["name", "size", "mtime"],
)
def test_fingerprint_changes_with_the_input(source: InputFile) -> None:
    assert fingerprint(source, SETTINGS) != fingerprint(SOURCE, SETTINGS)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("only", ("inventory",)),
        ("skip", ("addressing",)),
        ("profile", "g8275.1"),
        ("profile_file", "op.toml"),
        ("profile_file_sha256", "0" * 64),
        ("capture_point", "slave"),
        ("fail_on", "warning"),
        ("udp_ports", (319, 320, 3319)),
        ("max_block_size", 1024),
        ("formats", ("json",)),
    ],
)
def test_every_option_changes_the_fingerprint(field: str, value: Any) -> None:
    changed = dataclasses.replace(SETTINGS, **{field: value})
    assert fingerprint(SOURCE, changed) != fingerprint(SOURCE, SETTINGS)


def test_fingerprint_changes_with_the_tool_version(monkeypatch: pytest.MonkeyPatch) -> None:
    before = fingerprint(SOURCE, SETTINGS)
    monkeypatch.setattr("ptp_analyzer.report.settings.__version__", "9.9.9")
    assert fingerprint(SOURCE, SETTINGS) != before


def test_fingerprint_of_a_non_ascii_name() -> None:
    polish = dataclasses.replace(SOURCE, name="zażółć.pcap")
    assert fingerprint(polish, SETTINGS) != fingerprint(SOURCE, SETTINGS)
