"""What identifies one report: the input file and every option that changes the result (design §7.8)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from ptp_analyzer import __version__
from ptp_analyzer.report.jsonable import JsonValue

SCHEMA_VERSION = "1.0.0"
"""Version of ``report.schema.json`` (semver: major = incompatible change, minor = new optional fields)."""


class Format:
    TEXT = "text"
    JSON = "json"
    ALL = (TEXT, JSON)


def _printable(text: str) -> str:
    """Undecodable bytes of a file name (surrogate escapes) as ``\\udcXX`` text, so the name encodes as UTF-8."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


@dataclass(frozen=True, slots=True)
class InputFile:
    """The capture as given on the command line, identified by name, size and modification time."""

    path: str
    name: str
    size: int
    mtime_ns: int

    @classmethod
    def stat(cls, path: Path) -> InputFile:
        """Raises ``OSError`` when the file cannot be inspected."""
        info = path.stat()
        return cls(_printable(str(path)), _printable(path.name), info.st_size, info.st_mtime_ns)


@dataclass(frozen=True, slots=True)
class ReportSettings:
    """Options that change the report. Console verbosity is not one of them: files are always complete."""

    only: tuple[str, ...]
    skip: tuple[str, ...]
    profile: str | None
    profile_file: str | None
    profile_file_sha256: str | None
    capture_point: str
    fail_on: str
    udp_ports: tuple[int, ...]
    max_block_size: int
    formats: tuple[str, ...]

    def to_json(self) -> dict[str, JsonValue]:
        return {
            "only": list(self.only),
            "skip": list(self.skip),
            "profile": self.profile,
            "profile_file": self.profile_file,
            "profile_file_sha256": self.profile_file_sha256,
            "capture_point": self.capture_point,
            "fail_on": self.fail_on,
            "udp_ports": list(self.udp_ports),
            "max_block_size": self.max_block_size,
            "formats": list(self.formats),
        }


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fingerprint(source: InputFile, settings: ReportSettings) -> str:
    """SHA-256 of everything that decides the report content; equal fingerprints give equal reports."""
    identity = {
        "input": {"name": source.name, "size": source.size, "mtime_ns": source.mtime_ns},
        "settings": settings.to_json(),
        "tool": __version__,
        "schema_version": SCHEMA_VERSION,
    }
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


__all__ = ["SCHEMA_VERSION", "Format", "InputFile", "ReportSettings", "file_sha256", "fingerprint"]
