"""Report files on disk (design §7.8, plan P5 §3-4).

Layout: ``<base>/<capture name>/<YYYYMMDD-HHMMSS>/report.txt|report.json``. Each run gets its own directory;
a run whose fingerprint matches an earlier run directory (same capture, options and tool version) rewrites
that directory instead, so repeated runs do not pile up. Nothing is ever deleted.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

DEFAULT_BASE = Path("ptp-reports")
TEXT_NAME = "report.txt"
JSON_NAME = "report.json"
FINGERPRINT_NAME = ".fingerprint"
MAX_NAME_LENGTH = 100
FALLBACK_NAME = "capture"
RUN_NAME = re.compile(r"\d{8}-\d{6}(?:-\d+)?")
_FORBIDDEN = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')
_RESERVED = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{n}" for n in range(1, 10)), *(f"LPT{n}" for n in range(1, 10))}
)
_MAX_COLLISIONS = 1000
_FINGERPRINT_READ_LIMIT = 4096


class OutputError(Exception):
    """The report cannot be written (exit code 2)."""


def safe_name(name: str) -> str:
    """A directory name valid on Linux and Windows derived from the capture's file name."""
    text = _FORBIDDEN.sub("_", name).rstrip(" .")
    stem, dot, rest = text.partition(".")
    if stem.upper() in _RESERVED:
        text = f"{stem}_{dot}{rest}"
    text = text[:MAX_NAME_LENGTH].rstrip(" .")
    return text if text and text not in {".", ".."} else FALLBACK_NAME


def check_writable(directory: Path) -> None:
    """Fail early, before a long analysis, when ``directory`` could not be created or written.

    The nearest existing ancestor must be a writable directory; nothing is created here.
    """
    current = directory.absolute()
    while not current.exists():
        if current.parent == current:
            raise OutputError(f"cannot create report directory {directory}: no existing parent")
        current = current.parent
    if not current.is_dir():
        raise OutputError(f"cannot create report directory {directory}: {current} is not a directory")
    if not os.access(current, os.W_OK | os.X_OK):
        raise OutputError(f"cannot write report directory {directory}: {current} is not writable")


def _stored_fingerprint(run_dir: Path) -> str | None:
    """The fingerprint recorded in a run directory, or ``None`` if it is missing, foreign or unreadable."""
    marker = run_dir / FINGERPRINT_NAME
    try:
        with marker.open("r", encoding="ascii") as handle:
            text = handle.read(_FINGERPRINT_READ_LIMIT).strip()
    except (OSError, UnicodeDecodeError):
        return None
    return text if re.fullmatch(r"[0-9a-f]{64}", text) else None


def find_run(capture_dir: Path, fingerprint: str) -> Path | None:
    """The newest run directory of ``capture_dir`` recorded with ``fingerprint``."""
    try:
        candidates = sorted(
            (item for item in capture_dir.iterdir() if RUN_NAME.fullmatch(item.name) and item.is_dir()),
            reverse=True,
        )
    except OSError:
        return None
    for candidate in candidates:
        if _stored_fingerprint(candidate) == fingerprint:
            return candidate
    return None


def new_run(capture_dir: Path, started: float) -> Path:
    """Create a fresh run directory named after ``started`` (local time), suffixed on collisions."""
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(started))
    capture_dir.mkdir(parents=True, exist_ok=True)
    for attempt in range(1, _MAX_COLLISIONS + 1):
        candidate = capture_dir / (stamp if attempt == 1 else f"{stamp}-{attempt}")
        try:
            candidate.mkdir()
        except FileExistsError:
            continue
        return candidate
    raise OutputError(f"too many report directories for {stamp} in {capture_dir}")


def write_atomic(path: Path, content: str) -> None:
    """Write UTF-8 text with ``\\n`` line ends through a temporary file, so readers never see half a file.

    Unencodable characters (surrogates from undecodable file names) are written as backslash escapes.
    """
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", errors="backslashreplace", newline="\n") as handle:
            handle.write(content)
        Path(temporary).replace(path)
    except BaseException:
        with contextlib.suppress(OSError):
            Path(temporary).unlink()
        raise


@dataclass(frozen=True, slots=True)
class ReportFiles:
    """Text and JSON content of one run; ``None`` for a format that was not requested."""

    text: str | None
    document: object | None


def save(base: Path, capture_name: str, fingerprint: str, files: ReportFiles, started: float) -> Path:
    """Write the requested files and return the run directory. Raises :class:`OutputError`.

    The JSON text is produced before anything touches the disk, so a serialisation bug leaves no directory.
    """
    document = None
    if files.document is not None:
        document = json.dumps(files.document, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    capture_dir = base / safe_name(capture_name)
    try:
        run_dir = find_run(capture_dir, fingerprint) or new_run(capture_dir, started)
        if files.text is not None:
            write_atomic(run_dir / TEXT_NAME, files.text)
        if document is not None:
            write_atomic(run_dir / JSON_NAME, document)
        write_atomic(run_dir / FINGERPRINT_NAME, fingerprint + "\n")
    except OSError as error:
        raise OutputError(f"cannot write report: {error}") from error
    return run_dir


__all__ = [
    "DEFAULT_BASE",
    "FINGERPRINT_NAME",
    "JSON_NAME",
    "TEXT_NAME",
    "OutputError",
    "ReportFiles",
    "check_writable",
    "find_run",
    "new_run",
    "safe_name",
    "save",
    "write_atomic",
]
