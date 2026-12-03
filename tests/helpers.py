"""Small helpers shared by the v2 unit and integration tests."""

from __future__ import annotations

from pathlib import Path

from ptp_analyzer.capture import CaptureInfo, CaptureReader, RawPacket
from ptp_analyzer.capture.records import DEFAULT_MAX_BLOCK_SIZE


def read_all(path: Path, *, max_block_size: int = DEFAULT_MAX_BLOCK_SIZE) -> tuple[list[RawPacket], CaptureInfo]:
    """Read every packet of ``path`` and return them with the completed :class:`CaptureInfo`."""
    with CaptureReader(path, max_block_size=max_block_size) as reader:
        packets = list(reader)
        return packets, reader.info


def write(tmp_path: Path, content: bytes, name: str = "capture.bin") -> Path:
    path = tmp_path / name
    path.write_bytes(content)
    return path
