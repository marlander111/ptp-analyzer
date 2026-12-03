"""Format detection by magic number (never by file extension) and streaming access to packets."""

from __future__ import annotations

import io
from collections.abc import Iterator
from pathlib import Path
from types import TracebackType
from typing import Self

from ptp_analyzer.capture import pcap
from ptp_analyzer.capture.pcapng import SHB_MAGIC_BYTES, PcapngReader
from ptp_analyzer.capture.records import (
    DEFAULT_MAX_BLOCK_SIZE,
    CaptureError,
    CaptureFormat,
    CaptureInfo,
    RawPacket,
)

_BUFFER = 1 << 20


class CaptureReader:
    """Context manager yielding :class:`RawPacket` objects; ``info`` is complete after iteration.

    Raises :class:`CaptureError` on open when the file is missing, empty or not pcap/pcapng.
    Damage found later never raises: reading stops and ``info.damage`` describes it.
    """

    def __init__(self, path: Path, *, max_block_size: int = DEFAULT_MAX_BLOCK_SIZE) -> None:
        if max_block_size < 64:
            raise ValueError("max_block_size must be at least 64 bytes")
        self._path = path
        self._max = max_block_size
        try:
            raw = path.open("rb")
        except FileNotFoundError:
            raise CaptureError(f"cannot open '{path}': no such file") from None
        except IsADirectoryError:
            raise CaptureError(f"cannot open '{path}': is a directory") from None
        except OSError as error:
            raise CaptureError(f"cannot open '{path}': {error.strerror or error}") from None
        self._stream = io.BufferedReader(raw, _BUFFER)
        try:
            self.info = self._detect()
        except BaseException:
            self._stream.close()
            raise
        self._consumed = False

    def _detect(self) -> CaptureInfo:
        try:
            size = self._path.stat().st_size
            magic = self._stream.peek(4)[:4]
        except OSError as error:
            raise CaptureError(f"cannot read '{self._path}': {error.strerror or error}") from None
        if not magic:
            raise CaptureError(f"'{self._path}' is empty")
        if magic == SHB_MAGIC_BYTES:
            capture_format = CaptureFormat.PCAPNG
        elif len(magic) == 4 and pcap.detect(magic) is not None:
            capture_format = CaptureFormat.PCAP
        else:
            raise CaptureError(f"'{self._path}' is not a pcap or pcapng file (magic 0x{magic.hex()})")
        return CaptureInfo(format=capture_format, byte_order="little", file_size=size)

    def __iter__(self) -> Iterator[RawPacket]:
        if self._consumed:
            raise RuntimeError("a capture can be iterated only once")
        self._consumed = True
        if self.info.format is CaptureFormat.PCAPNG:
            packets: Iterator[RawPacket] = iter(PcapngReader(self._stream, self.info, self._max))
        else:
            packets = pcap.read_pcap(self._stream, self.info, self._max)
        for packet in packets:
            self.info.packets = packet.frame_no
            yield packet

    def close(self) -> None:
        self._stream.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, traceback: TracebackType | None
    ) -> None:
        self.close()
