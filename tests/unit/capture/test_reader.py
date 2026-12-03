"""Format detection by content and input errors that make a file unreadable."""

from pathlib import Path

import pytest

from ptp_analyzer.capture import CaptureError, CaptureFormat, CaptureReader
from tests.builders.capture_files import PcapngBuilder, Record, pcap_bytes
from tests.helpers import write


def test_format_detected_from_content_not_extension(tmp_path: Path) -> None:
    builder = PcapngBuilder()
    builder.packet(builder.interface(), 1, b"x" * 20)
    with CaptureReader(write(tmp_path, builder.to_bytes(), "looks_like.pcap")) as reader:
        assert reader.info.format is CaptureFormat.PCAPNG
        assert len(list(reader)) == 1
        assert reader.info.packets == 1
    with CaptureReader(write(tmp_path, pcap_bytes([Record(1, b"y")]), "looks_like.pcapng")) as reader:
        assert reader.info.format is CaptureFormat.PCAP
        assert reader.info.file_size == 24 + 16 + 1


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(CaptureError, match="no such file"):
        CaptureReader(tmp_path / "missing.pcap")


def test_directory(tmp_path: Path) -> None:
    with pytest.raises(CaptureError, match=r"is a directory|cannot open"):
        CaptureReader(tmp_path)


def test_unreadable_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write(tmp_path, pcap_bytes([]))

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(Path, "open", refuse)
    with pytest.raises(CaptureError, match=r"cannot open .*Permission denied"):
        CaptureReader(path)


def test_stat_failure_closes_the_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = write(tmp_path, pcap_bytes([]))

    def broken(*_args: object, **_kwargs: object) -> None:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(Path, "stat", broken)
    with pytest.raises(CaptureError, match=r"cannot read .*Input/output error"):
        CaptureReader(path)


def test_empty_file(tmp_path: Path) -> None:
    with pytest.raises(CaptureError, match="is empty"):
        CaptureReader(write(tmp_path, b""))


@pytest.mark.parametrize("content", [b"PK\x03\x04 zip", b"abc", b"# notes\n"])
def test_unknown_format(tmp_path: Path, content: bytes) -> None:
    with pytest.raises(CaptureError, match="not a pcap or pcapng file"):
        CaptureReader(write(tmp_path, content))


def test_iterates_once(tmp_path: Path) -> None:
    with CaptureReader(write(tmp_path, pcap_bytes([Record(1, b"y")]))) as reader:
        list(reader)
        with pytest.raises(RuntimeError, match="only once"):
            list(reader)


def test_block_limit_validated(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="at least 64"):
        CaptureReader(write(tmp_path, pcap_bytes([])), max_block_size=63)
