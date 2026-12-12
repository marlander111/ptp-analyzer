"""Report files on disk: directory names, run directories, fingerprint reuse and atomic writes."""

import json
import os
import sys
from pathlib import Path

import pytest

from ptp_analyzer.report import output
from ptp_analyzer.report.output import (
    FINGERPRINT_NAME,
    JSON_NAME,
    TEXT_NAME,
    OutputError,
    ReportFiles,
    check_writable,
    find_run,
    new_run,
    safe_name,
    save,
    write_atomic,
)

KEY = "a" * 64
OTHER = "b" * 64
NOON = 1_796_212_800.0  # 2026-12-02 12:00:00 UTC


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("capture.pcapng", "capture.pcapng"),
        ('a:b?c*d|e<f>g"h\\i.pcap', "a_b_c_d_e_f_g_h_i.pcap"),
        ("tab\there\x7f.pcap", "tab_here_.pcap"),
        ("trailing. . ", "trailing"),
        ("CON.pcap", "CON_.pcap"),
        ("con", "con_"),
        ("nul.tar.gz", "nul_.tar.gz"),
        ("COM1", "COM1_"),
        ("LPT9.pcap", "LPT9_.pcap"),
        ("prn.pcap", "prn_.pcap"),
        ("Aux", "Aux_"),
        ("LPT1", "LPT1_"),
        ("COM10.pcap", "COM10.pcap"),
        ("LPT0", "LPT0"),
        ("BOX", "BOX"),
        ("trailingX. ", "trailingX"),
        ("CONSOLE.pcap", "CONSOLE.pcap"),
        ("", "capture"),
        (".", "capture"),
        ("..", "capture"),
        (" .", "capture"),
        ("ąęś.pcap", "ąęś.pcap"),
    ],
)
def test_safe_name(name: str, expected: str) -> None:
    assert safe_name(name) == expected


def test_safe_name_is_bounded() -> None:
    assert len(safe_name("x" * 500)) == output.MAX_NAME_LENGTH
    assert safe_name("a" * 99 + " .pcap") == "a" * 99


def test_check_writable_accepts_missing_directories_under_a_writable_one(tmp_path: Path) -> None:
    target = tmp_path / "a" / "b" / "c"
    check_writable(target)
    assert not (tmp_path / "a").exists()


def test_check_writable_rejects_a_file_in_the_way(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("x")
    with pytest.raises(OutputError, match="is not a directory"):
        check_writable(tmp_path / "file" / "c")


def test_check_writable_rejects_a_read_only_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ptp_analyzer.report.output.os.access", lambda _path, _mode: False)
    with pytest.raises(OutputError, match="is not writable"):
        check_writable(tmp_path / "c")


def test_check_writable_without_any_existing_ancestor(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Path, "exists", lambda _self: False)
    with pytest.raises(OutputError, match="no existing parent"):
        check_writable(Path("x"))


def test_new_run_names_and_collisions(tmp_path: Path) -> None:
    capture = tmp_path / "c.pcap"
    first = new_run(capture, NOON)
    second = new_run(capture, NOON)
    third = new_run(capture, NOON)
    stamp = first.name
    assert output.RUN_NAME.fullmatch(stamp)
    assert [second.name, third.name] == [f"{stamp}-2", f"{stamp}-3"]
    assert all(path.is_dir() for path in (first, second, third))


def test_new_run_gives_up_after_too_many_collisions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(output, "_MAX_COLLISIONS", 2)
    new_run(tmp_path, NOON)
    new_run(tmp_path, NOON)
    with pytest.raises(OutputError, match="too many report directories"):
        new_run(tmp_path, NOON)


def _run_dir(capture: Path, name: str, fingerprint: str | None) -> Path:
    path = capture / name
    path.mkdir(parents=True)
    if fingerprint is not None:
        (path / FINGERPRINT_NAME).write_text(fingerprint + "\n", encoding="ascii")
    return path


def test_find_run(tmp_path: Path) -> None:
    _run_dir(tmp_path, "20261202-120000", OTHER)
    older = _run_dir(tmp_path, "20261202-110000", KEY)
    newer = _run_dir(tmp_path, "20261202-130000-2", KEY)
    assert find_run(tmp_path, KEY) == newer
    newer.joinpath(FINGERPRINT_NAME).unlink()
    assert find_run(tmp_path, KEY) == older


def test_find_run_ignores_foreign_and_damaged_entries(tmp_path: Path) -> None:
    _run_dir(tmp_path, "notes", KEY)
    _run_dir(tmp_path, "20261202-120000", None)
    _run_dir(tmp_path, "20261202-120001", "not a fingerprint")
    (_run_dir(tmp_path, "20261202-120002", None) / FINGERPRINT_NAME).write_bytes(b"\xff\xfe")
    (tmp_path / "20261202-120003").write_text(KEY)
    assert find_run(tmp_path, KEY) is None


def test_find_run_in_a_missing_directory(tmp_path: Path) -> None:
    assert find_run(tmp_path / "missing", KEY) is None


def test_write_atomic_replaces_and_uses_lf(tmp_path: Path) -> None:
    target = tmp_path / "r.txt"
    target.write_text("old")
    write_atomic(target, "a\nµ\n")
    assert target.read_bytes() == "a\nµ\n".encode()
    assert [path.name for path in tmp_path.iterdir()] == ["r.txt"]


def test_write_atomic_escapes_unencodable_text(tmp_path: Path) -> None:
    target = tmp_path / "r.txt"
    write_atomic(target, "h\udcff")
    assert target.read_text(encoding="utf-8") == "h\\udcff"


def test_write_atomic_failure_leaves_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "r.txt"
    target.write_text("old")

    def broken(_self: Path, _target: Path) -> Path:
        raise OSError("disk full")

    monkeypatch.setattr(Path, "replace", broken)
    with pytest.raises(OSError, match="disk full"):
        write_atomic(target, "new")
    assert target.read_text() == "old"
    assert [path.name for path in tmp_path.iterdir()] == ["r.txt"]


def test_save_writes_both_files_and_reuses_the_run(tmp_path: Path) -> None:
    files = ReportFiles("text\n", {"a": 1})
    first = save(tmp_path, "c.pcap", KEY, files, NOON)
    assert first.parent == tmp_path / "c.pcap"
    assert (first / TEXT_NAME).read_text() == "text\n"
    assert json.loads((first / JSON_NAME).read_text()) == {"a": 1}
    assert (first / FINGERPRINT_NAME).read_text() == KEY + "\n"
    again = save(tmp_path, "c.pcap", KEY, ReportFiles("second\n", {"a": 2}), NOON + 5)
    assert again == first
    assert (first / TEXT_NAME).read_text() == "second\n"
    other = save(tmp_path, "c.pcap", OTHER, files, NOON)
    assert other != first
    assert len(list((tmp_path / "c.pcap").iterdir())) == 2


def test_save_only_the_requested_formats(tmp_path: Path) -> None:
    only_json = save(tmp_path, "c.pcap", KEY, ReportFiles(None, {"a": 1}), NOON)
    assert sorted(path.name for path in only_json.iterdir()) == [FINGERPRINT_NAME, JSON_NAME]
    only_text = save(tmp_path, "c.pcap", OTHER, ReportFiles("t\n", None), NOON)
    assert sorted(path.name for path in only_text.iterdir()) == [FINGERPRINT_NAME, TEXT_NAME]


def test_save_json_is_strict_and_readable(tmp_path: Path) -> None:
    run = save(tmp_path, "c.pcap", KEY, ReportFiles(None, {"name": "ąę", "list": [1]}), NOON)
    text = (run / JSON_NAME).read_text(encoding="utf-8")
    assert '"name": "ąę"' in text
    assert text.endswith("}\n")
    with pytest.raises(ValueError, match="not JSON compliant"):
        save(tmp_path, "d.pcap", OTHER, ReportFiles(None, {"x": float("nan")}), NOON)
    assert not (tmp_path / "d.pcap").exists()


def test_save_sanitises_the_capture_name(tmp_path: Path) -> None:
    run = save(tmp_path, "CON.pcap", KEY, ReportFiles("t", None), NOON)
    assert run.parent.name == "CON_.pcap"


def test_save_reports_os_errors(tmp_path: Path) -> None:
    (tmp_path / "c.pcap").write_text("a file where the directory should be")
    with pytest.raises(OutputError, match="cannot write report"):
        save(tmp_path, "c.pcap", KEY, ReportFiles("t", None), NOON)


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="needs POSIX permissions as non-root")
def test_check_writable_with_real_permissions(tmp_path: Path) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0o555)
    try:
        with pytest.raises(OutputError, match="is not writable"):
            check_writable(locked / "c.pcap")
    finally:
        locked.chmod(0o755)
