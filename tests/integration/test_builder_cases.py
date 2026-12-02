"""Every named synthetic case decodes as its manifest says (lab parser; tshark when installed)."""

import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from ptplab.pcap import read_pcap
from ptplab.ptp import parse_frame
from tests.builders.cases import AUDIT_CASES, EDGE_CASES, BuiltCase, large_200k

ALL_CASES: tuple[Callable[[], BuiltCase], ...] = AUDIT_CASES + EDGE_CASES
ETHERNET_PCAP_EXCLUDED = {"linux_sll", "linux_sll2", "truncated_file", "pcapng_multi"}


@pytest.fixture(scope="module", params=ALL_CASES, ids=lambda factory: factory.__name__)
def case(request: pytest.FixtureRequest) -> BuiltCase:
    factory: Callable[[], BuiltCase] = request.param
    return factory()


def test_case_metadata(case: BuiltCase) -> None:
    assert case.refs
    assert case.description
    assert case.suffix in (".pcap", ".pcapng")
    assert case.frames >= case.ptp_frames


def test_lab_parser_agrees_with_manifest(case: BuiltCase, tmp_path: Path) -> None:
    if case.name in ETHERNET_PCAP_EXCLUDED:
        pytest.skip("lab parser reads Ethernet classic pcap only")
    path = tmp_path / f"{case.name}{case.suffix}"
    path.write_bytes(case.content)
    packets = read_pcap(path).packets
    assert len(packets) == case.frames
    for packet, expected in zip(packets, case.manifest, strict=True):
        parsed = parse_frame(packet.data)
        if expected is None:
            if case.name != "unusual_values":
                assert parsed is None
            continue
        assert parsed is not None
        assert (
            parsed.message_type,
            parsed.domain,
            parsed.sequence_id,
            parsed.source_port_identity,
            parsed.correction_scaled,
        ) == (expected.message_type, expected.domain, expected.sequence_id, expected.source, expected.correction_scaled)


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
def test_tshark_agrees_with_manifest(case: BuiltCase, tmp_path: Path) -> None:
    tshark = shutil.which("tshark")
    assert tshark is not None
    path = tmp_path / f"{case.name}{case.suffix}"
    path.write_bytes(case.content)
    result = subprocess.run(
        [
            tshark,
            "-n",
            "-o",
            "ip.defragment:FALSE",
            "-r",
            str(path),
            "-T",
            "fields",
            "-E",
            "separator=,",
            "-e",
            "ptp.v2.messagetype",
            "-e",
            "ptp.v2.domainnumber",
            "-e",
            "ptp.v2.sequenceid",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    rows = [line.split(",") for line in result.stdout.splitlines()]
    assert len(rows) == case.frames
    if case.name == "snaplen_truncated":
        return
    for row, expected in zip(rows, case.manifest, strict=True):
        if expected is None:
            continue
        assert (int(row[0], 0), int(row[1], 0), int(row[2], 0)) == (
            expected.message_type,
            expected.domain,
            expected.sequence_id,
        )


def test_large_case_size() -> None:
    case = large_200k()
    assert 199_000 <= case.frames <= 201_000
    assert case.ptp_frames == case.frames
