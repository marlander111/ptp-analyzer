"""Small helpers shared by the v2 unit and integration tests."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from functools import cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from ptp_analyzer.analysis.pipeline import AnalysisOptions, AnalysisRun, run_analysis
from ptp_analyzer.capture import CaptureInfo, CaptureReader, RawPacket
from ptp_analyzer.capture.records import DEFAULT_MAX_BLOCK_SIZE
from ptp_analyzer.model.findings import Finding, Severity
from ptp_analyzer.report.schema import load_schema
from tests.builders.capture_files import Record, pcap_bytes


def read_all(path: Path, *, max_block_size: int = DEFAULT_MAX_BLOCK_SIZE) -> tuple[list[RawPacket], CaptureInfo]:
    """Read every packet of ``path`` and return them with the completed :class:`CaptureInfo`."""
    with CaptureReader(path, max_block_size=max_block_size) as reader:
        packets = list(reader)
        return packets, reader.info


def write(tmp_path: Path, content: bytes, name: str = "capture.bin") -> Path:
    path = tmp_path / name
    path.write_bytes(content)
    return path


def analyze_records(
    tmp_path: Path, records: Iterable[Record], *, name: str = "scenario.pcap", **options: Any
) -> AnalysisRun:
    """Write ``records`` (in time order) as a pcap and run every selected analyzer on it."""
    path = write(tmp_path, pcap_bytes(sorted(records, key=lambda record: record.ts_ns)), name)
    return run_analysis(path, AnalysisOptions(**options))


def codes(run: AnalysisRun, minimum: Severity = Severity.INFO) -> set[str]:
    """Finding codes of ``run`` at or above ``minimum``."""
    return {str(finding.code) for finding in run.findings if finding.severity >= minimum}


def finding(run: AnalysisRun, code: str) -> Finding:
    """The single finding with ``code`` (fails the test if there is none or several)."""
    matches = [item for item in run.findings if item.code == code]
    assert len(matches) == 1, f"expected one {code}, got {[str(item.code) for item in run.findings]}"
    return matches[0]


@cache
def report_validator() -> Draft202012Validator:
    """Validator for ``report.json`` built from the schema shipped in the package."""
    schema = load_schema()
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def schema_errors(document: Mapping[str, object]) -> list[str]:
    """Schema violations of a report document as ``path: message`` lines (empty when valid)."""
    errors = report_validator().iter_errors(document)
    return [f"{'/'.join(str(part) for part in error.absolute_path)}: {error.message}" for error in errors]
