import dataclasses
from typing import Any

import pytest

from ptp_analyzer.model import Finding, Severity


def make(**overrides: Any) -> Finding:
    values: dict[str, Any] = {
        "code": "SEQ_GAP",
        "severity": Severity.WARNING,
        "analyzer": "sequence",
        "stream_id": "d24/L2/001b19.fffe.000001-1/SYNC",
        "frame_nos": (10, 11),
        "capture_ns_start": 100,
        "capture_ns_end": 200,
        "message": "2 Sync messages missing",
        "data": {"missing": 2},
    }
    values.update(overrides)
    return Finding(**values)


def test_severity_order_and_parse() -> None:
    assert Severity.INFO < Severity.WARNING < Severity.ERROR
    assert Severity.parse(" Warning ") is Severity.WARNING
    with pytest.raises(ValueError, match="choose from info, warning, error"):
        Severity.parse("fatal")


def test_finding_is_immutable_and_copies_data() -> None:
    source = {"missing": 2}
    finding = make(data=source, frame_nos=[10, 11])
    source["missing"] = 99
    assert finding.data["missing"] == 2
    assert finding.frame_nos == (10, 11)
    with pytest.raises(dataclasses.FrozenInstanceError):
        finding.code = "OTHER"  # type: ignore[misc]
    with pytest.raises(TypeError):
        finding.data["missing"] = 3  # type: ignore[index]


def test_finding_equality_ignores_nothing_but_is_hashable() -> None:
    assert make() == make()
    assert hash(make()) == hash(make(data={"other": 1}))


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"code": "seq_gap"}, "upper snake case"),
        ({"code": "1GAP"}, "upper snake case"),
        ({"analyzer": ""}, "analyzer"),
        ({"frame_nos": (0,)}, "start at 1"),
        ({"capture_ns_start": 5, "capture_ns_end": 4}, "precedes"),
    ],
)
def test_finding_validation(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        make(**overrides)


def test_finding_allows_open_interval() -> None:
    finding = make(capture_ns_start=None, capture_ns_end=None, stream_id=None, frame_nos=())
    assert finding.capture_ns_start is None
