"""The benchmark script runs and reports every measurement (smoke test with a tiny capture)."""

import pytest

from tests.benchmark import Result, main, run


def test_benchmark_smoke(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--frames", "2000"]) == 0
    out = capsys.readouterr().out
    assert "capture read" in out
    assert "B/message" in out


def test_results_cover_all_targets() -> None:
    assert [item.name for item in run(1000)] == [
        "capture read",
        "decapsulation",
        "PTP decoding",
        "whole pipeline, 1 M frames",
        "full analysis, 1 M frames",
        "stream store",
    ]


def test_strict_mode_fails_on_a_missed_target(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("tests.benchmark.run", lambda _frames: [Result("x", 1.0, 2.0, "u")])
    assert main(["--strict"]) == 1
    assert Result("y", 1.0, 2.0, "s", higher_is_better=False).met
