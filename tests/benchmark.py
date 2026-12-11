"""Throughput and memory benchmark against the targets of design §8 and plan M2-M7.

The full analysis includes episodes and the diagnosis (``--capture-point unknown``, the most work).

Run from the repository root: ``python -m tests.benchmark [--frames N] [--strict]``. Informational in CI:
the exit code is 0 unless ``--strict`` is given and a target is missed.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ptp_analyzer.analysis import AnalysisOptions, load_capture, run_analysis
from ptp_analyzer.capture import CaptureReader, Frame, decapsulate
from ptp_analyzer.codec import decode
from ptp_analyzer.diagnosis import CapturePoint, diagnose
from ptp_analyzer.episodes import find_episodes
from tests.builders.capture_files import pcap_bytes
from tests.builders.cases import T0
from tests.builders.synth import Endpoint, MasterSpec, Scenario, SlaveSpec, synthesize

MESSAGES_PER_SECOND = 16 * 2 + 8 + 16 * 2  # G.8275.1: Sync + Follow_Up, Announce, Delay_Req + Delay_Resp


@dataclass(frozen=True, slots=True)
class Result:
    name: str
    value: float
    target: float
    unit: str
    higher_is_better: bool = True

    @property
    def met(self) -> bool:
        return self.value >= self.target if self.higher_is_better else self.value <= self.target


def _capture(frames: int, directory: Path) -> Path:
    gm, slave = Endpoint("00:1b:19:00:00:01"), Endpoint("02:00:00:00:00:11")
    scenario = Scenario(
        start_ns=T0,
        duration_ns=frames * 1_000_000_000 // MESSAGES_PER_SECOND,
        masters=[MasterSpec(gm)],
        slaves=[SlaveSpec(slave, gm)],
    )
    path = directory / "benchmark.pcap"
    path.write_bytes(pcap_bytes(synthesize(scenario).records))
    return path


def _rate(count: int, action: Callable[[], object]) -> float:
    start = time.perf_counter()
    action()
    return count / (time.perf_counter() - start)


def run(frames: int) -> list[Result]:
    with tempfile.TemporaryDirectory() as directory:
        path = _capture(frames, Path(directory))
        with CaptureReader(path) as reader:
            packets = list(reader)
        count = len(packets)
        payloads = [item.payload for item in (decapsulate(packet) for packet in packets) if isinstance(item, Frame)]

        def read() -> None:
            with CaptureReader(path) as reader:
                for _ in reader:
                    pass

        def decap() -> None:
            for packet in packets:
                decapsulate(packet)

        def decode_all() -> None:
            for payload in payloads:
                decode(payload)

        start = time.perf_counter()
        context = load_capture(path, AnalysisOptions())
        total_seconds = time.perf_counter() - start
        start = time.perf_counter()
        analysed = run_analysis(path, AnalysisOptions())
        diagnose(analysed, find_episodes(analysed), CapturePoint.UNKNOWN)
        analysis_seconds = time.perf_counter() - start
        tracemalloc.start()
        context = load_capture(path, AnalysisOptions())
        retained, _peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        messages = context.streams.accounting.ptp_messages
        return [
            Result("capture read", _rate(count, read), 300_000, "frames/s"),
            Result("decapsulation", _rate(count, decap), 300_000, "frames/s"),
            Result("PTP decoding", _rate(len(payloads), decode_all), 150_000, "messages/s"),
            Result("whole pipeline, 1 M frames", total_seconds * 1_000_000 / count, 30.0, "s", higher_is_better=False),
            Result(
                "full analysis, 1 M frames", analysis_seconds * 1_000_000 / count, 30.0, "s", higher_is_better=False
            ),
            Result("stream store", retained / messages, 60.0, "B/message", higher_is_better=False),
        ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tests.benchmark", description=__doc__)
    parser.add_argument("--frames", type=int, default=200_000, help="synthetic frames (default: 200000)")
    parser.add_argument("--strict", action="store_true", help="exit 1 when a target is missed")
    arguments = parser.parse_args(argv)
    results = run(arguments.frames)
    print(f"{'measurement':<28}{'value':>14}  {'target':>14}  unit")
    for item in results:
        mark = "ok" if item.met else "MISSED"
        sign = ">=" if item.higher_is_better else "<="
        print(f"{item.name:<28}{item.value:>14,.1f}  {sign}{item.target:>12,.0f}  {item.unit:<11}{mark}")
    return 1 if arguments.strict and not all(item.met for item in results) else 0


if __name__ == "__main__":
    sys.exit(main())
