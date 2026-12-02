#!/usr/bin/env python3
"""Generate the PTP lab corpus (real linuxptp in network namespaces + fault injection).

Linux only, must run as root. Requires: iproute2 (ip, tc), linuxptp (ptp4l, pmc), tcpdump,
stress-ng, util-linux (taskset, chrt). Writes <scenario>.pcap and <scenario>.json per scenario
and verifies each one (see verify.py).

Examples:
  sudo python3 tools/lab/generate.py --out tests/data/lab
  sudo python3 tools/lab/generate.py --out /tmp/corpus --scenario healthy --scenario seq_loss
"""

from __future__ import annotations

import argparse
import io
import logging
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ptplab.scenarios import SCENARIOS, execute, execute_derived
from ptplab.topology import LabError, missing_tools
from ptplab.verify import verify_scenario

EXIT_OK, EXIT_FAILED, EXIT_USAGE = 0, 1, 2


def safe_console() -> None:
    """Reports contain Δ, µ and ≤: never crash on a legacy console code page (e.g. cp1252 on Windows)."""
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")


def is_linux_root() -> bool:
    if sys.platform == "linux":
        return os.geteuid() == 0
    else:
        return False


def scenario_name(value: str) -> str:
    if value not in SCENARIOS:
        raise argparse.ArgumentTypeError(f"unknown scenario {value!r} (see --help for the list)")
    return value


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def scenario_list() -> str:
    width = max(len(name) for name in SCENARIOS)
    lines = [f"  {name:<{width}}  {s.duration_s:>3.0f} s  {s.description}" for name, s in SCENARIOS.items()]
    return "scenarios:\n" + "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__, epilog=scenario_list(), formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--out", type=Path, required=True, help="output directory for pcap + json")
    parser.add_argument(
        "--scenario", action="append", type=scenario_name, metavar="NAME", help="repeatable; default: all"
    )
    parser.add_argument("--seed", type=int, default=20261202, help="seed for injected randomness")
    parser.add_argument("--workdir", type=Path, help="keep configs and process logs here (default: temp dir)")
    parser.add_argument("--no-verify", action="store_true", help="skip the visibility check after generation")
    parser.add_argument(
        "--attempts",
        type=positive_int,
        default=3,
        metavar="N",
        help="regenerate a scenario up to N times when verification fails (default: 3)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="debug output (every command run)")
    return parser.parse_args(argv)


def with_bases(selected: list[str], out: Path) -> list[str]:
    """Insert the base scenario before a derived one when its pcap is not available yet."""
    ordered = list(dict.fromkeys(selected))
    for name in list(ordered):
        base = SCENARIOS[name].derived_from
        if base is not None and base not in ordered and not (out / f"{base}.pcap").exists():
            ordered.insert(ordered.index(name), base)
    return ordered


def attempt(name: str, args: argparse.Namespace, work_root: Path) -> tuple[bool, list[str]]:
    """Generate and verify once. Returns (success, reasons for failure)."""
    scenario = SCENARIOS[name]
    try:
        if scenario.derived_from is None:
            gt = execute(scenario, args.out, work_root, args.seed)
        else:
            gt = execute_derived(scenario, args.out)
    except LabError as error:
        return False, [str(error)]
    logging.info("  wrote %s (%d frames, %d events)", gt.pcap["file"], gt.pcap["frames"], len(gt.events))
    if args.no_verify:
        return True, []
    report = verify_scenario(args.out / f"{name}.json", write_back=True)
    passed = sum(check.passed for check in report.checks)
    logging.info("  verify: %s, %d/%d checks", "PASS" if report.passed else "FAIL", passed, len(report.checks))
    return report.passed, [f"{c.name}: {c.detail}" for c in report.checks if not c.passed]


def run_one(name: str, index: int, total: int, args: argparse.Namespace, work_root: Path) -> bool:
    """Generate one scenario, retrying when the environment (e.g. a VM pause) spoils the capture."""
    scenario = SCENARIOS[name]
    logging.info("[%d/%d] %s (%.0f s): %s", index, total, name, scenario.duration_s, scenario.description)
    started = time.monotonic()
    for number in range(1, args.attempts + 1):
        ok, reasons = attempt(name, args, work_root)
        if ok:
            logging.info("  done in %.0f s", time.monotonic() - started)
            return True
        for reason in reasons:
            logging.warning("    %s", reason)
        if number < args.attempts:
            logging.warning("  attempt %d/%d failed, retrying", number, args.attempts)
    logging.error("  %s failed after %d attempt(s)", name, args.attempts)
    return False


def main(argv: list[str]) -> int:
    safe_console()
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-5s %(message)s",
        datefmt="%H:%M:%S",
    )
    if not is_linux_root():
        logging.error("generation requires Linux and root")
        return EXIT_USAGE
    missing = missing_tools(("stress-ng", "taskset", "chrt"))
    if missing:
        logging.error("missing tools: %s", ", ".join(missing))
        return EXIT_USAGE
    selected = with_bases(args.scenario or list(SCENARIOS), args.out)
    args.out.mkdir(parents=True, exist_ok=True)
    work_root = args.workdir or Path(tempfile.mkdtemp(prefix="ptplab-"))
    ok = sum(run_one(name, i, len(selected), args, work_root) for i, name in enumerate(selected, start=1))
    logging.info(
        "%d/%d scenarios generated%s; logs and configs: %s",
        ok,
        len(selected),
        "" if args.no_verify else " and verified",
        work_root,
    )
    return EXIT_OK if ok == len(selected) else EXIT_FAILED


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
