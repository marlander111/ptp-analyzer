#!/usr/bin/env python3
"""Verify a generated lab corpus: every injected event is visible in its window and only there.

Platform independent, no root needed. Exit code 0 when all checks pass, 1 when any fails,
2 for usage errors.

Examples:
  python3 tools/lab/verify.py tests/data/lab
  python3 tools/lab/verify.py tests/data/lab --scenario slave_freeze -v
"""

from __future__ import annotations

import argparse
import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ptplab.verify import verify_scenario

EXIT_OK, EXIT_FAILED, EXIT_USAGE = 0, 1, 2


def safe_console() -> None:
    """Reports contain Δ, µ and ≤: never crash on a legacy console code page (e.g. cp1252 on Windows)."""
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")


def main(argv: list[str]) -> int:
    safe_console()
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("corpus", type=Path, help="directory with <scenario>.pcap + <scenario>.json")
    parser.add_argument("--scenario", action="append", metavar="NAME", help="verify only this scenario (repeatable)")
    parser.add_argument("--write-back", action="store_true", help="store results in the ground-truth files")
    parser.add_argument("-v", "--verbose", action="store_true", help="print every check")
    args = parser.parse_args(argv)
    available = {path.stem: path for path in sorted(args.corpus.glob("*.json"))}
    if not available:
        print(f"no ground-truth files in {args.corpus}", file=sys.stderr)
        return EXIT_USAGE
    names = list(dict.fromkeys(args.scenario)) if args.scenario else list(available)
    unknown = [name for name in names if name not in available]
    if unknown:
        print(f"unknown scenario(s): {', '.join(unknown)}; available: {', '.join(available)}", file=sys.stderr)
        return EXIT_USAGE
    failed = 0
    for name in names:
        report = verify_scenario(available[name], write_back=args.write_back)
        passed = sum(c.passed for c in report.checks)
        print(f"{'PASS' if report.passed else 'FAIL'}  {report.scenario:<26} {passed}/{len(report.checks)} checks")
        for check in report.checks:
            if args.verbose or not check.passed:
                print(f"      {'ok ' if check.passed else 'BAD'} {check.name}: {check.detail}")
        failed += 0 if report.passed else 1
    print(f"\n{len(names) - failed}/{len(names)} scenarios passed")
    return EXIT_OK if failed == 0 else EXIT_FAILED


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
