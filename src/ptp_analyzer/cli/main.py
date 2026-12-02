"""``ptp-analyzer`` command.

Milestone M0 exposes only ``--version`` and ``--help``; analysis options arrive with the layers
that implement them (plan P2-P5).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from ptp_analyzer import __version__
from ptp_analyzer.cli.exit_codes import ExitCode

PROG = "ptp-analyzer"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Offline PTP synchronisation diagnostics from pcap/pcapng captures.",
    )
    parser.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command and return the process exit code."""
    parser = build_parser()
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        parser.parse_args(arguments)
    except SystemExit as stop:
        return int(stop.code) if isinstance(stop.code, int) else int(ExitCode.USAGE)
    parser.print_help()
    return int(ExitCode.USAGE)
