"""``ptp-analyzer`` command (design §7.9). P2: inventory, input errors and exit codes."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from ptp_analyzer import __version__
from ptp_analyzer.analysis.pipeline import AnalysisOptions, run_analysis
from ptp_analyzer.analysis.registry import ANALYZERS, select_analyzers
from ptp_analyzer.capture.decap import PTP_UDP_PORTS
from ptp_analyzer.capture.records import DEFAULT_MAX_BLOCK_SIZE, CaptureError
from ptp_analyzer.cli.exit_codes import ExitCode
from ptp_analyzer.model.findings import Severity
from ptp_analyzer.report.text import TextReport, Verbosity

PROG = "ptp-analyzer"
_MIN_BLOCK = 64
_MAX_PORT = 65535
_FAIL_ON = ("warning", "error")


def _names(text: str) -> list[str]:
    names = [part.strip() for part in text.split(",") if part.strip()]
    if not names:
        raise argparse.ArgumentTypeError("expected a comma-separated list of analyzer names")
    return names


def _ports(text: str) -> frozenset[int]:
    try:
        ports = frozenset(int(part) for part in text.split(",") if part.strip())
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid port list {text!r}") from None
    if not ports or any(not 1 <= port <= _MAX_PORT for port in ports):
        raise argparse.ArgumentTypeError(f"ports must be in 1-{_MAX_PORT}, got {text!r}")
    return ports


def _block_size(text: str) -> int:
    multipliers = {"k": 1024, "m": 1024 * 1024}
    suffix = text[-1:].lower()
    try:
        value = int(text[:-1]) * multipliers[suffix] if suffix in multipliers else int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid size {text!r} (examples: 262144, 256k, 1m)") from None
    if value < _MIN_BLOCK:
        raise argparse.ArgumentTypeError(f"size must be at least {_MIN_BLOCK} bytes")
    return value


def _epilog() -> str:
    analyzers = "\n".join(f"  {cls.name:<12}{cls.title}" for cls in ANALYZERS)
    return (
        f"analyzers:\n{analyzers}\n\n"
        "exit codes:\n"
        "  0  no findings at or above --fail-on\n"
        "  1  findings at or above --fail-on\n"
        "  2  usage error or unreadable input\n"
        "  3  internal error\n\n"
        "examples:\n"
        f"  {PROG} capture.pcapng\n"
        f"  {PROG} capture.pcap --only inventory -v\n"
        f"  {PROG} mirror.pcap --udp-ports 319,320,3319 --fail-on warning"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Offline PTP synchronisation diagnostics from pcap/pcapng captures.",
        epilog=_epilog(),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("file", metavar="FILE", type=Path, help="capture file (pcap or pcapng, detected by content)")
    parser.add_argument("--version", action="version", version=f"{PROG} {__version__}")

    analysis = parser.add_argument_group("analysis")
    analysis.add_argument(
        "--only", metavar="NAMES", type=_names, default=[], help="run only these analyzers (comma-separated)"
    )
    analysis.add_argument("--skip", metavar="NAMES", type=_names, default=[], help="do not run these analyzers")
    analysis.add_argument(
        "--fail-on",
        choices=_FAIL_ON,
        default="error",
        help="lowest finding severity that makes the exit code 1 (default: error)",
    )

    output = parser.add_argument_group("output")
    verbosity = output.add_mutually_exclusive_group()
    verbosity.add_argument("-q", "--quiet", action="store_true", help="print only warnings, errors and the result")
    verbosity.add_argument(
        "-v", "--verbose", action="store_true", help="add per-stream details, interfaces and all evidence frames"
    )

    capture = parser.add_argument_group("input")
    capture.add_argument(
        "--udp-ports",
        metavar="PORTS",
        type=_ports,
        default=PTP_UDP_PORTS,
        help="UDP ports carrying PTP (default: 319,320)",
    )
    capture.add_argument(
        "--max-block-size",
        metavar="SIZE",
        type=_block_size,
        default=DEFAULT_MAX_BLOCK_SIZE,
        help="largest pcap record / pcapng block accepted before the file is treated as corrupt (default: 256k)",
    )
    return parser


def _write(stream: TextIO, text: str) -> None:
    stream.write(text)
    stream.flush()


def run(argv: Sequence[str], stdout: TextIO, stderr: TextIO) -> int:
    parser = build_parser()
    if not argv:
        parser.print_help(stdout)
        return int(ExitCode.USAGE)
    try:
        arguments = parser.parse_args(list(argv))
    except SystemExit as stop:
        return int(stop.code) if isinstance(stop.code, int) else int(ExitCode.USAGE)
    try:
        select_analyzers(arguments.only, arguments.skip)
    except ValueError as error:
        parser.print_usage(stderr)
        _write(stderr, f"{PROG}: error: {error}\n")
        return int(ExitCode.USAGE)
    options = AnalysisOptions(
        udp_ports=arguments.udp_ports,
        max_block_size=arguments.max_block_size,
        only=tuple(arguments.only),
        skip=tuple(arguments.skip),
    )
    try:
        result = run_analysis(arguments.file, options)
    except CaptureError as error:
        _write(stderr, f"{PROG}: error: {error}\n")
        return int(ExitCode.USAGE)
    verbosity = Verbosity.QUIET if arguments.quiet else Verbosity.VERBOSE if arguments.verbose else Verbosity.NORMAL
    report = TextReport(
        result, display_path=str(arguments.file), verbosity=verbosity, fail_on=Severity.parse(arguments.fail_on)
    )
    _write(stdout, report.render())
    return int(ExitCode.PROBLEMS if report.problems else ExitCode.OK)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command and return the process exit code. Unexpected errors map to exit code 3."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        return run(arguments, sys.stdout, sys.stderr)
    except KeyboardInterrupt:
        _write(sys.stderr, f"{PROG}: interrupted\n")
        return int(ExitCode.INTERNAL)
    except Exception as error:
        _write(
            sys.stderr,
            f"{PROG}: internal error: {type(error).__name__}: {error}\n"
            f"Please report it at https://github.com/marlander111/ptp-analyzer/issues with the command line used.\n",
        )
        return int(ExitCode.INTERNAL)


__all__ = ["PROG", "build_parser", "main", "run"]
