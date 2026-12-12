"""``ptp-analyzer`` command (design §7.9): analysis options, profiles, output verbosity and exit codes."""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from ptp_analyzer import __version__
from ptp_analyzer.analysis.pipeline import AnalysisOptions, AnalysisRun, run_analysis
from ptp_analyzer.analysis.registry import ANALYZERS, select_analyzers
from ptp_analyzer.capture.decap import PTP_UDP_PORTS
from ptp_analyzer.capture.records import DEFAULT_MAX_BLOCK_SIZE, CaptureError
from ptp_analyzer.cli.exit_codes import ExitCode
from ptp_analyzer.diagnosis import CapturePoint, diagnose
from ptp_analyzer.episodes import find_episodes
from ptp_analyzer.model.findings import Severity
from ptp_analyzer.profiles.builtin import BUILTIN_PROFILES, Profile, profile_by_name, profile_names
from ptp_analyzer.profiles.loader import ProfileFileError, load_profile_file
from ptp_analyzer.report.document import JsonReport
from ptp_analyzer.report.layout import Verbosity
from ptp_analyzer.report.outcome import Outcome
from ptp_analyzer.report.output import DEFAULT_BASE, OutputError, ReportFiles, check_writable, safe_name, save
from ptp_analyzer.report.settings import Format, InputFile, ReportSettings, file_sha256, fingerprint
from ptp_analyzer.report.text import TextReport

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


def _formats(text: str) -> tuple[str, ...]:
    names = {part.strip().lower() for part in text.split(",") if part.strip()}
    unknown = sorted(names - set(Format.ALL))
    if not names or unknown:
        raise argparse.ArgumentTypeError(f"invalid format list {text!r} (choose from {', '.join(Format.ALL)})")
    return tuple(name for name in Format.ALL if name in names)


def _profile(text: str) -> Profile:
    try:
        return profile_by_name(text.strip().lower())
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def _epilog() -> str:
    analyzers = "\n".join(f"  {cls.name:<12}{cls.title}" for cls in ANALYZERS)
    profiles = "\n".join(f"  {profile.name:<12}{profile.title}" for profile in BUILTIN_PROFILES)
    return (
        f"analyzers:\n{analyzers}\n\n"
        f"profiles (suggested per domain unless --profile or --profile-file is given):\n{profiles}\n\n"
        "exit codes:\n"
        "  0  no findings at or above --fail-on\n"
        "  1  findings at or above --fail-on\n"
        "  2  usage error or unreadable input\n"
        "  3  internal error\n\n"
        "report files:\n"
        f"  every run writes {DEFAULT_BASE}/<capture>/<YYYYMMDD-HHMMSS>/report.txt and report.json\n"
        "  (base directory: --output); report.txt is always complete (verbose), whatever -q/-v says;\n"
        "  a repeated run with the same capture, options and version rewrites its own directory\n\n"
        "examples:\n"
        f"  {PROG} capture.pcapng\n"
        f"  {PROG} capture.pcap --only inventory -v\n"
        f"  {PROG} capture.pcap --profile g8275.1 --skip addressing\n"
        f"  {PROG} capture.pcap --profile-file operator.toml\n"
        f"  {PROG} slave.pcap --capture-point slave\n"
        f"  {PROG} mirror.pcap --udp-ports 319,320,3319 --fail-on warning\n"
        f"  {PROG} capture.pcap --format json --output /tmp/reports"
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
    profile = analysis.add_mutually_exclusive_group()
    profile.add_argument(
        "--profile",
        metavar="NAME",
        type=_profile,
        help=f"apply this built-in profile to every domain ({', '.join(profile_names())})",
    )
    profile.add_argument(
        "--profile-file",
        metavar="TOML",
        type=Path,
        help="apply a custom profile: a TOML file with 'base = \"<built-in>\"' and the fields to override",
    )
    analysis.add_argument(
        "--capture-point",
        choices=[point.value for point in CapturePoint],
        default=CapturePoint.UNKNOWN.value,
        help="where the capture was taken; decides the localisation hypotheses (default: unknown = list all, "
        "each with the capture points where it holds)",
    )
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

    output.add_argument(
        "--format",
        metavar="FORMATS",
        type=_formats,
        default=Format.ALL,
        help="report files to write: text, json or text,json (default: text,json)",
    )
    output.add_argument(
        "--output",
        metavar="DIR",
        type=Path,
        default=DEFAULT_BASE,
        help=f"base directory for report files (default: ./{DEFAULT_BASE})",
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


class _UsageError(Exception):
    """Invalid usage or unreadable input: reported on stderr with exit code 2."""


@dataclass(frozen=True, slots=True)
class _ForcedProfile:
    profile: Profile | None
    file_sha256: str | None


def _forced_profile(arguments: argparse.Namespace) -> _ForcedProfile:
    if arguments.profile_file is None:
        return _ForcedProfile(arguments.profile, None)
    try:
        return _ForcedProfile(load_profile_file(arguments.profile_file), file_sha256(arguments.profile_file))
    except (ProfileFileError, OSError) as error:
        raise _UsageError(str(error)) from error


def _settings(arguments: argparse.Namespace, profile: _ForcedProfile) -> ReportSettings:
    return ReportSettings(
        only=tuple(arguments.only),
        skip=tuple(arguments.skip),
        profile=None if arguments.profile is None else arguments.profile.name,
        profile_file=None if arguments.profile_file is None else str(arguments.profile_file),
        profile_file_sha256=profile.file_sha256,
        capture_point=arguments.capture_point,
        fail_on=arguments.fail_on,
        udp_ports=tuple(sorted(arguments.udp_ports)),
        max_block_size=arguments.max_block_size,
        formats=arguments.format,
    )


def _analyse(arguments: argparse.Namespace, profile: Profile | None) -> tuple[AnalysisRun, InputFile]:
    options = AnalysisOptions(
        udp_ports=arguments.udp_ports,
        max_block_size=arguments.max_block_size,
        only=tuple(arguments.only),
        skip=tuple(arguments.skip),
        profile=profile,
    )
    try:
        return run_analysis(arguments.file, options), InputFile.stat(arguments.file)
    except CaptureError as error:
        raise _UsageError(str(error)) from error
    except OSError as error:
        raise _UsageError(f"cannot read {arguments.file}: {error.strerror or error}") from error


def _verbosity(arguments: argparse.Namespace) -> Verbosity:
    if arguments.quiet:
        return Verbosity.QUIET
    return Verbosity.VERBOSE if arguments.verbose else Verbosity.NORMAL


def _execute(arguments: argparse.Namespace, stdout: TextIO, stderr: TextIO) -> ExitCode:
    """Analyse, print the console report, then write the report files. Raises :class:`_UsageError`."""
    profile = _forced_profile(arguments)
    base: Path = arguments.output
    try:
        check_writable(base / safe_name(arguments.file.name))
    except OutputError as error:
        raise _UsageError(str(error)) from error
    started = time.time()
    result, source = _analyse(arguments, profile.profile)
    fail_on = Severity.parse(arguments.fail_on)
    episodes = find_episodes(result)
    diagnosis = diagnose(result, episodes, CapturePoint(arguments.capture_point))
    outcome = Outcome.evaluate(result, episodes, fail_on)

    def text(verbosity: Verbosity) -> str:
        report = TextReport(
            result,
            display_path=str(arguments.file),
            verbosity=verbosity,
            fail_on=fail_on,
            episodes=episodes,
            diagnosis=diagnosis,
        )
        return report.render()

    _write(stdout, text(_verbosity(arguments)))
    settings = _settings(arguments, profile)
    key = fingerprint(source, settings)
    document = None
    if Format.JSON in settings.formats:
        document = JsonReport(
            result,
            source=source,
            settings=settings,
            fingerprint=key,
            generated_ns=time.time_ns(),
            episodes=episodes,
            diagnosis=diagnosis,
            outcome=outcome,
        ).document()
    files = ReportFiles(text(Verbosity.VERBOSE) if Format.TEXT in settings.formats else None, document)
    try:
        run_dir = save(base, source.name, key, files, started)
    except OutputError as error:
        raise _UsageError(str(error)) from error
    _write(stderr, f"Report saved to {run_dir}\n")
    return ExitCode.PROBLEMS if outcome.failed else ExitCode.OK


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
    try:
        return int(_execute(arguments, stdout, stderr))
    except _UsageError as error:
        _write(stderr, f"{PROG}: error: {error}\n")
        return int(ExitCode.USAGE)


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
