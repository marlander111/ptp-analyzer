"""``ptp-analyzer`` command: options, exit codes, input errors and the last-resort error guard."""

import importlib
import io
import runpy
import sys
from pathlib import Path

import pytest

from ptp_analyzer import __version__
from ptp_analyzer.cli import ExitCode, build_parser, main
from tests.builders import cases
from tests.builders.capture_files import Record, pcap_bytes
from tests.helpers import write

cli_module = importlib.import_module("ptp_analyzer.cli.main")  # the package re-exports main(), shadowing the module


@pytest.fixture
def healthy(tmp_path: Path) -> Path:
    case = cases.two_masters_three_slaves()
    return write(tmp_path, case.content, "healthy.pcap")


@pytest.fixture
def no_ptp(tmp_path: Path) -> Path:
    return write(tmp_path, pcap_bytes([Record(1, b"\x00" * 60)], linktype=127), "wifi.pcap")


def test_exit_codes_are_stable_api() -> None:
    assert [int(code) for code in ExitCode] == [0, 1, 2, 3]


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == ExitCode.OK
    assert capsys.readouterr().out.strip() == f"ptp-analyzer {__version__}"


def test_help_lists_analyzers_and_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == ExitCode.OK
    out = capsys.readouterr().out
    assert "usage: ptp-analyzer" in out
    assert "inventory   Inventory" in out
    assert "2  usage error or unreadable input" in out


def test_no_arguments_prints_help_and_signals_usage(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == ExitCode.USAGE
    assert "usage: ptp-analyzer" in capsys.readouterr().out


def test_analysis_of_a_healthy_capture(healthy: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(healthy)]) == ExitCode.OK
    out = capsys.readouterr().out
    assert "Domain 24: 2 masters, 3 slaves" in out
    assert out.rstrip().endswith("(exit 0)")


def test_options_after_and_before_the_file(healthy: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["-q", "--only", "inventory", str(healthy), "--fail-on", "warning"]) == ExitCode.OK
    assert capsys.readouterr().out == "Result    OK - no findings at or above 'warning' (exit 0)\n"


def test_verbose(healthy: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(healthy), "-v"]) == ExitCode.OK
    assert "seq " in capsys.readouterr().out


def test_findings_at_threshold_give_exit_one(no_ptp: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(no_ptp)]) == ExitCode.PROBLEMS
    assert "NO_PTP_TRAFFIC" in capsys.readouterr().out


def test_warning_threshold(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, cases.truncated_file().content, "t.pcap")
    assert main([str(path)]) == ExitCode.OK
    assert main([str(path), "--fail-on", "warning"]) == ExitCode.PROBLEMS
    capsys.readouterr()


def test_custom_udp_ports_and_block_size(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, cases.udp_ipv4().content, "u.pcap")
    assert main([str(path), "--udp-ports", "3319,3320", "-q"]) == ExitCode.PROBLEMS
    assert main([str(path), "--max-block-size", "1k", "-q"]) == ExitCode.OK
    assert main([str(path), "--max-block-size", "1M", "-q"]) == ExitCode.OK
    assert main([str(path), "--max-block-size", "65536", "-q"]) == ExitCode.OK
    capsys.readouterr()


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["--bogus"], "the following arguments are required: FILE"),
        (["x.pcap", "--bogus"], "unrecognized arguments: --bogus"),
        (
            ["x.pcap", "--only", "timing"],
            "unknown analyzer timing (choose from inventory, announce, addressing, sequence, intervals, two_step, "
            "delay_e2e, delay_p2p, capture_relation, correction, capture_quality)",
        ),
        (
            [
                "x.pcap",
                "--skip",
                "inventory,announce,addressing,sequence,intervals,two_step,delay_e2e,delay_p2p,"
                "capture_relation,correction,capture_quality",
            ],
            "the analyzer selection is empty",
        ),
        (["x.pcap", "--profile", "g8275.3"], "unknown profile 'g8275.3' (choose from g8275.1, g8275.2, gptp"),
        (["x.pcap", "--profile", "gptp", "--profile-file", "x.toml"], "not allowed with argument --profile"),
        (["x.pcap", "--only", ","], "expected a comma-separated list"),
        (["x.pcap", "--udp-ports", "0"], "ports must be in 1-65535"),
        (["x.pcap", "--udp-ports", "a,b"], "invalid port list 'a,b'"),
        (["x.pcap", "--max-block-size", "lots"], "invalid size 'lots'"),
        (["x.pcap", "--max-block-size", "10"], "size must be at least 64 bytes"),
        (["x.pcap", "--fail-on", "info"], "invalid choice: 'info'"),
        (["x.pcap", "-q", "-v"], "not allowed with argument"),
    ],
)
def test_usage_errors(argv: list[str], message: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(argv) == ExitCode.USAGE
    assert message in capsys.readouterr().err


@pytest.mark.parametrize(
    ("name", "content", "message"),
    [
        ("missing.pcap", None, "cannot open '{path}': no such file"),
        ("notes.txt", b"# notes\n", "'{path}' is not a pcap or pcapng file"),
        ("empty.pcap", b"", "'{path}' is empty"),
    ],
)
def test_input_errors(
    tmp_path: Path, name: str, content: bytes | None, message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / name
    if content is not None:
        path.write_bytes(content)
    assert main([str(path)]) == ExitCode.USAGE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(f"ptp-analyzer: error: {message.format(path=path)}")


def test_internal_error_is_reported_without_traceback(
    healthy: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def explode(*_args: object) -> None:
        raise ZeroDivisionError("boom")

    monkeypatch.setattr(cli_module, "run_analysis", explode)
    assert main([str(healthy)]) == ExitCode.INTERNAL
    err = capsys.readouterr().err
    assert err.startswith("ptp-analyzer: internal error: ZeroDivisionError: boom\n")
    assert "Traceback" not in err


def test_interrupt(healthy: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def interrupt(*_args: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(cli_module, "run_analysis", interrupt)
    assert main([str(healthy)]) == ExitCode.INTERNAL
    assert capsys.readouterr().err == "ptp-analyzer: interrupted\n"


def test_run_writes_to_given_streams(healthy: Path) -> None:
    out, err = io.StringIO(), io.StringIO()
    assert cli_module.run([str(healthy), "-q"], out, err) == ExitCode.OK
    assert out.getvalue().startswith("Result    OK")
    assert err.getvalue().startswith("Report saved to " + str(Path("ptp-reports", "healthy.pcap")))


def test_streams_without_reconfigure(healthy: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    assert main([str(healthy), "-q"]) == ExitCode.OK
    assert "Result" in out.getvalue()


def test_main_reads_sys_argv(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "argv", ["ptp-analyzer", "--version"])
    assert main() == ExitCode.OK


def test_parser_prog_name() -> None:
    assert build_parser().prog == "ptp-analyzer"


def test_module_entry_point(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(sys, "argv", ["python -m ptp_analyzer", "--version"])
    with pytest.raises(SystemExit) as stop:
        runpy.run_module("ptp_analyzer", run_name="__main__")
    assert stop.value.code == ExitCode.OK
    assert __version__ in capsys.readouterr().out


def test_help_lists_profiles(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == ExitCode.OK
    out = capsys.readouterr().out
    assert "--profile NAME" in out
    assert "--profile-file TOML" in out
    assert "  g8275.1     ITU-T G.8275.1 telecom profile, full timing support" in out
    assert "  delay_p2p   Peer delay exchanges" in out


def test_forced_profile(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    case = cases.udp_ipv4()
    path = write(tmp_path, case.content, "udp.pcap")
    assert main([str(path), "--profile", "G8275.1", "--fail-on", "warning", "-q"]) == ExitCode.PROBLEMS
    out = capsys.readouterr().out
    assert "WARNING PROFILE_TRANSPORT_MISMATCH" in out


def test_profile_file(tmp_path: Path, healthy: Path, capsys: pytest.CaptureFixture[str]) -> None:
    profile = tmp_path / "operator.toml"
    profile.write_text('base = "g8275.1"\nname = "operator-x"\n', encoding="utf-8")
    assert main([str(healthy), "--profile-file", str(profile)]) == ExitCode.OK
    assert "Profile   operator-x (forced for domain 24)" in capsys.readouterr().out


def test_invalid_profile_file_is_a_usage_error(
    tmp_path: Path, healthy: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    profile = tmp_path / "bad.toml"
    profile.write_text('base = "g8275.1"\ndomain_min = "24"\n', encoding="utf-8")
    assert main([str(healthy), "--profile-file", str(profile)]) == ExitCode.USAGE
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == f"ptp-analyzer: error: {profile}: domain_min: expected an integer, got string\n"


def test_help_explains_the_capture_point(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == ExitCode.OK
    out = capsys.readouterr().out
    assert "--capture-point {slave,mirror,master,unknown}" in out
    assert "slave.pcap --capture-point slave" in out


def test_capture_point_defaults_to_unknown() -> None:
    assert build_parser().parse_args(["x.pcap"]).capture_point == "unknown"


@pytest.mark.parametrize(
    ("argv", "attribute", "value"),
    [
        (["--max-block-size", "1k"], "max_block_size", 1024),
        (["--max-block-size", "2M"], "max_block_size", 2 * 1024 * 1024),
        (["--max-block-size", "64"], "max_block_size", 64),
        (["--udp-ports", "1,65535"], "udp_ports", frozenset({1, 65535})),
        (["--only", " inventory , sequence "], "only", ["inventory", "sequence"]),
        (["--fail-on", "error"], "fail_on", "error"),
        ([], "fail_on", "error"),
    ],
)
def test_parsed_values(argv: list[str], attribute: str, value: object) -> None:
    assert getattr(build_parser().parse_args(["x.pcap", *argv]), attribute) == value


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["--max-block-size", "63"], "size must be at least 64 bytes"),
        (["--udp-ports", "65536"], "ports must be in 1-65535"),
        (["--only", ","], "expected a comma-separated list of analyzer names"),
    ],
)
def test_rejected_values(argv: list[str], message: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["x.pcap", *argv]) == ExitCode.USAGE
    assert message in capsys.readouterr().err


def test_unknown_analyzer_prints_usage(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["x.pcap", "--only", "bogus"]) == ExitCode.USAGE
    err = capsys.readouterr().err
    assert err.startswith("usage: ptp-analyzer")
    assert "unknown analyzer" in err
