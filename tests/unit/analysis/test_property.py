"""Property: any structurally valid capture with hostile PTP field values is analysed and reported without error."""

import tempfile
from pathlib import Path

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from ptp_analyzer.analysis import AnalysisOptions, CheckStatus, run_analysis
from ptp_analyzer.model import Severity
from ptp_analyzer.profiles import profile_by_name
from ptp_analyzer.report import TextReport, Verbosity
from tests.builders import net, ptp
from tests.builders.capture_files import Record, pcap_bytes
from tests.builders.scenarios import T0, frame

PORTS = [
    ptp.PortIdentity.from_mac(mac, number)
    for mac in ("00:1b:19:00:00:01", "02:00:00:00:00:11", "11:22:33:44:55:66")
    for number in (1, 2)
]
SOURCES = ["00:1b:19:00:00:01", "02:00:00:00:00:11", "03:00:00:00:00:01"]
DESTINATIONS = [net.MAC_PTP_PRIMARY, net.MAC_PTP_PDELAY, "02:00:00:00:00:11", "01:00:5e:00:01:81"]
TYPES = [
    ptp.MessageType.SYNC,
    ptp.MessageType.DELAY_REQ,
    ptp.MessageType.PDELAY_REQ,
    ptp.MessageType.PDELAY_RESP,
    ptp.MessageType.FOLLOW_UP,
    ptp.MessageType.DELAY_RESP,
    ptp.MessageType.PDELAY_RESP_FOLLOW_UP,
    ptp.MessageType.ANNOUNCE,
]
MAX_TIMESTAMP = (1 << 48) * ptp.NS_PER_SECOND - 1

message = st.fixed_dictionaries(
    {
        "type": st.sampled_from(TYPES),
        "source": st.integers(0, len(PORTS) - 1),
        "requester": st.integers(0, len(PORTS) - 1),
        "sequence": st.integers(0, 0xFFFF),
        "domain": st.sampled_from([0, 24, 44]),
        "flags": st.integers(0, 0xFFFF),
        "log": st.integers(-128, 127),
        "correction": st.integers(-(1 << 63), (1 << 63) - 1),
        "timestamp": st.integers(0, MAX_TIMESTAMP),
        "clock_class": st.integers(0, 255),
        "step": st.integers(-5_000_000, 3_000_000_000),
        "mac": st.sampled_from(SOURCES),
        "destination": st.sampled_from(DESTINATIONS),
        "grandmaster": st.integers(0, 2),
        "utc_offset": st.integers(-32768, 32767),
    }
)


def body(item: dict[str, int | str]) -> bytes:
    kind = ptp.MessageType(int(item["type"]))
    requester = PORTS[int(item["requester"])]
    stamp = int(item["timestamp"])
    builders = {
        ptp.MessageType.SYNC: lambda: ptp.sync_body(stamp),
        ptp.MessageType.DELAY_REQ: lambda: ptp.delay_req_body(stamp),
        ptp.MessageType.PDELAY_REQ: lambda: ptp.pdelay_req_body(stamp),
        ptp.MessageType.PDELAY_RESP: lambda: ptp.pdelay_resp_body(stamp, requester),
        ptp.MessageType.FOLLOW_UP: lambda: ptp.follow_up_body(stamp),
        ptp.MessageType.DELAY_RESP: lambda: ptp.delay_resp_body(stamp, requester),
        ptp.MessageType.PDELAY_RESP_FOLLOW_UP: lambda: ptp.pdelay_resp_follow_up_body(stamp, requester),
        ptp.MessageType.ANNOUNCE: lambda: ptp.announce_body(
            ptp.AnnounceFields(
                bytes([int(item["grandmaster"])]) * 8,
                utc_offset=int(item["utc_offset"]),
                clock_class=int(item["clock_class"]),
            )
        ),
    }
    return builders[kind]()


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(message, max_size=60), st.sampled_from([None, "g8275.1", "gptp", "default-p2p"]))
def test_hostile_captures_never_break_the_analysis(messages: list[dict[str, int | str]], forced: str | None) -> None:
    records = []
    moment = T0
    for item in messages:
        moment = max(moment + int(item["step"]), 1)
        records.append(
            frame(
                moment,
                ptp.MessageType(int(item["type"])),
                PORTS[int(item["source"])],
                int(item["sequence"]),
                body(item),
                mac=str(item["mac"]),
                destination=str(item["destination"]),
                flags=int(item["flags"]),
                log_interval=int(item["log"]),
                domain=int(item["domain"]),
                correction_scaled=int(item["correction"]),
            )
        )
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "hostile.pcap"
        path.write_bytes(pcap_bytes([Record(record.ts_ns, record.data) for record in records]))
        profile = profile_by_name(forced) if forced is not None else None
        run = run_analysis(path, AnalysisOptions(profile=profile))
        for verbosity in Verbosity:
            assert TextReport(run, display_path="hostile.pcap", verbosity=verbosity, fail_on=Severity.ERROR).render()
    for check in run.checks:
        assert check.status in CheckStatus
        assert all(finding in run.findings for finding in check.findings)
