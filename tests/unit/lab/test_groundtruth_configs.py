import json
from pathlib import Path

import pytest

from ptplab.configs import Profile, Ptp4lConfig, Role
from ptplab.groundtruth import Event, Expected, GroundTruth, Node, Observation, iso_ns
from ptplab.topology import clock_identity_from_mac

FIRST = 1_796_000_000_000_000_000


def ground_truth() -> GroundTruth:
    return GroundTruth(
        scenario="demo",
        description="d",
        profile="g8275.1",
        transport="L2",
        capture_point="slave",
        capture_node="slave:eth0",
        domains=[24],
        nominal={"sync_ms": 62.5},
        nodes=[
            Node(
                "gm",
                "grandmaster",
                "pl-gm",
                "eth0",
                "00:1b:19:00:00:01",
                "001b19.fffe.000001",
                "001b19.fffe.000001-1",
                24,
            )
        ],
        events=[
            Event(
                "e1",
                "slave_freeze",
                "slave",
                FIRST + 20_000_000_000,
                FIRST + 35_500_000_000,
                "native_sigstop",
                {"pulse_ms": 120},
                ["slave_ptp_app"],
            )
        ],
        expected=Expected(hypotheses=["slave_ptp_app"], signature="s"),
        observations=[Observation(FIRST + 1_000_000_000, "slave", "port 1: to SLAVE")],
        pcap={"file": "demo.pcap", "first_ns": FIRST},
    )


def test_round_trip_and_derived_offsets(tmp_path: Path) -> None:
    path = tmp_path / "demo.json"
    ground_truth().write(path)
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["schema_version"] == 1
    event = raw["events"][0]
    assert (event["start_offset_s"], event["end_offset_s"], event["duration_s"]) == (20.0, 35.5, 15.5)
    assert event["start_utc"] == iso_ns(FIRST + 20_000_000_000)
    assert raw["observations"][0]["offset_s"] == 1.0
    assert GroundTruth.read(path) == ground_truth()


def test_unsupported_schema_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "old.json"
    path.write_text(json.dumps({"schema_version": 0}), encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported schema_version"):
        GroundTruth.read(path)


def test_node_lookup() -> None:
    assert ground_truth().node("gm").domain == 24
    with pytest.raises(KeyError):
        ground_truth().node("nobody")


def test_iso_ns() -> None:
    assert iso_ns(1) == "1970-01-01T00:00:00.000000001Z"


def test_clock_identity_from_mac() -> None:
    assert clock_identity_from_mac("8e:e2:fe:f3:74:f7") == "8ee2fe.fffe.f374f7"


def options(text: str) -> dict[str, str]:
    pairs = [line.split(" ", 1) for line in text.splitlines() if line and not line.startswith("[")]
    return dict(pairs)


def test_g8275_1_grandmaster_config(tmp_path: Path) -> None:
    config = Ptp4lConfig(Profile.G8275_1, Role.GRANDMASTER, "eth0", tmp_path, "gm")
    values = options(config.render())
    assert values["network_transport"] == "L2"
    assert values["ptp_dst_mac"] == "01:1B:19:00:00:00"
    assert (values["domainNumber"], values["logSyncInterval"], values["logAnnounceInterval"]) == ("24", "-4", "-3")
    assert values["clockClass"] == "6"
    assert values["uds_address"] == str(tmp_path / "gm.sock")
    assert config.render().rstrip().endswith("[eth0]")
    assert config.write(tmp_path).read_text(encoding="utf-8") == config.render()


def test_g8275_2_unicast_tables(tmp_path: Path) -> None:
    gm = Ptp4lConfig(Profile.G8275_2, Role.GRANDMASTER, "eth0", tmp_path, "gm").render()
    assert "unicast_listen 1" in gm
    assert "inhibit_multicast_service 1" in gm
    slave = Ptp4lConfig(Profile.G8275_2, Role.SLAVE, "eth0", tmp_path, "s", unicast_master_ip="10.0.0.1").render()
    assert "[unicast_master_table]" in slave
    assert "UDPv4 10.0.0.1" in slave
    assert slave.rstrip().endswith("unicast_master_table 1")
    assert "free_running 1" in slave
    assert "clientOnly 1" in slave


def test_gptp_and_overrides(tmp_path: Path) -> None:
    gm = options(Ptp4lConfig(Profile.GPTP, Role.GRANDMASTER, "eth0", tmp_path, "gm", priority1=246).render())
    assert (gm["delay_mechanism"], gm["transportSpecific"], gm["gmCapable"], gm["priority1"]) == (
        "P2P",
        "0x1",
        "1",
        "246",
    )
    slave = options(Ptp4lConfig(Profile.GPTP, Role.SLAVE, "eth0", tmp_path, "s", extra={"x": "y"}).render())
    assert (slave["gmCapable"], slave["x"]) == ("0", "y")
    default = options(Ptp4lConfig(Profile.DEFAULT_E2E, Role.SLAVE, "eth0", tmp_path, "s", domain=3).render())
    assert (default["network_transport"], default["domainNumber"]) == ("UDPv4", "3")
