"""ptp4l configuration rendering for the profiles used by the lab scenarios."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path


class Profile(StrEnum):
    G8275_1 = "g8275.1"
    G8275_2 = "g8275.2"
    DEFAULT_E2E = "default-e2e"
    GPTP = "gptp"


class Role(StrEnum):
    GRANDMASTER = "grandmaster"
    SLAVE = "slave"


@dataclass(frozen=True)
class Ptp4lConfig:
    """Rendered as one ``[global]`` section plus one interface section."""

    profile: Profile
    role: Role
    interface: str
    uds_dir: Path
    name: str
    domain: int | None = None
    priority2: int | None = None
    priority1: int | None = None
    unicast_master_ip: str | None = None
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def uds_path(self) -> Path:
        return self.uds_dir / f"{self.name}.sock"

    def render(self) -> str:
        options: dict[str, str] = {
            "time_stamping": "software",
            "uds_address": str(self.uds_path),
            "uds_ro_address": str(self.uds_dir / f"{self.name}-ro.sock"),
            "use_syslog": "0",
            "verbose": "1",
            "logging_level": "6",
            "summary_interval": "4",
            "message_tag": self.name,
            "tx_timestamp_timeout": "50",
        }
        options.update(_profile_options(self.profile))
        options.update(self._role_options())
        if self.domain is not None:
            options["domainNumber"] = str(self.domain)
        if self.priority1 is not None:
            options["priority1"] = str(self.priority1)
        if self.priority2 is not None:
            options["priority2"] = str(self.priority2)
        options.update(self.extra)
        lines = ["[global]", *(f"{key} {value}" for key, value in options.items())]
        if self.unicast_master_ip is not None:
            lines += [
                "",
                "[unicast_master_table]",
                "table_id 1",
                "logQueryInterval 2",
                f"UDPv4 {self.unicast_master_ip}",
            ]
        lines += ["", f"[{self.interface}]"]
        if self.unicast_master_ip is not None:
            lines.append("unicast_master_table 1")
        return "\n".join(lines) + "\n"

    def _role_options(self) -> dict[str, str]:
        if self.role is Role.SLAVE:
            # netns share CLOCK_REALTIME: the slave must never steer it.
            options = {"free_running": "1", "clientOnly": "1"}
            if self.profile is Profile.GPTP:
                options = {"free_running": "1", "gmCapable": "0"}
            return options
        options = {
            "clockClass": "6",
            "clockAccuracy": "0x21",
            "offsetScaledLogVariance": "0x4e5d",
            "free_running": "1",
        }
        if self.profile is Profile.G8275_2:
            # Without inhibit_multicast_service a unicast_listen GM keeps multicasting too
            # (and numbers unicast messages per destination); G.8275.2 is unicast only.
            options["unicast_listen"] = "1"
            options["inhibit_multicast_service"] = "1"
        if self.profile is Profile.GPTP:
            options = {"free_running": "1", "gmCapable": "1"}
        return options

    def write(self, directory: Path) -> Path:
        path = directory / f"{self.name}.cfg"
        path.write_text(self.render(), encoding="utf-8")
        return path


def _profile_options(profile: Profile) -> dict[str, str]:
    if profile is Profile.G8275_1:
        return {
            "dataset_comparison": "G.8275.x",
            "G.8275.defaultDS.localPriority": "128",
            "G.8275.portDS.localPriority": "128",
            "maxStepsRemoved": "255",
            "logAnnounceInterval": "-3",
            "logSyncInterval": "-4",
            "logMinDelayReqInterval": "-4",
            "announceReceiptTimeout": "3",
            "twoStepFlag": "1",
            "network_transport": "L2",
            "ptp_dst_mac": "01:1B:19:00:00:00",
            "p2p_dst_mac": "01:80:C2:00:00:0E",
            "domainNumber": "24",
            "delay_mechanism": "E2E",
        }
    if profile is Profile.G8275_2:
        return {
            "dataset_comparison": "G.8275.x",
            "G.8275.defaultDS.localPriority": "128",
            "G.8275.portDS.localPriority": "128",
            "maxStepsRemoved": "255",
            "logAnnounceInterval": "0",
            "logSyncInterval": "-4",
            "logMinDelayReqInterval": "-4",
            "announceReceiptTimeout": "3",
            "twoStepFlag": "1",
            "network_transport": "UDPv4",
            "domainNumber": "44",
            "delay_mechanism": "E2E",
            "hybrid_e2e": "0",
        }
    if profile is Profile.DEFAULT_E2E:
        return {
            "logAnnounceInterval": "1",
            "logSyncInterval": "0",
            "logMinDelayReqInterval": "0",
            "announceReceiptTimeout": "3",
            "twoStepFlag": "1",
            "network_transport": "UDPv4",
            "domainNumber": "0",
            "delay_mechanism": "E2E",
        }
    return {
        "transportSpecific": "0x1",
        "priority1": "248",
        "priority2": "248",
        "logAnnounceInterval": "0",
        "logSyncInterval": "-3",
        "logMinPdelayReqInterval": "0",
        "syncReceiptTimeout": "3",
        "announceReceiptTimeout": "3",
        "neighborPropDelayThresh": "100000000",
        "min_neighbor_prop_delay": "-20000000",
        "assume_two_step": "1",
        "path_trace_enabled": "1",
        "follow_up_info": "1",
        "network_transport": "L2",
        "ptp_dst_mac": "01:80:C2:00:00:0E",
        "p2p_dst_mac": "01:80:C2:00:00:0E",
        "delay_mechanism": "P2P",
        "domainNumber": "0",
    }
