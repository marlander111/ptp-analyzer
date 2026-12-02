"""Lab scenarios: topology, real linuxptp processes, timed fault injection, ground truth."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import platform
import random
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import GENERATOR_VERSION
from .configs import Profile, Ptp4lConfig, Role
from .groundtruth import Event, Expected, GroundTruth, Node, Observation, iso_ns
from .inject import add_vlan_tag, host_rx_stalls, reencapsulate_udp6, remove_frames
from .pcap import Packet, read_pcap, write_pcap
from .topology import Lab, LabError, Process, clock_identity_from_mac, run

log = logging.getLogger(__name__)

NOMINAL: dict[Profile, dict[str, float]] = {
    Profile.G8275_1: {"sync_ms": 62.5, "announce_ms": 125.0, "delay_req_ms": 62.5},
    Profile.G8275_2: {"sync_ms": 62.5, "announce_ms": 1000.0, "delay_req_ms": 62.5},
    Profile.DEFAULT_E2E: {"sync_ms": 1000.0, "announce_ms": 2000.0, "delay_req_ms": 1000.0},
    Profile.GPTP: {"sync_ms": 125.0, "announce_ms": 1000.0, "pdelay_req_ms": 1000.0},
}
DEFAULT_DOMAIN: dict[Profile, int] = {
    Profile.G8275_1: 24,
    Profile.G8275_2: 44,
    Profile.DEFAULT_E2E: 0,
    Profile.GPTP: 0,
}
FLOOD_FILTER = "not ether proto 0x88b5"
# ptp4l ≥ 4.0 reports GRAND_MASTER instead of MASTER when the local clock is the GM.
MASTER_STATES = ("MASTER", "GRAND_MASTER")
GRANDMASTER_RT_PRIORITY = 50
SLAVE_LOG_MARKERS = (
    "to SLAVE",
    "to UNCALIBRATED",
    "to MASTER",
    "to GRAND_MASTER",
    "to LISTENING",
    "to PASSIVE",
    "selected best master",
    "new foreign master",
    "timed out",
    "FAULTY",
)


@dataclass
class Host:
    name: str
    role: str
    netns: str
    ptp_interface: str
    mac: str
    domain: int | None
    ip: str | None = None
    process: Process | None = None
    config: Ptp4lConfig | None = None

    @property
    def clock_identity(self) -> str:
        return clock_identity_from_mac(self.mac)

    @property
    def port_identity(self) -> str:
        return f"{self.clock_identity}-1"


@dataclass(frozen=True)
class GmQuality:
    """Grandmaster clock quality and time properties set through pmc."""

    clock_class: int = 6
    accuracy: int = 0x21
    variance: int = 0x4E5D
    time_traceable: bool = True
    frequency_traceable: bool = True
    time_source: int = 0x20


@dataclass
class ScenarioResult:
    expected: Expected
    postprocess: Callable[[list[Packet], Run], list[Packet]] | None = None


class Run:
    """State of one scenario execution."""

    def __init__(self, lab: Lab, workdir: Path, rng: random.Random, duration_s: float) -> None:
        self.lab = lab
        self.workdir = workdir
        self.rng = rng
        self.duration_s = duration_s
        self.hosts: dict[str, Host] = {}
        self.events: list[Event] = []
        self.observations: list[Observation] = []
        self.postprocessing: list[str] = []
        self.t0_ns = 0
        self._t0_mono = 0.0
        self._capture: Process | None = None
        self._progress_stop = threading.Event()
        self._progress: threading.Thread | None = None
        self.capture_path = workdir / "raw.pcap"
        self.capture_node = ""
        self.capture_interface = ""

    # -- topology ---------------------------------------------------------------------
    def switch(self, name: str = "sw", bridges: tuple[str, ...] = ("br0",)) -> str:
        netns = self.lab.add_node(name)
        for bridge in bridges:
            self.lab.add_bridge(netns, bridge)
        return netns

    def host(
        self,
        name: str,
        role: str,
        domain: int | None,
        *,
        switch_ns: str | None = None,
        bridge: str = "br0",
        ip: str | None = None,
        vlan: int | None = None,
    ) -> Host:
        netns = self.lab.add_node(name)
        if switch_ns is not None:
            port = f"p-{name}"[:15]
            self.lab.link(netns, "eth0", switch_ns, port)
            self.lab.attach_to_bridge(switch_ns, port, bridge)
        return self._finish_host(name, role, domain, netns, ip, vlan)

    def _finish_host(
        self, name: str, role: str, domain: int | None, netns: str, ip: str | None, vlan: int | None
    ) -> Host:
        ifname = "eth0"
        if vlan is not None:
            ifname = self.lab.add_vlan(netns, "eth0", vlan)
        if ip is not None:
            self.lab.add_address(netns, ifname, f"{ip}/24")
        mac = self.lab.interface(netns, "eth0").mac
        host = Host(name=name, role=role, netns=netns, ptp_interface=ifname, mac=mac, domain=domain, ip=ip)
        self.hosts[name] = host
        return host

    def direct_pair(self, name_a: str, role_a: str, name_b: str, role_b: str, domain: int) -> tuple[Host, Host]:
        ns_a, ns_b = self.lab.add_node(name_a), self.lab.add_node(name_b)
        self.lab.link(ns_a, "eth0", ns_b, "eth0")
        return (
            self._finish_host(name_a, role_a, domain, ns_a, None, None),
            self._finish_host(name_b, role_b, domain, ns_b, None, None),
        )

    # -- ptp4l ------------------------------------------------------------------------
    def configure(
        self,
        host: Host,
        profile: Profile,
        role: Role,
        *,
        domain: int | None = None,
        priority1: int | None = None,
        priority2: int | None = None,
        unicast_master_ip: str | None = None,
    ) -> Ptp4lConfig:
        config = Ptp4lConfig(
            profile=profile,
            role=role,
            interface=host.ptp_interface,
            uds_dir=self.workdir,
            name=host.name,
            domain=domain,
            priority1=priority1,
            priority2=priority2,
            unicast_master_ip=unicast_master_ip,
        )
        host.config = config
        return config

    def start_ptp4l(self, host: Host, *, cpu: int | None = None, rt_priority: int | None = None) -> Process:
        if host.config is None:
            raise LabError(f"{host.name} has no ptp4l configuration")
        path = host.config.write(self.workdir)
        if rt_priority is None and host.role == "grandmaster":
            # A reference GM must not be delayed by the (virtualised) host scheduler.
            rt_priority = GRANDMASTER_RT_PRIORITY
        argv = ["ptp4l", "-f", str(path)]
        if cpu is not None:
            argv = ["taskset", "-c", str(cpu), *argv]
        if rt_priority is not None:
            argv = ["chrt", "-f", str(rt_priority), *argv]
        host.process = self.lab.spawn(f"ptp4l-{host.name}", host.netns, argv)
        return host.process

    def wait_port_state(self, host: Host, states: tuple[str, ...], timeout_s: float = 20.0) -> None:
        assert host.process is not None
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if any(f"to {state}" in line.text for line in host.process.snapshot() for state in states):
                return
            if host.process.popen.poll() is not None:
                raise LabError(f"{host.name} ptp4l exited: see {host.process.log_path}")
            time.sleep(0.05)
        raise LabError(f"{host.name} did not reach {states} within {timeout_s}s")

    def pmc_set_gm(self, host: Host, quality: GmQuality | None = None) -> None:
        quality = quality or GmQuality()
        assert host.config is not None
        command = (
            f"SET GRANDMASTER_SETTINGS_NP clockClass {quality.clock_class} "
            f"clockAccuracy 0x{quality.accuracy:02x} offsetScaledLogVariance 0x{quality.variance:04x} "
            f"currentUtcOffset 37 leap61 0 leap59 0 currentUtcOffsetValid 1 ptpTimescale 1 "
            f"timeTraceable {int(quality.time_traceable)} frequencyTraceable {int(quality.frequency_traceable)} "
            f"timeSource 0x{quality.time_source:02x}"
        )
        domain = host.domain if host.domain is not None else 0
        deadline = time.monotonic() + 5.0
        while not host.config.uds_path.exists():
            if time.monotonic() > deadline:
                raise LabError(f"UDS socket of {host.name} not ready")
            time.sleep(0.05)
        result = self.lab.exec(
            host.netns, ["pmc", "-u", "-b", "0", "-d", str(domain), "-s", str(host.config.uds_path), command]
        )
        if "GRANDMASTER_SETTINGS_NP" not in result.stdout:
            raise LabError(f"pmc did not acknowledge settings on {host.name}: {result.stdout}{result.stderr}")

    # -- capture and timeline ---------------------------------------------------------
    def start_capture(self, netns: str, interface: str, node_name: str, bpf: str | None = None) -> None:
        argv = [
            "tcpdump",
            "-i",
            interface,
            "-w",
            str(self.capture_path),
            "--time-stamp-precision=nano",
            "-n",
            "-U",
            "-s",
            "0",
            "-Z",
            "root",
        ]
        if bpf:
            argv.append(bpf)
        self._capture = self.lab.spawn("tcpdump", netns, ["taskset", "-c", "0", *argv])
        self._capture.wait_for("listening on", timeout_s=10)
        self.capture_node, self.capture_interface = node_name, interface
        time.sleep(0.2)
        self.t0_ns = time.time_ns()
        self._t0_mono = time.monotonic()
        log.info("  capture started on %s:%s (%.0f s)", node_name, interface, self.duration_s)
        self._progress = threading.Thread(target=self._report_progress, name="capture-progress", daemon=True)
        self._progress.start()

    def _report_progress(self, every_s: float = 10.0) -> None:
        while not self._progress_stop.wait(every_s):
            elapsed = time.monotonic() - self._t0_mono
            log.info("  capture %.0f/%.0f s", min(elapsed, self.duration_s), self.duration_s)

    def at(self, offset_s: float) -> None:
        delay = self._t0_mono + offset_s - time.monotonic()
        if delay > 0:
            time.sleep(delay)

    def stop_capture(self) -> None:
        self.at(self.duration_s)
        if self._capture is None:
            raise LabError("capture was not started")
        self._progress_stop.set()
        if self._progress is not None:
            self._progress.join(timeout=1)
        self._capture.signal(signal.SIGINT)
        log.info("  capture stopped")
        try:
            self._capture.popen.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._capture.stop()
        self._capture.stop()

    def event(
        self, kind: str, node: str, start_ns: int, end_ns: int, method: str, expected: list[str], **params: object
    ) -> Event:
        event = Event(
            id=f"e{len(self.events) + 1}",
            kind=kind,
            node=node,
            start_ns=start_ns,
            end_ns=end_ns,
            method=method,
            params=dict(params),
            expected_hypotheses=expected,
        )
        self.events.append(event)
        log.info(
            "  event %s %s on %s: +%.3f s .. +%.3f s (%s)",
            event.id,
            kind,
            node,
            (start_ns - self.t0_ns) / 1e9,
            (end_ns - self.t0_ns) / 1e9,
            method,
        )
        return event

    def collect_observations(self, host_names: list[str]) -> None:
        for name in host_names:
            process = self.hosts[name].process
            if process is None:
                continue
            for line in process.snapshot():
                if line.wall_ns >= self.t0_ns and any(marker in line.text for marker in SLAVE_LOG_MARKERS):
                    self.observations.append(Observation(line.wall_ns, name, line.text))
        self.observations.sort(key=lambda o: o.t_ns)

    def window(self, start_s: float, end_s: float) -> tuple[int, int]:
        return self.t0_ns + int(start_s * 1e9), self.t0_ns + int(end_s * 1e9)


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    profile: Profile
    transport: str
    capture_point: str
    duration_s: float
    build: Callable[[Run], ScenarioResult]
    derived_from: str | None = None
    derive: Callable[[list[Packet]], tuple[list[Packet], list[str]]] | None = None
    tags: tuple[str, ...] = field(default_factory=tuple)


# -- shared builders ------------------------------------------------------------------
def _single_switch(
    run: Run, profile: Profile, slaves: list[str], *, with_ip: bool = False, vlan: int | None = None
) -> tuple[str, Host, list[Host]]:
    domain = DEFAULT_DOMAIN[profile]
    sw = run.switch()
    gm = run.host("gm", "grandmaster", domain, switch_ns=sw, ip="10.10.0.1" if with_ip else None, vlan=vlan)
    hosts = [
        run.host(name, "slave", domain, switch_ns=sw, ip=f"10.10.0.{11 + i}" if with_ip else None, vlan=vlan)
        for i, name in enumerate(slaves)
    ]
    run.configure(gm, profile, Role.GRANDMASTER)
    for host in hosts:
        run.configure(host, profile, Role.SLAVE, unicast_master_ip=gm.ip if profile is Profile.G8275_2 else None)
    return sw, gm, hosts


def _converge(run: Run, gms: list[Host], slaves: list[Host], settle_s: float = 2.0) -> None:
    for gm in gms:
        run.wait_port_state(gm, MASTER_STATES)
        run.pmc_set_gm(gm)
    for slave in slaves:
        run.wait_port_state(slave, ("UNCALIBRATED", "SLAVE"))
    log.info("  ptp4l converged: %s", ", ".join(h.name for h in (*gms, *slaves)))
    time.sleep(settle_s)


def _two_hop(run: Run) -> tuple[str, Host, Host, Host, Host, Host]:
    """gm1 + noise_a — brA ══ uplink ══ brB — slave, gm2 (domain 25), noise_b."""
    profile = Profile.G8275_1
    sw = run.switch(bridges=("brA", "brB"))
    run.lab.link(sw, "upA", sw, "upB")
    run.lab.attach_to_bridge(sw, "upA", "brA")
    run.lab.attach_to_bridge(sw, "upB", "brB")
    gm1 = run.host("gm1", "grandmaster", 24, switch_ns=sw, bridge="brA")
    noise_a = run.host("noise_a", "traffic", None, switch_ns=sw, bridge="brA")
    slave = run.host("slave", "slave", 24, switch_ns=sw, bridge="brB")
    gm2 = run.host("gm2", "grandmaster", 25, switch_ns=sw, bridge="brB")
    noise_b = run.host("noise_b", "traffic", None, switch_ns=sw, bridge="brB")
    run.configure(gm1, profile, Role.GRANDMASTER)
    run.configure(gm2, profile, Role.GRANDMASTER, domain=25)
    run.configure(slave, profile, Role.SLAVE)
    for host in (gm1, gm2, slave):
        run.start_ptp4l(host)
    _converge(run, [gm1, gm2], [slave])
    return sw, gm1, gm2, slave, noise_a, noise_b


def _burst_schedule(rng: random.Random, start_s: float, end_s: float) -> list[tuple[float, float, float]]:
    bursts: list[tuple[float, float, float]] = []
    cursor = start_s
    while True:
        duration = round(rng.uniform(0.05, 0.25), 3)
        if cursor + duration > end_s:
            break
        bursts.append((round(cursor, 3), duration, round(rng.uniform(11.0, 15.0), 2)))
        cursor += duration + rng.uniform(0.3, 1.2)
    return bursts


def _flood(
    run: Run, source: Host, dst_mac: str, bursts: list[tuple[float, float, float]], t0_offset_s: float
) -> Process:
    relative = [(round(start - t0_offset_s, 3), dur, rate) for start, dur, rate in bursts]
    module_dir = Path(__file__).resolve().parent.parent
    argv = [
        "env",
        f"PYTHONPATH={module_dir}",
        sys.executable,
        "-m",
        "ptplab.flood",
        source.ptp_interface,
        dst_mac,
        json.dumps(relative),
    ]
    process = run.lab.spawn(f"flood-{source.name}", source.netns, argv)
    process.wait_for("flood ready", timeout_s=10)
    return process


def _burst_times(process: Process) -> list[tuple[int, int]]:
    starts = [int(line.text.split()[1]) for line in process.snapshot() if line.text.startswith("burst ")]
    ends = [int(line.text.split()[1]) for line in process.snapshot() if line.text.startswith("burst_end ")]
    return list(zip(starts, ends, strict=False))


def _congestion(run: Run, direction: str) -> ScenarioResult:
    sw, gm1, gm2, slave, noise_a, noise_b = _two_hop(run)
    rate, burst, latency = "10mbit", "10kb", "15ms"
    if direction == "forward":
        shaped, source, dst = "upA", noise_a, slave.mac
    else:
        shaped, source, dst = "upB", noise_b, gm1.mac
    run.lab.add_tbf(sw, shaped, rate, burst, latency)
    run.start_capture(slave.netns, "eth0", "slave", FLOOD_FILTER)
    bursts = _burst_schedule(run.rng, 20.0, 40.0)
    run.at(18.0)
    flood = _flood(run, source, dst, bursts, t0_offset_s=18.0)
    run.at(41.0)
    run.stop_capture()
    times = _burst_times(flood)
    if not times:
        raise LabError("flood generator produced no bursts")
    drain_ns = 50_000_000
    kind = "forward_congestion" if direction == "forward" else "reverse_congestion"
    hypothesis = "path_forward" if direction == "forward" else "path_reverse"
    run.event(
        kind,
        "uplink",
        times[0][0],
        times[-1][1] + drain_ns,
        "native_tbf",
        [hypothesis],
        shaped_interface=f"sw:{shaped}",
        tbf={"rate": rate, "burst": burst, "latency": latency},
        traffic_source=source.name,
        traffic_destination_mac=dst,
        bursts=[{"start_ns": s, "end_ns": e} for s, e in times],
        affected_master=gm1.port_identity,
        unaffected_master=gm2.port_identity,
    )
    run.collect_observations(["slave"])
    if direction == "forward":
        return ScenarioResult(
            Expected(
                hypotheses=["path_forward"],
                affected_streams=[gm1.port_identity],
                unaffected_streams=[gm2.port_identity, slave.port_identity],
                signature="L1 ok; L3 irregular reception and Δ_fwd excursions on GM1 streams only; "
                "independent GM2 stream (domain 25) unaffected; Δ_rev unaffected",
                notes="Real kernel queueing: tbf 10 Mbit/s on the uplink egress towards the slave, "
                "bursty L2 cross-traffic from noise_a. Some frames may be dropped by the tbf queue.",
            )
        )
    return ScenarioResult(
        Expected(
            hypotheses=["path_reverse"],
            acceptable=["master_overload"],
            affected_streams=[slave.port_identity],
            unaffected_streams=[gm1.port_identity, gm2.port_identity],
            signature="Δ_rev excursions and longer Delay_Resp turnaround while Δ_fwd and Sync reception stay "
            "regular; Delay_Req transmission regular",
            notes="Real kernel queueing: tbf 10 Mbit/s on the uplink egress towards GM1, bursty L2 "
            "cross-traffic from noise_b. Delay_Req may be dropped (→ missing Delay_Resp).",
        )
    )


# -- scenarios ------------------------------------------------------------------------
def build_healthy(run: Run) -> ScenarioResult:
    _, gm, slaves = _single_switch(run, Profile.G8275_1, ["slave"])
    for host in (gm, *slaves):
        run.start_ptp4l(host)
    _converge(run, [gm], slaves)
    run.start_capture(slaves[0].netns, "eth0", "slave")
    run.stop_capture()
    run.collect_observations(["slave"])
    return ScenarioResult(
        Expected(
            hypotheses=[],
            affected_streams=[],
            unaffected_streams=[gm.port_identity, slaves[0].port_identity],
            signature="no anomalies",
        )
    )


def build_slave_freeze(run: Run) -> ScenarioResult:
    _, gm, slaves = _single_switch(run, Profile.G8275_1, ["slave"])
    slave = slaves[0]
    for host in (gm, slave):
        run.start_ptp4l(host)
    _converge(run, [gm], [slave])
    run.start_capture(slave.netns, "eth0", "slave")
    run.at(20.0)
    assert slave.process is not None
    pulses: list[dict[str, int]] = []
    end_mono = run._t0_mono + 35.0
    while time.monotonic() < end_mono:
        start = time.time_ns()
        slave.process.suspend()
        time.sleep(0.12)
        slave.process.resume()
        pulses.append({"start_ns": start, "end_ns": time.time_ns()})
        time.sleep(run.rng.uniform(0.3, 0.7))
    run.stop_capture()
    run.event(
        "slave_freeze",
        "slave",
        pulses[0]["start_ns"],
        pulses[-1]["end_ns"],
        "native_sigstop",
        ["slave_ptp_app"],
        pulse_ms=120,
        pulses=pulses,
    )
    run.collect_observations(["slave"])
    return ScenarioResult(
        Expected(
            hypotheses=["slave_ptp_app"],
            affected_streams=[slave.port_identity],
            unaffected_streams=[gm.port_identity],
            signature="Delay_Req transmission gaps beyond the randomisation range (> 2·2^logMinDelayReqInterval) "
            "while Sync/Follow_Up/Announce reception stays regular",
        )
    )


def build_slave_cpu_overload(run: Run) -> ScenarioResult:
    _, gm, slaves = _single_switch(run, Profile.G8275_1, ["slave"])
    slave = slaves[0]
    run.start_ptp4l(gm, cpu=0, rt_priority=50)
    run.start_ptp4l(slave, cpu=1)
    _converge(run, [gm], [slave])
    run.start_capture(slave.netns, "eth0", "slave")
    run.at(20.0)
    stressors = 8
    # Same-weight hogs barely delay a mostly sleeping ptp4l (EEVDF wake-up preference); hogs at
    # nice -20 (still SCHED_OTHER, i.e. non-RT applications) starve it visibly.
    stress = run.lab.spawn(
        "stress-ng",
        slave.netns,
        [
            "nice",
            "-n",
            "-20",
            "stress-ng",
            "--cpu",
            str(stressors),
            "--taskset",
            "1",
            "--cpu-method",
            "matrixprod",
            "--timeout",
            "60s",
        ],
    )
    start_ns = time.time_ns()
    run.at(40.0)
    stress.stop()
    end_ns = time.time_ns()
    run.stop_capture()
    run.event(
        "cpu_overload",
        "slave",
        start_ns,
        end_ns,
        "native_stress_ng",
        ["slave_ptp_app"],
        stressors=stressors,
        stressor_policy="SCHED_OTHER nice -20",
        cpu=1,
        slave_ptp4l="SCHED_OTHER nice 0 on CPU1",
        grandmaster_ptp4l="SCHED_FIFO 50 on CPU0",
        capture="tcpdump on CPU0",
    )
    run.collect_observations(["slave"])
    return ScenarioResult(
        Expected(
            hypotheses=["slave_ptp_app"],
            acceptable=["slave_host"],
            affected_streams=[slave.port_identity],
            unaffected_streams=[gm.port_identity],
            signature="Delay_Req transmission delayed/bunched by CPU contention (ptp4l nice 0 vs 8 non-RT hogs at "
            "nice -20); receive timestamps only mildly perturbed (shared host, a few ms) — the transmit "
            "side dominates; long stalls may let the slave port time out (see observations)",
        )
    )


def build_slave_host_rx_jitter(run: Run) -> ScenarioResult:
    _, gm1, gm2, slave, _, _ = _two_hop(run)
    run.start_capture(slave.netns, "eth0", "slave")
    run.stop_capture()
    run.collect_observations(["slave"])
    window = run.window(20.0, 35.0)

    def stall(packets: list[Packet], current: Run) -> list[Packet]:
        result = host_rx_stalls(packets, slave.mac, window, current.rng)
        current.event(
            "host_rx_stall",
            "slave",
            result.stalls[0].start_ns,
            result.stalls[-1].end_ns,
            "postprocess",
            ["slave_host"],
            stalls=[{"start_ns": s.start_ns, "end_ns": s.end_ns} for s in result.stalls],
            delayed_frames=result.delayed_frames,
            max_delay_ns=result.max_delay_ns,
            model="received frames arriving during a stall are timestamped at stall end, back-to-back",
        )
        current.postprocessing.append(
            f"host_rx_stalls: {len(result.stalls)} stalls (2-15 ms) in window, "
            f"{result.delayed_frames} received frames re-timestamped; transmitted frames untouched"
        )
        return result.packets

    return ScenarioResult(
        Expected(
            hypotheses=["slave_host"],
            affected_streams=[gm1.port_identity, gm2.port_identity],
            unaffected_streams=[slave.port_identity],
            signature="L1 ok; L3 reception bunched simultaneously in independent streams (GM1 domain 24 and "
            "GM2 domain 25); Delay_Req transmission regular",
        ),
        postprocess=stall,
    )


def build_path_forward_congestion(run: Run) -> ScenarioResult:
    return _congestion(run, "forward")


def build_path_reverse(run: Run) -> ScenarioResult:
    return _congestion(run, "reverse")


def build_gm_degraded(run: Run) -> ScenarioResult:
    _, gm, slaves = _single_switch(run, Profile.G8275_1, ["slave"])
    for host in (gm, *slaves):
        run.start_ptp4l(host)
    _converge(run, [gm], slaves)
    run.start_capture(slaves[0].netns, "eth0", "slave")
    steps = [
        (20.0, GmQuality(clock_class=7), "holdover in specification"),
        (
            35.0,
            GmQuality(clock_class=140, accuracy=0xFE, variance=0xFFFF, time_traceable=False, frequency_traceable=False),
            "holdover out of specification",
        ),
        (50.0, GmQuality(clock_class=6), "locked again"),
    ]
    for offset, quality, meaning in steps:
        run.at(offset)
        before = time.time_ns()
        run.pmc_set_gm(gm, quality)
        after = time.time_ns()
        run.event(
            "clock_quality_change",
            "gm",
            before,
            after,
            "native_pmc",
            ["source"],
            meaning=meaning,
            clock_class=quality.clock_class,
            time_traceable=quality.time_traceable,
            frequency_traceable=quality.frequency_traceable,
            clock_accuracy=quality.accuracy,
            offset_scaled_log_variance=quality.variance,
        )
    run.stop_capture()
    run.collect_observations(["slave"])
    return ScenarioResult(
        Expected(
            hypotheses=["source"],
            affected_streams=[gm.port_identity],
            signature="Announce clockClass 6→7→140→6 with traceability flags dropping at 140; message timing "
            "unaffected",
        )
    )


def build_gm_change(run: Run) -> ScenarioResult:
    sw, gm, slaves = _single_switch(run, Profile.G8275_1, ["slave"])
    gm2 = run.host("gm2", "grandmaster", 24, switch_ns=sw)
    run.configure(gm2, Profile.G8275_1, Role.GRANDMASTER, priority2=100)
    for host in (gm, *slaves):
        run.start_ptp4l(host)
    _converge(run, [gm], slaves)
    run.start_capture(slaves[0].netns, "eth0", "slave")
    run.at(20.0)
    start_ns = time.time_ns()
    run.start_ptp4l(gm2)
    run.wait_port_state(gm2, MASTER_STATES, timeout_s=10)
    run.pmc_set_gm(gm2)
    run.event(
        "gm_appear",
        "gm2",
        start_ns,
        time.time_ns(),
        "native_ptp4l_start",
        ["source"],
        priority2=100,
        note="better priority2 than gm (128) → BMCA selects gm2",
    )
    run.at(40.0)
    assert gm2.process is not None
    stop_ns = time.time_ns()
    gm2.process.stop()
    run.event(
        "gm_disappear",
        "gm2",
        stop_ns,
        time.time_ns(),
        "native_ptp4l_stop",
        ["source"],
        note="slave returns to gm after announceReceiptTimeout",
    )
    run.stop_capture()
    run.collect_observations(["slave", "gm"])
    return ScenarioResult(
        Expected(
            hypotheses=["source"],
            affected_streams=[gm.port_identity, gm2.port_identity],
            signature="grandmasterIdentity change gm→gm2 at ~20 s and back at ~40 s; slave Delay_Req answered "
            "by the selected master; former GM becomes a slave while gm2 is active",
        )
    )


def build_seq_loss(run: Run) -> ScenarioResult:
    _, gm, slaves = _single_switch(run, Profile.G8275_1, ["slave"])
    for host in (gm, *slaves):
        run.start_ptp4l(host)
    _converge(run, [gm], slaves)
    run.start_capture(slaves[0].netns, "eth0", "slave")
    run.stop_capture()
    run.collect_observations(["slave"])
    outage = run.window(25.0, 25.6)
    random_window = run.window(35.0, 45.0)

    def drop(packets: list[Packet], current: Run) -> list[Packet]:
        result = remove_frames(packets, gm.mac, outage, random_window, 0.10, current.rng)
        in_outage = [r for r in result.removed if outage[0] <= r.ts_ns <= outage[1]]
        in_random = [r for r in result.removed if random_window[0] <= r.ts_ns <= random_window[1]]
        for kind, frames, window in (
            ("frame_removal_outage", in_outage, outage),
            ("frame_removal_random", in_random, random_window),
        ):
            per_type: dict[str, int] = {}
            for frame in frames:
                per_type[str(frame.message_type)] = per_type.get(str(frame.message_type), 0) + 1
            current.event(
                kind,
                "gm",
                window[0],
                window[1],
                "postprocess",
                ["path_forward", "capture_artifact"],
                removed_count=len(frames),
                removed_by_message_type=per_type,
                removed=[
                    {
                        "original_frame_no": f.original_frame_no,
                        "message_type": f.message_type,
                        "sequence_id": f.sequence_id,
                    }
                    for f in frames
                ],
            )
        current.postprocessing.append(
            f"remove_frames: all GM frames in a 600 ms outage ({len(in_outage)}) and 10% of Sync in a 10 s "
            f"window ({len(in_random)}); frame numbers refer to the raw capture"
        )
        return result.packets

    return ScenarioResult(
        Expected(
            hypotheses=["path_forward"],
            acceptable=["capture_artifact"],
            affected_streams=[gm.port_identity],
            signature="sequence gaps in GM streams only inside the windows; Sync without Follow_Up partners "
            "and orphan Follow_Up during random loss",
        ),
        postprocess=drop,
    )


def build_mirror_multi_slave(run: Run) -> ScenarioResult:
    sw, gm, slaves = _single_switch(run, Profile.G8275_1, ["slave1", "slave2", "slave3"])
    for host in (gm, *slaves):
        run.start_ptp4l(host)
    _converge(run, [gm], slaves)
    run.start_capture(sw, "br0", "sw")
    frozen = slaves[1]
    assert frozen.process is not None
    run.at(20.0)
    pulses: list[dict[str, int]] = []
    end_mono = run._t0_mono + 35.0
    while time.monotonic() < end_mono:
        start = time.time_ns()
        frozen.process.suspend()
        time.sleep(0.12)
        frozen.process.resume()
        pulses.append({"start_ns": start, "end_ns": time.time_ns()})
        time.sleep(run.rng.uniform(0.3, 0.7))
    run.stop_capture()
    run.event(
        "slave_freeze",
        "slave2",
        pulses[0]["start_ns"],
        pulses[-1]["end_ns"],
        "native_sigstop",
        ["slave_ptp_app", "slave_host"],
        pulse_ms=120,
        pulses=pulses,
    )
    run.collect_observations([s.name for s in slaves])
    return ScenarioResult(
        Expected(
            hypotheses=["slave_ptp_app"],
            acceptable=["slave_host"],
            affected_streams=[frozen.port_identity],
            unaffected_streams=[gm.port_identity, slaves[0].port_identity, slaves[2].port_identity],
            signature="capture on the bridge (mirror-like): 1 master + 3 slave sessions must be separated; only "
            "slave2 shows Delay_Req transmission gaps; at a mirror app vs host cannot be told apart",
        )
    )


def build_udp_e2e(run: Run) -> ScenarioResult:
    _, gm, slaves = _single_switch(run, Profile.DEFAULT_E2E, ["slave"], with_ip=True)
    for host in (gm, *slaves):
        run.start_ptp4l(host)
    _converge(run, [gm], slaves, settle_s=3.0)
    run.start_capture(slaves[0].netns, "eth0", "slave")
    run.stop_capture()
    run.collect_observations(["slave"])
    return ScenarioResult(
        Expected(
            hypotheses=[],
            unaffected_streams=[gm.port_identity, slaves[0].port_identity],
            signature="no anomalies; IEEE 1588 default profile over UDPv4 multicast",
        )
    )


def build_udp_g8275_2(run: Run) -> ScenarioResult:
    vlan_id, pcp = 100, 7
    native_vlan = run.lab.supports_vlan()
    _, gm, slaves = _single_switch(run, Profile.G8275_2, ["slave"], with_ip=True, vlan=vlan_id if native_vlan else None)
    run.start_capture(slaves[0].netns, "eth0", "slave")
    for host in (gm, *slaves):
        run.start_ptp4l(host)
    _converge(run, [gm], slaves, settle_s=0.0)
    run.stop_capture()
    run.collect_observations(["slave"])

    def tag(packets: list[Packet], current: Run) -> list[Packet]:
        current.postprocessing.append(
            f"add_vlan_tag: 802.1Q VID {vlan_id} PCP {pcp} inserted into every frame (kernel without 8021q); "
            "PTP/IP/UDP bytes and capture times unchanged"
        )
        return add_vlan_tag(packets, vlan_id, pcp)

    return ScenarioResult(
        postprocess=None if native_vlan else tag,
        expected=Expected(
            hypotheses=[],
            unaffected_streams=[gm.port_identity, slaves[0].port_identity],
            signature="no anomalies; G.8275.2 unicast negotiation (Signaling REQUEST/GRANT) then unicast "
            "Announce/Sync/Follow_Up/Delay_Resp over UDPv4 on VLAN 100; capture starts before ptp4l, "
            "so the first seconds contain start-up (no Sync yet)",
        ),
    )


def build_p2p_gptp(run: Run) -> ScenarioResult:
    gm, slave = run.direct_pair("gm", "grandmaster", "slave", "slave", 0)
    run.configure(gm, Profile.GPTP, Role.GRANDMASTER, priority1=246)
    run.configure(slave, Profile.GPTP, Role.SLAVE)
    for host in (gm, slave):
        run.start_ptp4l(host)
    run.wait_port_state(gm, MASTER_STATES)
    run.pmc_set_gm(gm)
    run.wait_port_state(slave, ("UNCALIBRATED", "SLAVE"))
    log.info("  ptp4l converged: gm, slave")
    time.sleep(2.0)
    run.start_capture(slave.netns, "eth0", "slave")
    run.stop_capture()
    run.collect_observations(["slave"])
    return ScenarioResult(
        Expected(
            hypotheses=[],
            unaffected_streams=[gm.port_identity, slave.port_identity],
            signature="no anomalies; gPTP (transportSpecific 1), peer delay in both directions "
            "(Pdelay_Req/Pdelay_Resp/Pdelay_Resp_Follow_Up), Follow_Up information TLV",
        )
    )


def derive_udp6(packets: list[Packet]) -> tuple[list[Packet], list[str]]:
    converted, count, dropped = reencapsulate_udp6(packets)
    return converted, [
        f"reencapsulate_udp6: {count} UDPv4 PTP frames re-encapsulated as UDPv6 (224.0.1.129→ff0e::181, "
        f"224.0.0.107→ff02::6b, unicast→fd00::/104); PTP payload byte-identical; {dropped} non-PTP frames "
        "removed. Synthetic L3: the sandbox kernel has no IPv6."
    ]


SCENARIOS: dict[str, Scenario] = {
    s.name: s
    for s in (
        Scenario(
            "healthy",
            "Healthy G.8275.1 GM ↔ slave through one bridge, capture on the slave",
            Profile.G8275_1,
            "L2",
            "slave",
            60.0,
            build_healthy,
        ),
        Scenario(
            "slave_freeze",
            "Slave ptp4l repeatedly stopped for 120 ms (SIGSTOP/SIGCONT) between 20 s and 35 s",
            Profile.G8275_1,
            "L2",
            "slave",
            60.0,
            build_slave_freeze,
        ),
        Scenario(
            "slave_cpu_overload",
            "8 non-RT CPU hogs (nice -20) share the slave ptp4l CPU between 20 s and 40 s",
            Profile.G8275_1,
            "L2",
            "slave",
            60.0,
            build_slave_cpu_overload,
        ),
        Scenario(
            "slave_host_rx_jitter",
            "Slave receive path stalls 2-15 ms (post-processed) between 20 s and 35 s; "
            "independent GM2 stream in domain 25",
            Profile.G8275_1,
            "L2",
            "slave",
            60.0,
            build_slave_host_rx_jitter,
        ),
        Scenario(
            "path_forward_congestion",
            "Bursty cross-traffic congests the GM1→slave uplink (tbf) between 20 s and 40 s",
            Profile.G8275_1,
            "L2",
            "slave",
            60.0,
            build_path_forward_congestion,
        ),
        Scenario(
            "path_reverse",
            "Bursty cross-traffic congests the slave→GM1 uplink (tbf) between 20 s and 40 s",
            Profile.G8275_1,
            "L2",
            "slave",
            60.0,
            build_path_reverse,
        ),
        Scenario(
            "gm_degraded",
            "GM clockClass 6→7 (20 s)→140 (35 s)→6 (50 s) via pmc",
            Profile.G8275_1,
            "L2",
            "slave",
            70.0,
            build_gm_degraded,
        ),
        Scenario(
            "gm_change",
            "Better GM (priority2 100) appears at 20 s and disappears at 40 s",
            Profile.G8275_1,
            "L2",
            "slave",
            60.0,
            build_gm_change,
        ),
        Scenario(
            "seq_loss",
            "GM frames removed: 600 ms outage at 25 s, 10% Sync loss 35-45 s (post-processed)",
            Profile.G8275_1,
            "L2",
            "slave",
            60.0,
            build_seq_loss,
        ),
        Scenario(
            "mirror_multi_slave",
            "1 GM + 3 slaves, capture on the bridge; slave2 frozen 20-35 s",
            Profile.G8275_1,
            "L2",
            "mirror",
            60.0,
            build_mirror_multi_slave,
        ),
        Scenario(
            "udp_e2e",
            "IEEE 1588 default profile, E2E, UDPv4 multicast",
            Profile.DEFAULT_E2E,
            "UDPv4",
            "slave",
            90.0,
            build_udp_e2e,
        ),
        Scenario(
            "udp6_e2e",
            "udp_e2e re-encapsulated as UDPv6 (derived)",
            Profile.DEFAULT_E2E,
            "UDPv6",
            "slave",
            90.0,
            build_udp_e2e,
            derived_from="udp_e2e",
            derive=derive_udp6,
        ),
        Scenario(
            "udp_g8275_2",
            "G.8275.2 unicast negotiation, UDPv4, VLAN 100",
            Profile.G8275_2,
            "UDPv4",
            "slave",
            60.0,
            build_udp_g8275_2,
        ),
        Scenario(
            "p2p_gptp", "gPTP (802.1AS), peer delay, direct link", Profile.GPTP, "L2", "slave", 60.0, build_p2p_gptp
        ),
    )
}


# -- execution ------------------------------------------------------------------------
def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def environment_info(seed: int) -> dict[str, str]:
    ptp4l_version = run(["ptp4l", "-v"], check=False)
    return {
        "tool": "tools/lab/generate.py",
        "version": GENERATOR_VERSION,
        "linuxptp": (ptp4l_version.stdout or ptp4l_version.stderr).strip(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "seed": str(seed),
        "timestamping": "software (all namespaces share CLOCK_REALTIME; slaves free_running 1)",
        "scheduling": f"grandmaster ptp4l SCHED_FIFO {GRANDMASTER_RT_PRIORITY}; slaves SCHED_OTHER unless stated",
    }


def _ground_truth(scenario: Scenario, run_state: Run, result: ScenarioResult, seed: int) -> GroundTruth:
    nodes = [
        Node(
            name=h.name,
            role=h.role,
            netns=h.netns,
            interface=h.ptp_interface,
            mac=h.mac,
            clock_identity=h.clock_identity if h.role != "traffic" else None,
            port_identity=h.port_identity if h.role != "traffic" else None,
            domain=h.domain,
            ip=h.ip,
        )
        for h in run_state.hosts.values()
    ]
    domains = sorted({h.domain for h in run_state.hosts.values() if h.domain is not None})
    return GroundTruth(
        scenario=scenario.name,
        description=scenario.description,
        profile=scenario.profile.value,
        transport=scenario.transport,
        capture_point=scenario.capture_point,
        capture_node=f"{run_state.capture_node}:{run_state.capture_interface}",
        domains=domains,
        nominal=NOMINAL[scenario.profile],
        nodes=nodes,
        events=run_state.events,
        expected=result.expected,
        observations=run_state.observations,
        postprocessing=run_state.postprocessing,
        derived_from=scenario.derived_from,
        generator=environment_info(seed),
    )


def finalize(gt: GroundTruth, packets: list[Packet], out_dir: Path) -> Path:
    pcap_path = out_dir / f"{gt.scenario}.pcap"
    count = write_pcap(pcap_path, packets)
    first = packets[0].ts_ns if packets else 0
    last = packets[-1].ts_ns if packets else 0
    gt.pcap = {
        "file": pcap_path.name,
        "sha256": _sha256(pcap_path),
        "frames": count,
        "linktype": 1,
        "timestamp_precision": "ns",
        "first_ns": first,
        "last_ns": last,
        "first_utc": iso_ns(first) if packets else None,
        "duration_s": round((last - first) / 1e9, 6),
    }
    gt.write(out_dir / f"{gt.scenario}.json")
    return pcap_path


def execute(scenario: Scenario, out_dir: Path, work_root: Path, seed: int) -> GroundTruth:
    """Run one (non-derived) scenario and write ``<name>.pcap`` + ``<name>.json``."""
    if scenario.derived_from is not None:
        raise ValueError("derived scenarios are produced by execute_derived")
    workdir = work_root / scenario.name
    workdir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(f"{seed}:{scenario.name}")
    with Lab(workdir) as lab:
        state = Run(lab, workdir, rng, scenario.duration_s)
        result = scenario.build(state)
    packets = list(read_pcap(state.capture_path).packets)
    if not packets:
        raise LabError(f"{scenario.name}: empty capture")
    log.info("  captured %d frames", len(packets))
    if result.postprocess is not None:
        packets = result.postprocess(packets, state)
        for note in state.postprocessing:
            log.info("  post-processing: %s", note)
    gt = _ground_truth(scenario, state, result, seed)
    finalize(gt, packets, out_dir)
    return gt


def execute_derived(scenario: Scenario, out_dir: Path) -> GroundTruth:
    assert scenario.derived_from is not None
    assert scenario.derive is not None
    base = GroundTruth.read(out_dir / f"{scenario.derived_from}.json")
    packets = list(read_pcap(out_dir / f"{scenario.derived_from}.pcap").packets)
    derived, notes = scenario.derive(packets)
    base.scenario = scenario.name
    base.description = scenario.description
    base.transport = scenario.transport
    base.derived_from = scenario.derived_from
    base.postprocessing = [*base.postprocessing, *notes]
    base.verification = {}
    for node in base.nodes:
        if node.ip is not None:
            v4 = ipaddress.IPv4Address(node.ip).packed
            node.ip = str(ipaddress.IPv6Address(bytes.fromhex("fd00" + "00" * 11) + v4[1:]))
    finalize(base, derived, out_dir)
    return base
