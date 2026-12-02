"""Network-namespace lab: nodes, bridges, links, qdiscs and supervised processes.

All resources are prefixed so that several labs never collide, and everything is torn
down on exit (also after errors).
"""

from __future__ import annotations

import logging
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType

log = logging.getLogger(__name__)

REQUIRED_TOOLS = ("ip", "tc", "ptp4l", "pmc", "tcpdump")


class LabError(Exception):
    """Raised when the lab cannot be built or a supervised process misbehaves."""


def run(cmd: Sequence[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    log.debug("run: %s", " ".join(cmd))
    result = subprocess.run(list(cmd), capture_output=True, text=True, check=False)
    if check and result.returncode != 0:
        raise LabError(f"command failed ({result.returncode}): {' '.join(cmd)}\n{result.stderr.strip()}")
    return result


def missing_tools(extra: Sequence[str] = ()) -> list[str]:
    return [tool for tool in (*REQUIRED_TOOLS, *extra) if shutil.which(tool) is None]


def clock_identity_from_mac(mac: str) -> str:
    """EUI-48 → EUI-64 clockIdentity as used by linuxptp (formatted like the parser)."""
    raw = mac.replace(":", "")
    eui64 = raw[:6] + "fffe" + raw[6:]
    return f"{eui64[:6]}.{eui64[6:10]}.{eui64[10:]}"


@dataclass
class LogLine:
    wall_ns: int
    text: str


@dataclass
class Process:
    name: str
    popen: subprocess.Popen[str]
    log_path: Path
    lines: list[LogLine] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)
    _reader: threading.Thread | None = None

    def start_reader(self) -> None:
        def pump() -> None:
            assert self.popen.stdout is not None
            with self.log_path.open("w", encoding="utf-8") as sink:
                for raw in self.popen.stdout:
                    line = LogLine(time.time_ns(), raw.rstrip("\n"))
                    with self._lock:
                        self.lines.append(line)
                    sink.write(f"{line.wall_ns} {line.text}\n")
                    sink.flush()

        self._reader = threading.Thread(target=pump, name=f"log-{self.name}", daemon=True)
        self._reader.start()

    def snapshot(self) -> list[LogLine]:
        with self._lock:
            return list(self.lines)

    def wait_for(self, needle: str, timeout_s: float, since: int = 0) -> LogLine:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            for line in self.snapshot()[since:]:
                if needle in line.text:
                    return line
            if self.popen.poll() is not None:
                raise LabError(f"{self.name} exited ({self.popen.returncode}) while waiting for {needle!r}")
            time.sleep(0.05)
        raise LabError(f"timeout waiting for {needle!r} in {self.name} output")

    @property
    def pid(self) -> int:
        return self.popen.pid

    def suspend(self) -> None:
        """Freeze the process (SIGSTOP); Linux only."""
        if sys.platform == "linux":
            self.signal(signal.SIGSTOP)
        else:
            raise LabError("suspending processes requires Linux")

    def resume(self) -> None:
        """Continue a frozen process (SIGCONT); Linux only."""
        if sys.platform == "linux":
            self.signal(signal.SIGCONT)
        else:
            raise LabError("resuming processes requires Linux")

    def signal(self, sig: signal.Signals) -> None:
        if self.popen.poll() is None:
            self.popen.send_signal(sig)

    def stop(self, timeout_s: float = 5.0) -> None:
        if self.popen.poll() is None:
            if sys.platform == "linux":
                self.popen.send_signal(signal.SIGCONT)
            self.popen.terminate()
            try:
                self.popen.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                self.popen.kill()
                self.popen.wait(timeout=timeout_s)
        if self._reader is not None:
            self._reader.join(timeout=timeout_s)


@dataclass(frozen=True)
class Interface:
    netns: str
    name: str
    mac: str


class Lab:
    """Context manager owning every namespace, link and process it creates."""

    def __init__(self, workdir: Path, prefix: str = "pl") -> None:
        self.workdir = workdir
        self.prefix = prefix
        self._netns: list[str] = []
        self._processes: list[Process] = []
        self._link_counter = 0
        workdir.mkdir(parents=True, exist_ok=True)

    def __enter__(self) -> Lab:
        self._cleanup_stale()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    # -- namespaces and links ---------------------------------------------------------
    def ns(self, name: str) -> str:
        return f"{self.prefix}-{name}"

    def add_node(self, name: str) -> str:
        netns = self.ns(name)
        run(["ip", "netns", "add", netns])
        self._netns.append(netns)
        run(["ip", "-n", netns, "link", "set", "lo", "up"])
        return netns

    def add_bridge(self, netns: str, bridge: str) -> None:
        run(["ip", "-n", netns, "link", "add", bridge, "type", "bridge", "stp_state", "0"])
        run(["ip", "-n", netns, "link", "set", bridge, "type", "bridge", "forward_delay", "0"])
        run(["ip", "-n", netns, "link", "set", bridge, "up"])

    def link(self, ns_a: str, if_a: str, ns_b: str, if_b: str) -> tuple[Interface, Interface]:
        self._link_counter += 1
        tmp_a, tmp_b = f"{self.prefix}a{self._link_counter}", f"{self.prefix}b{self._link_counter}"
        run(["ip", "link", "add", tmp_a, "type", "veth", "peer", "name", tmp_b])
        for tmp, netns, name in ((tmp_a, ns_a, if_a), (tmp_b, ns_b, if_b)):
            run(["ip", "link", "set", tmp, "netns", netns])
            run(["ip", "-n", netns, "link", "set", tmp, "name", name])
            run(["ip", "-n", netns, "link", "set", name, "up"])
        return self.interface(ns_a, if_a), self.interface(ns_b, if_b)

    def attach_to_bridge(self, netns: str, ifname: str, bridge: str) -> None:
        run(["ip", "-n", netns, "link", "set", ifname, "master", bridge])

    def interface(self, netns: str, ifname: str) -> Interface:
        out = run(["ip", "-n", netns, "-o", "link", "show", ifname]).stdout
        mac = out.split("link/ether", 1)[1].split()[0]
        return Interface(netns=netns, name=ifname, mac=mac)

    def supports_vlan(self) -> bool:
        """True when the kernel can create 802.1Q interfaces (8021q available)."""
        probe_a, probe_b = f"{self.prefix}vp", f"{self.prefix}vq"
        run(["ip", "link", "add", probe_a, "type", "veth", "peer", "name", probe_b])
        try:
            result = run(
                ["ip", "link", "add", "link", probe_a, "name", f"{probe_a}.1", "type", "vlan", "id", "1"], check=False
            )
            return result.returncode == 0
        finally:
            run(["ip", "link", "del", probe_a], check=False)

    def add_vlan(self, netns: str, parent: str, vlan_id: int) -> str:
        name = f"{parent}.{vlan_id}"
        run(["ip", "-n", netns, "link", "add", "link", parent, "name", name, "type", "vlan", "id", str(vlan_id)])
        run(["ip", "-n", netns, "link", "set", name, "up"])
        return name

    def add_address(self, netns: str, ifname: str, cidr: str) -> None:
        run(["ip", "-n", netns, "addr", "add", cidr, "dev", ifname])

    def add_tbf(self, netns: str, ifname: str, rate: str, burst: str, latency: str) -> None:
        run(
            [
                "ip",
                "netns",
                "exec",
                netns,
                "tc",
                "qdisc",
                "replace",
                "dev",
                ifname,
                "root",
                "tbf",
                "rate",
                rate,
                "burst",
                burst,
                "latency",
                latency,
            ]
        )

    # -- processes --------------------------------------------------------------------
    def spawn(self, name: str, netns: str, argv: Sequence[str]) -> Process:
        cmd = ["ip", "netns", "exec", netns, *argv]
        log.debug("spawn %s: %s", name, " ".join(cmd))
        popen = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        process = Process(name=name, popen=popen, log_path=self.workdir / f"{name}.log")
        process.start_reader()
        self._processes.append(process)
        return process

    def exec(self, netns: str, argv: Sequence[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
        return run(["ip", "netns", "exec", netns, *argv], check=check)

    # -- teardown ---------------------------------------------------------------------
    def close(self) -> None:
        for process in reversed(self._processes):
            try:
                process.stop()
            except Exception:
                log.exception("failed to stop %s", process.name)
        self._processes.clear()
        for netns in reversed(self._netns):
            run(["ip", "netns", "del", netns], check=False)
        self._netns.clear()

    def _cleanup_stale(self) -> None:
        out = run(["ip", "netns", "list"], check=False).stdout
        for line in out.splitlines():
            name = line.split()[0] if line.strip() else ""
            if name.startswith(f"{self.prefix}-"):
                log.warning("removing stale namespace %s", name)
                run(["ip", "netns", "del", name], check=False)
