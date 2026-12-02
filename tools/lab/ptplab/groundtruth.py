"""Ground-truth model written next to every generated pcap (JSON, schema_version 1)."""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from . import GROUND_TRUTH_SCHEMA_VERSION


def iso_ns(t_ns: int) -> str:
    seconds, nanos = divmod(t_ns, 1_000_000_000)
    base = dt.datetime.fromtimestamp(seconds, tz=dt.UTC).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{base}.{nanos:09d}Z"


@dataclass
class Node:
    name: str
    role: str
    netns: str
    interface: str
    mac: str
    clock_identity: str | None
    port_identity: str | None
    domain: int | None
    ip: str | None = None


@dataclass
class Event:
    id: str
    kind: str
    node: str
    start_ns: int
    end_ns: int
    method: str
    params: dict[str, Any] = field(default_factory=dict)
    expected_hypotheses: list[str] = field(default_factory=list)


@dataclass
class Observation:
    t_ns: int
    node: str
    text: str


@dataclass
class Expected:
    hypotheses: list[str]
    acceptable: list[str] = field(default_factory=list)
    affected_streams: list[str] = field(default_factory=list)
    unaffected_streams: list[str] = field(default_factory=list)
    signature: str = ""
    notes: str = ""


@dataclass
class GroundTruth:
    scenario: str
    description: str
    profile: str
    transport: str
    capture_point: str
    capture_node: str
    domains: list[int]
    nominal: dict[str, float]
    nodes: list[Node]
    events: list[Event]
    expected: Expected
    observations: list[Observation] = field(default_factory=list)
    postprocessing: list[str] = field(default_factory=list)
    derived_from: str | None = None
    generator: dict[str, str] = field(default_factory=dict)
    pcap: dict[str, Any] = field(default_factory=dict)
    verification: dict[str, Any] = field(default_factory=dict)

    def node(self, name: str) -> Node:
        for node in self.nodes:
            if node.name == name:
                return node
        raise KeyError(name)

    def to_dict(self) -> dict[str, Any]:
        first_ns = int(self.pcap.get("first_ns", 0))
        data = asdict(self)
        data = {"schema_version": GROUND_TRUTH_SCHEMA_VERSION, **data}
        for event in data["events"]:
            event["start_offset_s"] = round((event["start_ns"] - first_ns) / 1e9, 6)
            event["end_offset_s"] = round((event["end_ns"] - first_ns) / 1e9, 6)
            event["duration_s"] = round((event["end_ns"] - event["start_ns"]) / 1e9, 6)
            event["start_utc"] = iso_ns(event["start_ns"])
            event["end_utc"] = iso_ns(event["end_ns"])
        for obs in data["observations"]:
            obs["offset_s"] = round((obs["t_ns"] - first_ns) / 1e9, 6)
        return data

    def write(self, path: Path) -> None:
        path.write_text(json.dumps(self.to_dict(), indent=2, sort_keys=False) + "\n", encoding="utf-8")

    @classmethod
    def read(cls, path: Path) -> GroundTruth:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if raw.get("schema_version") != GROUND_TRUTH_SCHEMA_VERSION:
            raise ValueError(f"{path}: unsupported schema_version {raw.get('schema_version')}")
        derived = ("start_offset_s", "end_offset_s", "duration_s", "start_utc", "end_utc")
        events = [Event(**{k: v for k, v in e.items() if k not in derived}) for e in raw["events"]]
        observations = [Observation(**{k: v for k, v in o.items() if k != "offset_s"}) for o in raw["observations"]]
        return cls(
            scenario=raw["scenario"],
            description=raw["description"],
            profile=raw["profile"],
            transport=raw["transport"],
            capture_point=raw["capture_point"],
            capture_node=raw["capture_node"],
            domains=raw["domains"],
            nominal=raw["nominal"],
            nodes=[Node(**n) for n in raw["nodes"]],
            events=events,
            expected=Expected(**raw["expected"]),
            observations=observations,
            postprocessing=raw["postprocessing"],
            derived_from=raw["derived_from"],
            generator=raw["generator"],
            pcap=raw["pcap"],
            verification=raw.get("verification", {}),
        )
