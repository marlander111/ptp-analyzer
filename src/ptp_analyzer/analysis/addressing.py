"""A3 addressing: source/destination addresses, the unicast flag, identity changes and profile conformance."""

from __future__ import annotations

import ipaddress
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from itertools import pairwise
from typing import ClassVar

from ptp_analyzer.analysis.base import AnalysisContext, AnalyzerResult
from ptp_analyzer.analysis.checks import CheckResult
from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.evidence import make_finding, plural
from ptp_analyzer.capture.decap import Transport
from ptp_analyzer.codec.messages import clock_identity_text
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.profiles.builtin import MAC_PTP_FORWARDABLE, MAC_PTP_NON_FORWARDABLE, Profile
from ptp_analyzer.profiles.conformance import ConflictKind, profile_conflicts
from ptp_analyzer.streams.sessions import PortActivity
from ptp_analyzer.streams.store import AddressField, Stream, format_address

SUMMARY_ADDRESSES = 3
MAC_LENGTH = 6
IPV4_LENGTH = 4
IPV6_LENGTH = 16
_PTP_MACS = frozenset({MAC_PTP_FORWARDABLE, MAC_PTP_NON_FORWARDABLE})
_IPV4_PRIMARY = bytes(ipaddress.IPv4Address("224.0.1.129").packed)
_IPV4_PDELAY = bytes(ipaddress.IPv4Address("224.0.0.107").packed)
_IPV6_PDELAY = bytes(ipaddress.IPv6Address("ff02::6b").packed)
_IPV6_PRIMARY_GROUP = 0x181
"""ff0X::181 for any scope X (IEEE 1588-2019 Annex D)."""
_CONFLICT_CODES = {
    ConflictKind.TRANSPORT: FindingCode.PROFILE_TRANSPORT_MISMATCH,
    ConflictKind.DELAY_MECHANISM: FindingCode.PROFILE_DELAY_MECHANISM_MISMATCH,
    ConflictKind.MAJOR_SDO_ID: FindingCode.PROFILE_SDO_MISMATCH,
    ConflictKind.DOMAIN: FindingCode.PROFILE_DOMAIN_OUT_OF_RANGE,
}
_EUI64_MARKER = b"\xff\xfe"


def is_multicast(address: bytes) -> bool:
    """Group address: MAC with the I/G bit of the first octet set, IPv4 224.0.0.0/4, IPv6 ff00::/8."""
    if len(address) == MAC_LENGTH:
        return bool(address[0] & 0x01)
    if len(address) == IPV4_LENGTH:
        return address[0] >> 4 == 0xE
    return address[0] == 0xFF


def _standard_ip_group(address: bytes) -> bool:
    if address in (_IPV4_PRIMARY, _IPV4_PDELAY, _IPV6_PDELAY):
        return True
    return (
        len(address) == IPV6_LENGTH
        and address[0] == 0xFF
        and address[1] & 0xF0 == 0
        and address[2:14] == bytes(12)
        and int.from_bytes(address[14:], "big") == _IPV6_PRIMARY_GROUP
    )


def _destinations(stream: Stream) -> tuple[AddressField, set[bytes]]:
    if stream.key.transport is Transport.L2:
        return AddressField.DST_MAC, stream.dst_macs
    return AddressField.DST_IP, stream.dst_ips


@dataclass(frozen=True, slots=True)
class _Issue:
    """One addressing problem of one stream, merged per port before it becomes a finding."""

    code: FindingCode
    text: str
    stream: Stream
    frames: tuple[int, ...]
    addresses: tuple[str, ...]


def _issue(code: FindingCode, text: str, stream: Stream, field: AddressField, addresses: Sequence[bytes]) -> _Issue:
    frames = tuple(sorted(stream.first_seen[(field, address)] for address in addresses))
    return _Issue(code, text, stream, frames, tuple(format_address(address) for address in addresses))


@dataclass(frozen=True, slots=True)
class _PortSpan:
    port: PortActivity
    first_ns: int
    last_ns: int
    first_frame: int
    last_frame: int


class AddressingAnalyzer:
    name: ClassVar[str] = "addressing"
    title: ClassVar[str] = "Addresses, unicast flag and profile conformance"

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        findings: list[Finding] = []
        shared: dict[tuple[int, int], list[Finding]] = {}
        for item in context.profiles:
            conflicts = list(self._conflicts(context, item.profile, item.domain, item.major_sdo_id))
            shared[(item.domain, item.major_sdo_id)] = conflicts
            findings.extend(conflicts)
        identity = self._identity_changes(context)
        checks: list[CheckResult] = []
        for port in context.topology.ports:
            profile = context.profile_for(port.key.domain, port.key.major_sdo_id)
            own = [*self._port_findings(port, profile), *identity.get(port.key.port, [])]
            findings.extend(own)
            related = (*own, *shared.get((port.key.domain, port.key.major_sdo_id), []))
            checks.append(CheckResult(self.name, port.key, _summary(port), tuple(related)))
        return AnalyzerResult(tuple(findings), tuple(checks))

    # -- profile ---------------------------------------------------------------------------
    def _conflicts(self, context: AnalysisContext, profile: Profile, domain: int, sdo: int) -> Iterator[Finding]:
        for conflict in profile_conflicts(profile, context.streams, domain, sdo):
            yield make_finding(
                _CONFLICT_CODES[conflict.kind],
                self.name,
                conflict.message if conflict.kind is ConflictKind.DOMAIN else f"domain {domain}: {conflict.message}",
                frames=conflict.frames,
                start=conflict.first_ns,
                end=conflict.last_ns,
                domain=domain,
                profile=profile.name,
            )

    # -- per port ----------------------------------------------------------------------------
    def _port_findings(self, port: PortActivity, profile: Profile | None) -> Iterator[Finding]:
        issues = [issue for stream in port.streams for issue in self._stream_issues(stream, profile)]
        yield from self._merge(port, issues)
        mismatch = self._identity_mac(port)
        if mismatch is not None:
            yield mismatch

    def _merge(self, port: PortActivity, issues: list[_Issue]) -> Iterator[Finding]:
        """One finding per port, code and set of addresses, naming every affected message type."""
        grouped: dict[tuple[FindingCode, str], list[_Issue]] = {}
        for issue in issues:
            grouped.setdefault((issue.code, issue.text), []).append(issue)
        for (code, text), items in grouped.items():
            labels = ", ".join(dict.fromkeys(item.stream.key.label for item in items))
            destinations = {item.stream.key.destination for item in items if item.stream.key.destination is not None}
            scope = f" to {_list(sorted(destinations))}" if len(destinations) == 1 else ""
            yield make_finding(
                code,
                self.name,
                f"port {port.key.port}: {labels}{scope} {text}",
                frames=sorted({frame for item in items for frame in item.frames}),
                start=min(item.stream.first_ns for item in items),
                end=max(item.stream.last_ns for item in items),
                stream_id=str(items[0].stream.key),
                addresses=sorted({address for item in items for address in item.addresses}),
                streams=len(items),
            )

    def _stream_issues(self, stream: Stream, profile: Profile | None) -> Iterator[_Issue]:
        group_sources = sorted(mac for mac in stream.src_macs if is_multicast(mac))
        if group_sources:
            yield _issue(
                FindingCode.ADDR_MULTICAST_SOURCE,
                f"sent from group MAC address {_list(group_sources)} (a source address must be individual)",
                stream,
                AddressField.SRC_MAC,
                group_sources,
            )
        if len(stream.src_macs) > 1:
            macs = sorted(stream.src_macs, key=lambda mac: stream.first_seen[(AddressField.SRC_MAC, mac)])
            yield _issue(
                FindingCode.ADDR_SOURCE_MAC_CHANGED,
                f"sent from {len(macs)} MAC addresses {_list(macs)} (replaced hardware or two senders with the "
                "same port identity)",
                stream,
                AddressField.SRC_MAC,
                macs,
            )
        if len(stream.vlan_stacks) > 1:
            stacks = sorted(stream.vlan_stacks, key=lambda stack: stream.first_seen[(AddressField.VLAN, stack)])
            yield _Issue(
                FindingCode.ADDR_VLAN_CHANGED,
                f"seen on {len(stacks)} VLAN tag stacks {', '.join(_vlan_text(stack) for stack in stacks)}",
                stream,
                tuple(stream.first_seen[(AddressField.VLAN, stack)] for stack in stacks),
                (),
            )
        yield from self._unicast_flag(stream)
        yield from self._unexpected_destinations(stream, profile)

    def _unicast_flag(self, stream: Stream) -> Iterator[_Issue]:
        destination = stream.key.destination
        if destination is not None:
            if is_multicast(destination):
                field = AddressField.DST_MAC if len(destination) == MAC_LENGTH else AddressField.DST_IP
                yield _issue(
                    FindingCode.ADDR_UNICAST_FLAG_MISMATCH,
                    "carry the unicastFlag although sent to a group address",
                    stream,
                    field,
                    [destination],
                )
            return
        field, addresses = _destinations(stream)
        individual = sorted(address for address in addresses if not is_multicast(address))
        if individual:
            yield _issue(
                FindingCode.ADDR_UNICAST_FLAG_MISMATCH,
                f"sent to individual address {_list(individual)} without the unicastFlag",
                stream,
                field,
                individual,
            )

    def _unexpected_destinations(self, stream: Stream, profile: Profile | None) -> Iterator[_Issue]:
        field, addresses = _destinations(stream)
        groups = sorted(address for address in addresses if is_multicast(address))
        if field is AddressField.DST_MAC:
            allowed = profile.l2_destinations if profile is not None and profile.l2_destinations else _PTP_MACS
            unexpected = [address for address in groups if address not in allowed]
            expected = _list(sorted(allowed))
        else:
            unexpected = [address for address in groups if not _standard_ip_group(address)]
            expected = "224.0.1.129, 224.0.0.107, ff0X::181, ff02::6b"
        if unexpected:
            scope = f"{profile.name} uses" if profile is not None and field is AddressField.DST_MAC else "PTP uses"
            yield _issue(
                FindingCode.ADDR_DESTINATION_UNEXPECTED,
                f"sent to group address {_list(unexpected)}; {scope} {expected}",
                stream,
                field,
                unexpected,
            )

    def _identity_mac(self, port: PortActivity) -> Finding | None:
        identity = port.key.port.clock_identity
        macs = {mac for stream in port.streams for mac in stream.src_macs}
        if identity[3:5] != _EUI64_MARKER or len(macs) != 1:
            return None
        mac = next(iter(macs))
        derived = identity[:3] + identity[5:]
        if derived == mac:
            return None
        first = min(port.streams, key=lambda stream: stream.frame_no[0])
        return make_finding(
            FindingCode.ADDR_CLOCK_IDENTITY_MAC_MISMATCH,
            self.name,
            f"port {port.key.port}: clockIdentity {clock_identity_text(identity)} is derived from "
            f"{format_address(derived)} but frames come from {format_address(mac)} (usual for boundary clocks)",
            frames=[first.frame_no[0]],
            start=first.first_ns,
            end=first.first_ns,
        )

    # -- identity changes across ports -------------------------------------------------------
    def _identity_changes(self, context: AnalysisContext) -> dict[object, list[Finding]]:
        """A MAC that sends first as one port identity and later as another (restart, reconfiguration)."""
        spans: dict[tuple[int, int, bytes], list[_PortSpan]] = {}
        for port in context.topology.ports:
            streams = port.streams
            span = _PortSpan(
                port,
                min(stream.first_ns for stream in streams),
                max(stream.last_ns for stream in streams),
                min(stream.frame_no[0] for stream in streams),
                max(stream.frame_no[-1] for stream in streams),
            )
            for mac in {mac for stream in streams for mac in stream.src_macs}:
                spans.setdefault((port.key.domain, port.key.major_sdo_id, mac), []).append(span)
        result: dict[object, list[Finding]] = {}
        for (_domain, _sdo, mac), items in spans.items():
            ordered = sorted(items, key=lambda span: span.first_ns)
            for before, after in pairwise(ordered):
                if after.first_ns < before.last_ns:
                    continue
                result.setdefault(after.port.key.port, []).append(
                    make_finding(
                        FindingCode.ADDR_IDENTITY_CHANGED,
                        self.name,
                        f"MAC {format_address(mac)} sent as port {before.port.key.port} until frame "
                        f"{before.last_frame}, then as {after.port.key.port} (restart or reconfiguration)",
                        frames=[before.last_frame, after.first_frame],
                        start=before.last_ns,
                        end=after.first_ns,
                        mac=format_address(mac),
                    )
                )
        return result


def _list(addresses: Sequence[bytes]) -> str:
    return ", ".join(format_address(address) for address in addresses)


def _vlan_text(stack: tuple[int, ...]) -> str:
    return "untagged" if not stack else "/".join(str(vid) for vid in stack)


def _summary(port: PortActivity) -> str:
    sources: set[bytes] = set()
    destinations: set[bytes] = set()
    vlans: set[tuple[int, ...]] = set()
    for stream in port.streams:
        if stream.key.transport is Transport.L2:
            sources |= stream.src_macs
            destinations |= stream.dst_macs
        else:
            sources |= stream.src_ips
            destinations |= stream.dst_ips
        vlans |= stream.vlan_stacks
    groups = sorted(address for address in destinations if is_multicast(address))
    individual = sorted(address for address in destinations if not is_multicast(address))
    targets = [format_address(address) for address in groups]
    if len(individual) > SUMMARY_ADDRESSES:
        targets.append(plural(len(individual), "unicast destination"))
    else:
        targets.extend(format_address(address) for address in individual)
    text = f"{_list(sorted(sources)) or 'no source address'} -> {', '.join(targets) or 'no destination'}"
    tagged = sorted(stack for stack in vlans if stack)
    if tagged:
        text += ", VLAN " + "; ".join(_vlan_text(stack) for stack in tagged)
    return text
