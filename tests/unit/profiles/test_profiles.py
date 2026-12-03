"""Built-in profiles and the profile suggestion with its reasons and caveats."""

import pytest

from ptp_analyzer.capture import Transport
from ptp_analyzer.profiles import (
    BUILTIN_PROFILES,
    DelayMechanism,
    DomainEvidence,
    profile_by_name,
)
from ptp_analyzer.profiles.builtin import MAC_PTP_FORWARDABLE, MAC_PTP_NON_FORWARDABLE
from ptp_analyzer.profiles.suggest import suggest_profile, suggest_profiles
from ptp_analyzer.streams import StreamBuilder
from tests.builders import ptp
from tests.unit.streams.messages import add, message

E2E = {DelayMechanism.E2E}
P2P = {DelayMechanism.P2P}


def evidence(
    domain: int,
    transports: set[Transport],
    mechanisms: set[DelayMechanism],
    *,
    sdo: int = 0,
    unicast: bool = False,
    destinations: set[bytes] | None = None,
) -> DomainEvidence:
    return DomainEvidence(domain, sdo, set(transports), set(mechanisms), unicast, destinations or set())


@pytest.mark.parametrize(
    ("item", "name"),
    [
        (evidence(24, {Transport.L2}, E2E, destinations={MAC_PTP_NON_FORWARDABLE}), "g8275.1"),
        (evidence(30, {Transport.L2}, set()), "g8275.1"),
        (evidence(44, {Transport.UDPV4}, E2E, unicast=True), "g8275.2"),
        (evidence(50, {Transport.UDPV6}, E2E, unicast=True), "g8275.2"),
        (evidence(0, {Transport.L2}, P2P, sdo=1, destinations={MAC_PTP_NON_FORWARDABLE}), "gptp"),
        (evidence(0, {Transport.UDPV4}, E2E), "default-e2e"),
        (evidence(0, {Transport.L2}, E2E), "default-e2e"),
        (evidence(4, {Transport.UDPV4, Transport.UDPV6}, E2E), "default-e2e"),
        (evidence(0, {Transport.UDPV4}, P2P), "default-p2p"),
        (evidence(0, {Transport.L2}, P2P), "default-p2p"),
    ],
)
def test_suggestion(item: DomainEvidence, name: str) -> None:
    suggestion = suggest_profile(item)
    assert suggestion is not None
    assert suggestion.profile.name == name
    assert suggestion.reasons[0].endswith("transport")
    assert (suggestion.domain, suggestion.major_sdo_id) == (item.domain, item.major_sdo_id)


def test_caveats_explain_weak_matches() -> None:
    suggestion = suggest_profile(evidence(24, {Transport.L2}, set(), destinations={bytes.fromhex("010000000001")}))
    assert suggestion is not None
    assert "no delay-measurement messages seen" in suggestion.caveats
    assert any(caveat.startswith("unexpected destination 01:00:00:00:00:01") for caveat in suggestion.caveats)
    outside = suggest_profile(evidence(200, {Transport.UDPV4}, E2E, unicast=True))
    assert outside is not None
    assert any("outside" in caveat for caveat in outside.caveats)


def test_no_profile_fits() -> None:
    assert suggest_profile(evidence(0, {Transport.L2}, E2E | P2P)) is None
    assert suggest_profile(evidence(0, {Transport.L2}, P2P, sdo=2)) is None


def test_suggest_from_streams() -> None:
    builder = StreamBuilder()
    add(builder, 1, message(ptp.MessageType.SYNC, ptp.sync_body(0)), dst_mac=MAC_PTP_FORWARDABLE)
    add(builder, 2, message(ptp.MessageType.DELAY_REQ, ptp.delay_req_body(0)), dst_mac=bytes.fromhex("001b19000002"))
    add(builder, 3, message(ptp.MessageType.SYNC, ptp.sync_body(0), domain=25), dst_mac=MAC_PTP_FORWARDABLE)
    (first, second) = suggest_profiles(builder.finish())
    assert (first.domain, first.profile.name, second.domain) == (24, "g8275.1", 25)
    assert "destination 01:1b:19:00:00:00" in first.reasons  # unicast MAC destinations are not evidence


def test_profile_lookup() -> None:
    assert [profile.name for profile in BUILTIN_PROFILES] == [
        "g8275.1",
        "g8275.2",
        "gptp",
        "default-e2e",
        "default-p2p",
    ]
    assert profile_by_name("gptp").major_sdo_id == 1
    assert profile_by_name("g8275.1").domain_in_range(43)
    assert not profile_by_name("g8275.1").domain_in_range(44)
    with pytest.raises(ValueError, match="unknown profile 'x'"):
        profile_by_name("x")
