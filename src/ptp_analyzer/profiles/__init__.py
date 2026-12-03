"""Built-in PTP profiles and profile suggestion (design §7.4)."""

from ptp_analyzer.profiles.builtin import (
    BUILTIN_PROFILES,
    DEFAULT_E2E,
    DEFAULT_P2P,
    G8275_1,
    G8275_2,
    GPTP,
    DelayMechanism,
    Profile,
    profile_by_name,
)
from ptp_analyzer.profiles.suggest import DomainEvidence, ProfileSuggestion, collect_evidence, suggest_profiles

__all__ = [
    "BUILTIN_PROFILES",
    "DEFAULT_E2E",
    "DEFAULT_P2P",
    "G8275_1",
    "G8275_2",
    "GPTP",
    "DelayMechanism",
    "DomainEvidence",
    "Profile",
    "ProfileSuggestion",
    "collect_evidence",
    "profile_by_name",
    "suggest_profiles",
]
