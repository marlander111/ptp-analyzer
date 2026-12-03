"""Finding codes: a stable public API (report JSON, ``--fail-on``, bots). Never rename a value."""

from __future__ import annotations

from enum import StrEnum

from ptp_analyzer.model.findings import Severity


class FindingCode(StrEnum):
    # -- A1 inventory -------------------------------------------------------------------
    NO_PTP_TRAFFIC = "NO_PTP_TRAFFIC"
    CAPTURE_TRUNCATED = "CAPTURE_TRUNCATED"
    CAPTURE_CORRUPT = "CAPTURE_CORRUPT"
    LINKTYPE_UNSUPPORTED = "LINKTYPE_UNSUPPORTED"
    FRAMES_TRUNCATED = "FRAMES_TRUNCATED"
    FRAMES_MALFORMED = "FRAMES_MALFORMED"
    FRAMES_WITHOUT_TIMESTAMP = "FRAMES_WITHOUT_TIMESTAMP"
    IP_FRAGMENTS_SKIPPED = "IP_FRAGMENTS_SKIPPED"
    PTP_MESSAGE_TRUNCATED = "PTP_MESSAGE_TRUNCATED"
    PTP_MESSAGE_LENGTH_INVALID = "PTP_MESSAGE_LENGTH_INVALID"
    PTP_VERSION_UNSUPPORTED = "PTP_VERSION_UNSUPPORTED"
    PTP_MESSAGE_TYPE_RESERVED = "PTP_MESSAGE_TYPE_RESERVED"
    PTP_TLV_MALFORMED = "PTP_TLV_MALFORMED"
    PTP_TIMESTAMP_INVALID = "PTP_TIMESTAMP_INVALID"

    @property
    def severity(self) -> Severity:
        return _SEVERITY[self]


_SEVERITY: dict[FindingCode, Severity] = {
    FindingCode.NO_PTP_TRAFFIC: Severity.ERROR,
    FindingCode.CAPTURE_TRUNCATED: Severity.WARNING,
    FindingCode.CAPTURE_CORRUPT: Severity.WARNING,
    FindingCode.LINKTYPE_UNSUPPORTED: Severity.WARNING,
    FindingCode.FRAMES_TRUNCATED: Severity.WARNING,
    FindingCode.FRAMES_MALFORMED: Severity.WARNING,
    FindingCode.FRAMES_WITHOUT_TIMESTAMP: Severity.WARNING,
    FindingCode.IP_FRAGMENTS_SKIPPED: Severity.INFO,
    FindingCode.PTP_MESSAGE_TRUNCATED: Severity.WARNING,
    FindingCode.PTP_MESSAGE_LENGTH_INVALID: Severity.WARNING,
    FindingCode.PTP_VERSION_UNSUPPORTED: Severity.INFO,
    FindingCode.PTP_MESSAGE_TYPE_RESERVED: Severity.WARNING,
    FindingCode.PTP_TLV_MALFORMED: Severity.WARNING,
    FindingCode.PTP_TIMESTAMP_INVALID: Severity.WARNING,
}
