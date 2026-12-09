"""Per-session check results (PASS/WARN/FAIL/N/A) derived from the findings of one analyzer."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ptp_analyzer.model.findings import Finding, Severity
from ptp_analyzer.streams.sessions import PortKey


class CheckStatus(StrEnum):
    PASS = "PASS"  # noqa: S105 - a check status, not a password
    WARN = "WARN"
    FAIL = "FAIL"
    NOT_APPLICABLE = "N/A"


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Outcome of one check for one port session.

    The status is the worst severity among ``findings`` (info counts as PASS), so severity stays the single
    source of truth shared with ``--fail-on``. ``not_applicable`` names why the check could not be evaluated.
    """

    check: str
    port: PortKey
    summary: str
    findings: tuple[Finding, ...] = ()
    not_applicable: str | None = None

    @property
    def status(self) -> CheckStatus:
        if self.not_applicable is not None:
            return CheckStatus.NOT_APPLICABLE
        worst = max((finding.severity for finding in self.findings), default=Severity.INFO)
        if worst >= Severity.ERROR:
            return CheckStatus.FAIL
        if worst >= Severity.WARNING:
            return CheckStatus.WARN
        return CheckStatus.PASS
