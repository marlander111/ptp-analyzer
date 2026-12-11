"""Hand-made episodes, incidents and diagnosis contexts for rule tests (no capture needed)."""

from ptp_analyzer.diagnosis.signals import DiagnosisContext
from ptp_analyzer.episodes import Episode, Incident, Source
from ptp_analyzer.model import Severity
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.model.series import Subject

S = 1_000_000_000
INTERVAL = 62_500_000
GM1, GM2 = "aaaaaa.fffe.000001", "bbbbbb.fffe.000002"
MASTER1, MASTER2 = f"{GM1}-1", f"{GM2}-1"
SLAVE_PORT = "cccccc.fffe.000003-1"

SYNC1 = Subject(f"Sync from {MASTER1} d24", f"{MASTER1} Sync d24 L2", 24, MASTER1)
ANNOUNCE1 = Subject(f"Announce from {MASTER1} d24", f"{MASTER1} Announce d24 L2", 24, MASTER1)
SYNC2 = Subject(f"Sync from {MASTER2} d25", f"{MASTER2} Sync d25 L2", 25, MASTER2)
SLAVE = Subject(f"slave {SLAVE_PORT} d24", f"{SLAVE_PORT} Delay_Req d24 L2", 24, SLAVE_PORT)
CAPTURE = Subject("capture", None, None, None)

MESSAGE_TYPES = {
    SYNC1.stream_id or "": 0x0,
    ANNOUNCE1.stream_id or "": 0xB,
    SYNC2.stream_id or "": 0x0,
    SLAVE.stream_id or "": 0x1,
}
ORIGINS = {(24, MASTER1): GM1, (25, MASTER2): GM2}


def context(
    *, origins: dict[tuple[int, str], str] | None = None, findings: tuple[Finding, ...] = ()
) -> DiagnosisContext:
    nominal = {
        (metric, subject): INTERVAL
        for subject in (SYNC1, ANNOUNCE1, SYNC2, SLAVE)
        for metric in ("delta_fwd", "rx_timing", "dreq_gap", "delta_rev", "dresp_turnaround")
    }
    return DiagnosisContext(MESSAGE_TYPES, ORIGINS if origins is None else origins, nominal, findings)


def episode(
    metric: str,
    subject: Subject,
    anomalies: int = 2,
    *,
    start: float = 10.0,
    end: float = 12.0,
    severity: Severity | None = None,
    number: int = 1,
) -> Episode:
    source = Source.SERIES if metric.islower() else Source.EVENTS
    level = severity if severity is not None else Severity.WARNING if anomalies > 1 else Severity.INFO
    return Episode(
        number,
        source,
        metric,
        subject,
        round(start * S),
        round(end * S),
        anomalies,
        0,
        100 + number,
        round(start * S),
        (100 + number,),
        1,
        level,
    )


def incident(*episodes: Episode, number: int = 1) -> Incident:
    return Incident(number, tuple(episodes))


def finding(code: str, start: float, end: float) -> Finding:
    return Finding(code, Severity.WARNING, "capture_quality", None, (7,), round(start * S), round(end * S), code)
