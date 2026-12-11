"""Subjects of metric series and point events, and point events built from finding codes."""

from __future__ import annotations

from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.analysis.labels import stream_label
from ptp_analyzer.model.series import PointEvent, Subject
from ptp_analyzer.model.time import TimestampNs
from ptp_analyzer.streams.sessions import PortKey
from ptp_analyzer.streams.store import StreamKey

UNKNOWN_INTERVAL_NS = 1_000_000_000
"""Interval assumed for events of streams whose rate is unknown."""


def stream_subject(key: StreamKey) -> Subject:
    """A stream, e.g. ``Sync from 001b19.fffe.000001-1 d24``."""
    return Subject(f"{stream_label(key)} d{key.domain}", str(key), key.domain, str(key.source))


def port_subject(role: str, port: PortKey, stream_id: str | None) -> Subject:
    """A port session in a role, e.g. ``slave 001b19.fffe.000002-1 d24``."""
    return Subject(f"{role} {port.port} d{port.domain}", stream_id, port.domain, str(port.port))


CAPTURE_SUBJECT = Subject("capture", None, None, None)
"""The capture as a whole (file-level events such as silence)."""


def point_event(
    code: FindingCode,
    subject: Subject,
    time_ns: TimestampNs,
    frame_no: int,
    *,
    nominal_ns: int | None,
    value: int = 1,
    start_ns: TimestampNs | None = None,
    lasting: bool = False,
) -> PointEvent:
    """One occurrence of ``code`` with the code's severity; ``start_ns`` when it began before ``time_ns``;
    ``lasting`` for a condition that held over the whole period."""
    nominal = nominal_ns if nominal_ns is not None and nominal_ns > 0 else UNKNOWN_INTERVAL_NS
    begin = None if start_ns is None else min(start_ns, time_ns)
    return PointEvent(str(code), code.severity, subject, time_ns, frame_no, nominal, value, begin, lasting)
