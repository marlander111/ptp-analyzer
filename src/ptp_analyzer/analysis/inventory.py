"""A1 inventory: what the capture contains and what could not be analysed, with frame evidence."""

from __future__ import annotations

from collections.abc import Iterator
from typing import ClassVar

from ptp_analyzer.analysis.base import AnalysisContext, AnalyzerResult
from ptp_analyzer.analysis.codes import FindingCode
from ptp_analyzer.capture.decap import SkipReason
from ptp_analyzer.capture.records import DamageKind
from ptp_analyzer.codec.decoder import DecodeErrorReason
from ptp_analyzer.codec.enums import message_label
from ptp_analyzer.model.findings import Finding
from ptp_analyzer.streams.builder import FrameSample

_SKIP_CODES: dict[SkipReason, FindingCode] = {
    SkipReason.UNSUPPORTED_LINKTYPE: FindingCode.LINKTYPE_UNSUPPORTED,
    SkipReason.TRUNCATED: FindingCode.FRAMES_TRUNCATED,
    SkipReason.MALFORMED: FindingCode.FRAMES_MALFORMED,
    SkipReason.NO_TIMESTAMP: FindingCode.FRAMES_WITHOUT_TIMESTAMP,
    SkipReason.IP_FRAGMENT: FindingCode.IP_FRAGMENTS_SKIPPED,
}
_DECODE_CODES: dict[DecodeErrorReason, FindingCode] = {
    DecodeErrorReason.TRUNCATED: FindingCode.PTP_MESSAGE_TRUNCATED,
    DecodeErrorReason.BAD_LENGTH: FindingCode.PTP_MESSAGE_LENGTH_INVALID,
    DecodeErrorReason.UNSUPPORTED_VERSION: FindingCode.PTP_VERSION_UNSUPPORTED,
}


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


class InventoryAnalyzer:
    name: ClassVar[str] = "inventory"
    title: ClassVar[str] = "Inventory"

    def analyze(self, context: AnalysisContext) -> AnalyzerResult:
        return AnalyzerResult(tuple(self._findings(context)))

    def _finding(
        self,
        code: FindingCode,
        message: str,
        sample: FrameSample | None = None,
        stream_id: str | None = None,
        **data: object,
    ) -> Finding:
        frames = tuple(sample.frames) if sample is not None else ()
        if sample is not None:
            data.setdefault("count", sample.count)
        return Finding(code, code.severity, self.name, stream_id, frames, None, None, message, data)

    def _findings(self, context: AnalysisContext) -> Iterator[Finding]:
        accounting = context.streams.accounting
        damage = context.capture.damage
        if damage is not None:
            code = FindingCode.CAPTURE_TRUNCATED if damage.kind is DamageKind.TRUNCATED else FindingCode.CAPTURE_CORRUPT
            covered = f"frames 1-{damage.last_frame_no}" if damage.last_frame_no else "no frame"
            yield self._finding(
                code,
                f"capture file {damage.kind} at byte {damage.offset}: {damage.reason}; analysis covers {covered}",
                offset=damage.offset,
                reason=damage.reason,
                last_frame_no=damage.last_frame_no,
            )
        if accounting.ptp_messages == 0:
            yield self._finding(
                FindingCode.NO_PTP_TRAFFIC,
                f"no PTPv2 message found in {_plural(accounting.packets, 'frame')}",
                packets=accounting.packets,
            )
        for reason, sample in sorted(accounting.skipped.items()):
            skip_code = _SKIP_CODES.get(reason)
            if skip_code is not None:
                yield self._finding(skip_code, f"{_plural(sample.count, 'frame')}: {reason.description}", sample)
        for decode_reason, sample in sorted(accounting.decode_errors.items()):
            yield self._finding(
                _DECODE_CODES[decode_reason], f"{_plural(sample.count, 'frame')}: {decode_reason.description}", sample
            )
        for value, sample in sorted(accounting.reserved_types.items()):
            yield self._finding(
                FindingCode.PTP_MESSAGE_TYPE_RESERVED,
                f"{_plural(sample.count, 'message')} of {message_label(value)} type",
                sample,
                message_type=value,
            )
        if accounting.tlv_errors.count:
            yield self._finding(
                FindingCode.PTP_TLV_MALFORMED,
                f"{_plural(accounting.tlv_errors.count, 'message')} with malformed TLVs",
                accounting.tlv_errors,
            )
        for stream in context.streams.streams.values():
            if stream.invalid_timestamp_frames:
                sample = FrameSample()
                for frame_no in stream.invalid_timestamp_frames:
                    sample.add(frame_no)
                yield self._finding(
                    FindingCode.PTP_TIMESTAMP_INVALID,
                    f"{_plural(sample.count, 'message')} with an invalid timestamp (nanoseconds >= 1e9 or beyond 2262) "
                    f"in {stream.key}",
                    sample,
                    stream_id=str(stream.key),
                )
