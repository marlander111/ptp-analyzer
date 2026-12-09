"""Short human-readable names for streams and ports used in finding messages and summaries."""

from __future__ import annotations

from ptp_analyzer.streams.store import StreamKey, format_address


def stream_label(key: StreamKey) -> str:
    """``Sync from 001b19.fffe.000001-1`` (``… to 10.0.0.11`` for a unicast stream)."""
    text = f"{key.label} from {key.source}"
    return text if key.destination is None else f"{text} to {format_address(key.destination)}"
