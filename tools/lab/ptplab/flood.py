"""Bursty L2 traffic source used to congest a tbf-shaped link (run inside a netns, root).

Usage: python3 -m ptplab.flood IFACE DST_MAC SCHEDULE_JSON
SCHEDULE_JSON is a list of [start_offset_s, duration_s, rate_mbit] bursts relative to start.
Frames use the IEEE local experimental EtherType 0x88B5 so captures can filter them out.
"""

from __future__ import annotations

import contextlib
import json
import socket
import struct
import sys
import time

ETHERTYPE_EXPERIMENTAL = 0x88B5
FRAME_BYTES = 1500


def open_raw_socket(iface: str) -> socket.socket:
    if sys.platform == "linux":
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        sock.bind((iface, 0))
        return sock
    else:
        raise OSError("raw AF_PACKET sockets require Linux")


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    iface, dst_mac, schedule_json = argv[1], argv[2], argv[3]
    schedule = [(float(a), float(b), float(c)) for a, b, c in json.loads(schedule_json)]
    sock = open_raw_socket(iface)
    src = sock.getsockname()[4]
    dst = bytes.fromhex(dst_mac.replace(":", ""))
    payload = bytes(FRAME_BYTES - 14)
    frame = dst + src + struct.pack(">H", ETHERTYPE_EXPERIMENTAL) + payload
    origin = time.monotonic()
    print("flood ready", flush=True)
    for start_s, duration_s, rate_mbit in schedule:
        interval = FRAME_BYTES * 8 / (rate_mbit * 1e6)
        burst_start = origin + start_s
        while time.monotonic() < burst_start:
            time.sleep(min(0.001, max(0.0, burst_start - time.monotonic())))
        print(f"burst {time.time_ns()} {duration_s} {rate_mbit}", flush=True)
        sent = 0
        while True:
            now = time.monotonic()
            if now >= burst_start + duration_s:
                break
            due = int((now - burst_start) / interval) + 1
            while sent < due:
                with contextlib.suppress(OSError):
                    sock.send(frame)
                sent += 1
            time.sleep(0.0002)
        print(f"burst_end {time.time_ns()} sent={sent}", flush=True)
    print("flood done", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
