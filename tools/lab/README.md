# PTP lab corpus generator

Developer tool. Produces pcaps of **real linuxptp (ptp4l) traffic** in Linux network namespaces with
controlled fault injection, plus a ground-truth JSON per pcap. The committed corpus lets CI on Linux and
Windows run integration tests without root or ptp4l.

## Requirements (generation only)

Linux, root, Python ≥ 3.12, `iproute2` (`ip`, `tc` with `tbf`), `linuxptp` (`ptp4l`, `pmc`), `tcpdump`,
`stress-ng`, `taskset`/`chrt`. Optional: `tshark` (independent cross-check in verification).

```
sudo apt install linuxptp tcpdump iproute2 stress-ng tshark
sudo python3 tools/lab/generate.py --out tests/data/lab            # all scenarios (~17 min + retries)
sudo python3 tools/lab/generate.py --out /tmp/c --scenario seq_loss
sudo python3 tools/lab/generate.py --help                          # options + list of scenarios
python3 tools/lab/verify.py tests/data/lab -v                      # any OS, no root
python3 tools/lab/verify.py tests/data/lab --scenario slave_freeze
```

Each run writes `<scenario>.pcap` (classic pcap, ns, Ethernet) and `<scenario>.json`, then verifies it,
logging progress (convergence, capture time, injected events, frames, verification result).
`--workdir DIR` keeps ptp4l configs and process logs; `--seed N` changes injected randomness;
`--attempts N` (default 3) regenerates a scenario whose verification fails, because a virtual machine
pause during capture (all frames held for tens of ms) is an undescribed disturbance that the ground truth
must not contain. Grandmaster ptp4l runs with `SCHED_FIFO 50`. Exit codes: 0 all passed, 1 some failed,
2 usage (wrong arguments, not Linux/root, missing tools).

## How it works

- One netns per node, veth links, Linux bridges as switches. Software timestamping; all namespaces share
  `CLOCK_REALTIME`, so slaves run with `free_running 1` (traffic on the wire is unchanged).
- Capture with `tcpdump --time-stamp-precision=nano` on the slave interface (or the bridge for the
  mirror scenario), started after convergence unless the scenario needs start-up traffic.
- Faults are injected natively where the kernel allows it; otherwise by deterministic post-processing:

| Scenario | Injection | Expected hypothesis |
|---|---|---|
| healthy | none (G.8275.1) | — |
| slave_freeze | native: `SIGSTOP/SIGCONT` 120 ms pulses on slave ptp4l, 20–35 s | slave_ptp_app |
| slave_cpu_overload | native: 8 × `stress-ng` at nice −20 on the slave ptp4l CPU, 20–40 s | slave_ptp_app (slave_host acceptable) |
| slave_host_rx_jitter | post-processing: receive stalls 2–15 ms, 20–35 s; independent GM2 stream (domain 25) | slave_host |
| path_forward_congestion | native: `tbf` 10 Mbit/s on the GM1→slave uplink + bursty L2 cross-traffic, 20–40 s | path_forward |
| path_reverse | native: `tbf` on the slave→GM1 uplink + bursty cross-traffic, 20–40 s | path_reverse (master_overload acceptable) |
| gm_degraded | native: `pmc SET GRANDMASTER_SETTINGS_NP` clockClass 6→7→140→6 | source |
| gm_change | native: better GM (priority2 100) started at 20 s, stopped at 40 s | source |
| seq_loss | post-processing: 600 ms GM outage + 10 % Sync loss | path_forward (capture_artifact acceptable) |
| mirror_multi_slave | native: 1 GM + 3 slaves, capture on the bridge; slave2 frozen 20–35 s | slave_ptp_app (slave_host acceptable) |
| udp_e2e | none; IEEE 1588 default profile, UDPv4 multicast | — |
| udp6_e2e | derived from udp_e2e: UDPv6 re-encapsulation, PTP payload unchanged (sandbox kernel had no IPv6) | — |
| udp_g8275_2 | none; G.8275.2 unicast negotiation, UDPv4, VLAN 100 (native, or 802.1Q tag inserted by post-processing when the kernel lacks 8021q), capture from before start | — |
| p2p_gptp | none; gPTP, peer delay, direct link | — |

`netem` was not available in the reference sandbox; congestion therefore uses real `tbf` queueing,
which is closer to switch behaviour than a delay distribution.

## Ground truth (`schema_version` 1)

`scenario`, `profile`, `transport`, `capture_point`, `capture_node`, `domains`, `nominal` intervals,
`nodes` (MAC, clockIdentity, portIdentity, domain, IP), `events` (kind, node, absolute ns + offsets from
the first packet + UTC, method, parameters such as stall/burst/pulse lists, expected hypotheses),
`expected` (hypotheses, acceptable, affected/unaffected streams, signature), `observations` (slave ptp4l
state changes with wall-clock time), `postprocessing` notes, `generator` environment, `pcap` (SHA-256,
frames, first/last ns) and `verification` results.

## Verification

`verify.py` re-reads pcap + ground truth (independent parser, no analyzer code) and checks for each
scenario: decode completeness (and `tshark` frame count), transport/domains/VLAN, Sync rate, no sequence
gaps outside event windows, and per event kind that the fault is visible inside its window while
unaffected streams stay clean (Delay_Req gaps > 2T, Sync reception irregularity, Δ_fwd/Δ_rev residuals,
Delay_Resp turnaround, Announce clockClass timeline, GM appearance/disappearance, exact sequence gaps).

## Calibration facts observed on real ptp4l (input for analyzer thresholds)

- Delay_Req intervals are randomised uniformly in (0, 2·2^logMinDelayReqInterval]: 0–125 ms at −4.
  A gap > 2T is the first trustworthy sign of a late slave transmission.
- CPU hogs at the same nice level hardly delay a mostly sleeping ptp4l; hogs at higher priority (nice −20)
  produce gaps up to ~1 s.
- Whole-host CPU load also perturbs receive timestamps slightly (a few ms) — the transmit side dominates.
- Delay_Resp / Pdelay_Resp echo the requester's sequenceId: continuity must be tracked per requesting
  port (at a mirror, one master's Delay_Resp stream interleaves the sequences of all its slaves).
- A linuxptp GM with `unicast_listen` and without `inhibit_multicast_service` sends multicast and unicast
  in parallel and numbers unicast messages per destination: unicast streams need the destination in the key.
- ptp4l ≥ 4.0 reports `GRAND_MASTER` (not `MASTER`) with G.8275.x dataset comparison.
- Software capture timestamps can be non-monotonic by < 1 µs between a transmitted and a received frame.
- Virtualised hosts pause the whole guest now and then (tens of ms, steal time): every stream bunches at
  once, which is indistinguishable from a capture-host stall. The verifier rejects such captures
  (`unplanned.sync_rx`).
- Δ_fwd/Δ_rev noise with software timestamps on veth is tens of µs; the tbf queue (10 Mbit/s, latency
  15 ms) produces Δ excursions up to ~15 ms and occasional drops.
