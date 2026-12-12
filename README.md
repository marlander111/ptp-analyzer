[![CI](https://github.com/marlander111/ptp-analyzer/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/marlander111/ptp-analyzer/actions/workflows/ci.yml?query=branch%3Amain)

# PTP Analyzer

Offline diagnostics of PTP (IEEE 1588v2) synchronisation from packet captures. You give it a pcap taken
with `tcpdump` on a slave or on a switch mirror port; it tells you whether the PTP traffic is healthy and,
when it is not, **where, when and for how long** something went wrong: at the time source, in the network,
or on the slave itself (for example a slave whose CPU is starved by non-real-time applications).

> **Status (December 2026).** The tool is being rewritten as **v2**: own PTP decoder, no runtime
> dependencies, Linux and Windows, episode detection and fault-location hypotheses. Until v2 reaches
> feature parity, the **v1 application in this repository remains the one to use** and keeps working
> exactly as before. Progress is tracked by the milestones below; CI runs on every change.

## Contents

- [Using v1 today](#using-v1-today)
- [Known limitations of v1](#known-limitations-of-v1)
- [v2: what is coming](#v2-what-is-coming)
- [Development](#development)
- [Test corpus](#test-corpus)
- [Repository layout](#repository-layout)
- [License and credits](#license-and-credits)

## Using v1 today

### What it checks

1. Number of PTP messages of each type
2. Announce field changes during the capture
3. Consistency of MAC addresses and clock identities
4. Continuity of `sequenceId` per message type
5. Message rate errors
6. Statistics of intervals and rates
7. Matching of message exchanges (Sync / Follow_Up / Delay_Req / Delay_Resp)
8. Statistics of intervals between exchanges
9. Consistency of PTP timestamps against capture time (histogram)

### Requirements and installation

Python 3 with `scapy` and `matplotlib` (last checked with Python 3.12, scapy 2.8).

```
git clone https://github.com/marlander111/ptp-analyzer.git
cd ptp-analyzer
pip install -r requirements.txt
```

### Usage

```
python PtpAnalyzer.py FILE [options]
```

Capture example: `tcpdump -i eth0 -w ptp.pcap ether proto 0x88F7`

| Option | Effect |
|---|---|
| `-v`, `--verbose` | More detail: every warning and every offending frame |
| `-l`, `--no-logs` | Do not write the report file |
| `-p`, `--no-prints` | Do not print the report to the console |
| `-t`, `--no-plots` | Do not create the timing histogram (PNG) |
| `--full` | All analyses (default) |
| `--announce`, `--ports`, `--sequenceId`, `--timing`, `--match` | Run only the selected analyses (they add up) |
| `-h`, `--help` | Help |

`FILE` must be the first argument. Reports are written to `reports/<capture name>.log` (and `.png`) inside
the application directory; **existing reports are overwritten**. The path is printed at the end of the run.

### Example output

From `python PtpAnalyzer.py example/ptp_example.pcap -t` (excerpt):

```
[INF] PTP Filtered Messages:
	Announce: 0,
	Sync: 48,
	Follow-up: 48,
	Delay Request: 6,
	Delay Response: 6,
	Delay Response Follow-up:6
	PTP Messages Total: 114
[INF] PTP Clock ID and MAC addresses: [OK]
[INF] Sync msg sequenceId: [OK]
[INF] Follow-up msg sequenceId: [OK]
[INF] Detected Rate: 8 messages per second of Sync
```

Full reports for the example capture are in [`example/`](example/).

## Known limitations of v1

These were confirmed by an audit and are the reason for the rewrite. Keep them in mind when reading v1
reports:

- **PTP over Ethernet (L2) only.** PTP over UDP (IPv4/IPv6) is not decoded; Linux cooked captures
  (`tcpdump -i any`) are not supported.
- **One master and one slave per capture.** Captures from mirror ports with several masters or slaves
  produce false inconsistencies.
- **Frames without Ethernet padding are skipped silently**, which includes VLAN-tagged frames and frames
  captured on the sending host.
- **Intervals of one second or longer** (for example Announce in the IEEE 1588 default profile) break the
  timing analysis, and some Announce values (`timeSource` 0x40, `clockAccuracy` 0x22) crash it.
- Peer-delay messages (Pdelay) are reported as Delay_Req / Delay_Resp, and exchanges are matched by
  arrival order instead of `sequenceId`.
- The exit code is always 0, also on errors.

## v2: what is coming

v2 keeps the v1 checks, makes them correct, and adds what diagnosis in multi-node telecom networks needs:

- **Protocol coverage:** PTPv2 and v2.1 over Ethernet, VLAN/QinQ, UDP over IPv4/IPv6; pcap and pcapng
  (format detected from content, not the file extension); profiles G.8275.1, G.8275.2, IEEE 1588 default
  (E2E/P2P) and gPTP.
- **Many streams:** every master and slave port, domain and transport is analysed separately, so
  mirror-port captures work.
- **Three levels of analysis:** PTP timestamps (health of the time source), relations between messages
  (sequence, two-step, delay exchanges, slave transmit rate), and PTP time against capture time (queuing
  in the network or an overloaded host).
- **Episodes instead of averages:** a problem lasting 1 % of the capture is reported as an episode with
  start, end, duration and frame numbers, ready to be correlated with external logs.
- **Fault-location hypotheses** with evidence: source, forward path, reverse path, overloaded master,
  slave PTP application, slave host, capture artefact. The `--capture-point slave|mirror|master` option
  tells the tool where the capture was taken.
- **Reports** as text and versioned JSON, meaningful exit codes, no third-party packages at runtime.

| Increment | Scope | State |
|---|---|---|
| P1 | Package skeleton, CI, test corpus, test builders | done |
| P2 | pcap/pcapng reader, PTP decoder, message inventory | done |
| P3 | Protocol checks (Announce, addressing, sequence, intervals, exchanges), profiles | done |
| P4a | Capture-time analysis (A9–A11), episodes and incidents | done |
| P4b | Fault-location hypotheses, `--capture-point` | done |
| P5a | Report files: text log and versioned JSON, `--format`, `--output` | done |
| P5b | Full command line: `-vv`, `--domain`, v1 options | next |
| P6 | Release 2.0.0, removal of v1 | planned |

### Trying v2

The v2 command reads pcap and pcapng (Ethernet, Linux cooked v1/v2, VLAN/QinQ, PTP over L2 and UDP over
IPv4/IPv6) and prints what the capture contains: every master, slave and peer-delay port per domain, the
grandmaster, message counts and rates, the assumed profile with its reasons, and every frame that could not
be analysed together with the reason.

It then checks every port session and shows one line per check with PASS, WARN, FAIL or N/A and the numbers
behind it; sessions where every check passes are folded into one line:

| Check | What it looks at |
|---|---|
| `announce` | Grandmaster changes per domain, clockClass meaning in the profile (holdover, degraded), traceability, UTC offset and leap seconds, priorities |
| `addressing` | Group/individual source and destination addresses, unicastFlag, VLAN, identity changes, conformance with the profile |
| `sequence` | sequenceId gaps, duplicates, reordering and restarts per stream |
| `intervals` | Announce and Sync intervals from the sender's timestamps and from capture times, outages, declared rates |
| `two_step` | Sync and Follow_Up pairing |
| `delay_e2e` | Delay_Req / Delay_Resp: missing or late answers, slave transmission pauses and rate |
| `delay_p2p` | Pdelay exchanges: missing answers, several responders, turnaround |
| `capture_relation` | Forward and reverse delay against the capture clock: variation, persistent steps (route change or capture-clock step), how the capture clock relates to PTP time |
| `correction` | correctionField: transparent clocks on the path, implausible values, level changes |

The **Quality** line of the header judges the capture itself (`capture_quality`): timestamp resolution,
timestamps out of order, periods without any PTP frame, drops reported by the capture tool.

The **Incidents** section answers *when and for how long*: every series of timing values (Sync and Announce
intervals, forward and reverse delay variation, Follow_Up delay, Delay_Req gaps, response times,
correctionField) is compared with the capture's own norm (median and MAD), and every occurrence behind a
protocol finding (sequence gap, missing response, grandmaster in holdover, ...) is placed on the time line.
Deviations close in time form episodes, episodes close in time form incidents with start, end, duration,
the streams involved and the worst value with its frame. A single deviating message is a short spike
(info); two or more, or one that coincides with a protocol problem, make a warning. Incidents are listed
before the inventory; spikes are only counted there and shown with `-v`.

The **Hypotheses** section answers *where*: every incident at warning or above is matched against
declarative rules and gets ranked hypotheses (`source`, `path_forward`, `path_reverse`, `master_overload`,
`slave_ptp_app`, `slave_host`, `capture_artifact`), each `strong`, `moderate` or `weak`, with the episodes and
frames behind it. What a signature means depends on where the capture was taken: irregular Sync reception in
two independent grandmasters at once points at the slave host when captured on the slave, but at a shared
network segment on a mirror port. Tell the tool with `--capture-point slave|mirror|master`; without it every
hypothesis is listed with the capture points where it holds. Side effects (a late Delay_Resp behind a
congested forward path, slaves pausing while the grandmaster changes) are recognised and kept weak.
Hypotheses do not change the exit code. Rules and signals: [`docs/findings.md`](docs/findings.md#hypotheses-diagnosis).

```
pip install -e .
ptp-analyzer capture.pcapng                        # hypotheses, incidents, inventory, checks, findings
ptp-analyzer slave.pcap --capture-point slave      # hypotheses for a capture taken on the slave
ptp-analyzer capture.pcap -v                       # everything expanded, info findings, all evidence frames
ptp-analyzer capture.pcap -q                       # failing checks, warnings, errors and the result only
ptp-analyzer capture.pcap --only sequence,two_step # selected checks
ptp-analyzer capture.pcap --profile g8275.1        # judge every domain against this profile
ptp-analyzer capture.pcap --profile-file op.toml   # a built-in profile with your own values
ptp-analyzer capture.pcap --format json            # write report.json only (default: text,json)
ptp-analyzer capture.pcap --output /srv/reports    # report files under another base directory
ptp-analyzer --help
```

**Report files.** Every run also writes its report to disk, whatever the console shows:

```
ptp-reports/<capture>/<YYYYMMDD-HHMMSS>/report.txt    always complete (the -v report), a log to keep
                                        report.json   the full model, versioned schema
```

The base directory is `./ptp-reports` or `--output DIR`; `--format text`, `json` or `text,json` selects the
files. Each run gets its own directory named after its start time (local time). A repeated run with the
same capture (name, size, modification time), the same options and the same tool version rewrites its own
directory instead of creating another; console verbosity does not count. Nothing is ever deleted or
overwritten across different runs. The line `Report saved to <directory>` goes to stderr, so stdout stays
the report itself. The JSON layout and its schema are described in [`docs/report-json.md`](docs/report-json.md).

Without `--profile` the profile is suggested per domain from the traffic (address, domain, transport, delay
mechanism). A forced profile is applied even where the traffic contradicts it, and every contradiction is
reported, so a misconfigured device can still be diagnosed. A custom profile file names a built-in `base`
and overrides any field:

```toml
base = "g8275.1"
name = "operator-x"
receipt_timeout = 4

[clock_classes]
holdover = [7, 135, 140]
degraded = [150, 160, 165, 248]

[rates.sync]
min = -5
max = -4

[episodes]
merge_intervals = 32      # anomalies closer than 32 intervals form one episode

[episodes.delta_fwd]
floor_us = 300            # forward delay deviations from 300 µs count (default 1 ms)
```

Exit codes: 0 no findings or incidents at or above `--fail-on` (default `error`; incidents are at most
warnings), 1 findings or incidents, 2 usage error or unreadable
input (including an invalid profile file) or report files that cannot be written (checked before the
analysis starts), 3 internal error. A damaged capture is analysed up to the damage
and reported. Finding codes, their severity and the check statuses are listed in
[`docs/findings.md`](docs/findings.md).

## Development

Requirements: Python 3.12 or newer. v2 has no runtime dependencies; development tools come with the
`dev` extra.

```
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pre-commit install                   # optional: run the checks before every commit
```

Checks (the same as in CI):

```
ruff check .
ruff format --check .
mypy
pytest --cov
```

- `mypy` runs in `--strict` mode; coverage of `ptp_analyzer` must stay at or above 90 %, at or above
  95 % (branches) for `capture/` and `codec/`, and at or above 98 % for `report/`.
- Text report snapshots live in `tests/data/snapshots`; after an intended change of the layout regenerate
  them with `PTP_UPDATE_SNAPSHOTS=1 pytest tests/integration/test_report_snapshots.py` and review the diff.
- `python -m tests.benchmark` measures throughput and memory against the targets (informational job in CI).
- Tests are split into `tests/unit`, `tests/integration` and `tests/e2e`. Tests that compare against
  `tshark` run only where it is installed.
- CI runs on Ubuntu and Windows with Python 3.15 for every push to `main` and every pull request.
- Changes go to `main` through pull requests.

## Test corpus

v2 is tested against captures of real PTP traffic, not only against synthetic data:

- `tests/data/lab/`: 14 scenarios recorded from **linuxptp (ptp4l)** in Linux network namespaces, each
  with a ground-truth JSON describing injected faults and their time windows: healthy G.8275.1, frozen or
  CPU-starved slave, slave receive stalls, forward and reverse path congestion, grandmaster degradation
  and change, sequence loss, mirror port with three slaves, UDP over IPv4/IPv6, G.8275.2 unicast, gPTP.
- `tests/data/lab-validation/`: a second recording of `healthy` and the nine fault scenarios with another
  generator seed (20261211). It is never used to tune episode thresholds; the tests check that episodes
  found on it match its ground truth as well as on the main corpus.
- `tests/data/public/`: reference captures from the tcpdump test suite (with expected decodes) and the v1
  example; sources, licences and checksums in [`SOURCES.md`](tests/data/public/SOURCES.md).
- `tests/builders/`: a test-only encoder and capture writer producing edge cases (VLAN stacks, IPv6
  extension headers, Linux cooked captures, pcapng with several interfaces, truncated files, reserved
  values).

The corpus can be regenerated and verified with the tools in [`tools/lab/`](tools/lab/README.md):

```
sudo python3 tools/lab/generate.py --out tests/data/lab        # Linux, root, linuxptp, tcpdump
python3 tools/lab/verify.py tests/data/lab                      # any system
sudo python3 tools/lab/generate.py --out tests/data/lab-validation --seed 20261211 \
    --scenario healthy --scenario slave_freeze ...              # held-out set (10 scenarios)
```

## Repository layout

```
src/ptp_analyzer/     v2 package (in development)
docs/                 v2 reference documents (finding codes, episodes, hypotheses, JSON report)
tests/                v2 tests, test builders and test data
tools/lab/            generator and verifier of the lab corpus
PtpAnalyzer.py        v1 entry point
mptp/ cmdapp/ appcommon/ config.json requirements.txt   v1 application
example/ reports/     v1 example capture and reports
```

## License and credits

GPL-3.0, see [`LICENSE`](LICENSE).

The v1 PTP frame definitions in `mptp/PtpPackets` extend the layer and field files of
[scapy-gptp](https://github.com/weinshec/scapy-gptp) by Christoph Weinsheimer. v2 does not use that code
or scapy.
