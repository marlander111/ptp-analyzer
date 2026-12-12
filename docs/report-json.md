# JSON report (`report.json`)

Every run of `ptp-analyzer` writes `report.json` next to `report.txt` (see the README, *Report files*),
unless `--format text` is given. It carries the whole analysis model for scripts, bots and correlation with
other logs. The console and text reports are derived from the same model.

## Schema and versioning

- The schema is JSON Schema draft 2020-12, shipped in the package:
  `src/ptp_analyzer/report/schema/report.schema.json`. From Python:
  `ptp_analyzer.report.schema.load_schema()`.
- `schema_version` follows semantic versioning. A new **major** version removes or changes the meaning of
  a field; a new **minor** version only adds optional fields. Current version: `1.0.0`.
- Objects do not allow undeclared properties, so a document always matches the schema of its version
  exactly. Unknown values of open sets (message types, TLV types, linktypes) are given as raw numbers.

Validate a report, for example with the `jsonschema` package:

```
python -c "import json,jsonschema; from ptp_analyzer.report.schema import load_schema; \
jsonschema.validate(json.load(open('report.json', encoding='utf-8')), load_schema())"
```

## Conventions

- Times: `*_ns` are integer nanoseconds since the Unix epoch on the capture clock, `*_utc` the same moment
  as ISO 8601 UTC with nine fractional digits (`2026-12-02T12:02:25.181500328Z`). Either may be `null`
  when unknown (for example an empty capture). Durations are `*_ns` integers.
- Severities: `info`, `warning`, `error`. Port identities: linuxptp notation (`001b19.fffe.000001-1`).
- Frame numbers use Wireshark numbering (first frame = 1). Evidence lists are bounded: `frames` holds at
  most 20 numbers per finding and a few per episode, `frames_total` the full count.
- Floats are never `NaN` or infinite (`null` instead). Text taken from the capture is kept as is (JSON
  escapes control characters); bytes in finding data are lower-case hex.

## Top-level fields

| Field | Content |
|---|---|
| `schema_version` | `"1.0.0"` |
| `tool` | `name` (`ptp-analyzer`) and `version` |
| `generated_utc` | When the file was written |
| `fingerprint` | SHA-256 of the capture's name, size and modification time, the options in `options`, the tool version and `schema_version`. Equal fingerprints mean the same report content; the run directory is reused for them |
| `input` | `path` as given, `name`, `size`, `mtime_ns`, `format` (`pcap`/`pcapng`), `byte_order` (`little`/`big`/`mixed`), `sections`, `packets`, `interfaces` (id, section, linktype and its name, snaplen, timestamp resolution, name, pcapng statistics with drops), `damage` (where and why reading stopped, or `null`) |
| `options` | `only`, `skip`, `profile`, `profile_file` and its `profile_file_sha256`, `capture_point`, `fail_on`, `udp_ports`, `max_block_size`, `formats` |
| `capture` | First and last PTP frame time, `duration_ns`, `frames`, `ptp_messages`, `not_analysed`; `skipped` and `decode_errors` per reason with frames; `tlv_errors`, `reserved_message_types`, `non_monotonic`; `quality` (the header's Quality line) |
| `message_counts` | Per message type: number, name, count |
| `profiles` | Per domain: profile name and title, `forced`, `reasons`, `caveats` |
| `topology` | `domains`; `ports` (domain, port identity, roles, master, how the session was linked, responses, `logMinDelayReqInterval`, slaves served, addresses, stream ids); `peers` (peer-delay links) |
| `streams` | One entry per stream: `id` (the `stream_id` used by findings), label, key fields, count, first/last time, measured rate, dominant `logMessageInterval`, two-step share, addresses and VLAN stacks, frames with invalid timestamps, TLV types, `announce_changes` with clockClass, clockAccuracy and timeSource and their meaning |
| `analyzers` | Analyzers that ran, in order: `name`, `title`, one-line `summary` or `null` |
| `checks` | Per port session and check: `status` (`PASS`, `WARN`, `FAIL`, `N/A`), `summary`, `not_applicable` reason, `findings` (ids of the findings that decide the status) |
| `findings` | Every finding: `id` (1-based), `code` (see [findings.md](findings.md)), `severity`, `analyzer`, `stream_id`, `frames`, `frames_total`, start and end time, `message`, `data` (structured details, per code) |
| `episodes` | `series_evaluated`, `event_streams`; `episodes` (metric, subject, severity, start/end, anomalies, worst value with frame and time, frames, related codes, open start/end, lasting state, baseline median/MAD/threshold); `incidents` (id, severity, start/end, subjects, metrics, episode ids); `skipped_series` with the reason |
| `diagnosis` | `capture_point`; `summary` (hypotheses over all incidents); `incidents` (per incident: `signals` with variant, volume and side-effect marking, and ranked `hypotheses` with `strength`, the capture points where each holds and the evidence). See [findings.md](findings.md#hypotheses-diagnosis) |
| `result` | `highest_severity` (or `null`), `fail_on`, `problem_findings`, `problem_incidents`, `failed`, `exit_code` (0 or 1, the same as the process unless writing the files fails) |

`episodes` and `diagnosis` are `null` only when the report was produced without episode detection
(library use); the command always fills them. Raw metric series are not included: they can hold millions
of samples and are reproducible from the capture.
