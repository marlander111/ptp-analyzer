# Finding codes

Finding codes are a stable interface: reports, `--fail-on` and scripts rely on them. A code is never
renamed or reused; new codes are added as analyzers arrive. Severity decides the exit code together with
`--fail-on` (default `error`).

Every finding carries the analyzer name, the frame numbers that prove it (Wireshark numbering, the first 20
in the text report, all in verbose mode) and, where it applies, the stream it concerns.

## A1 `inventory`

| Code | Severity | Meaning |
|---|---|---|
| `NO_PTP_TRAFFIC` | error | The capture is readable but contains no PTPv2 message. Check the capture filter, the interface and `--udp-ports`. |
| `CAPTURE_TRUNCATED` | warning | The file ends in the middle of a record or block (capture interrupted, incomplete copy). Everything before it is analysed. |
| `CAPTURE_CORRUPT` | warning | A length or structure field is invalid; reading stops there and everything before it is analysed. `--max-block-size` raises the accepted record size. |
| `LINKTYPE_UNSUPPORTED` | warning | Frames with a link type other than Ethernet, Linux cooked v1 or v2. |
| `FRAMES_TRUNCATED` | warning | Link, IP or UDP headers cut short by the capture snap length. |
| `FRAMES_MALFORMED` | warning | Link, IP or UDP headers that are inconsistent although fully captured. |
| `FRAMES_WITHOUT_TIMESTAMP` | warning | PTP frames without a usable capture time (pcapng simple packet blocks, out-of-range interface clock). |
| `IP_FRAGMENTS_SKIPPED` | info | IP fragments are counted but not reassembled. |
| `PTP_MESSAGE_TRUNCATED` | warning | PTP messages shorter than their `messageLength` (usually snap length). |
| `PTP_MESSAGE_LENGTH_INVALID` | warning | `messageLength` too small for the message type. |
| `PTP_VERSION_UNSUPPORTED` | info | Messages with `versionPTP` other than 2 (PTPv1 or foreign traffic on the PTP EtherType/ports). |
| `PTP_MESSAGE_TYPE_RESERVED` | warning | Messages of a reserved `messageType`; counted and kept, not analysed further. |
| `PTP_TLV_MALFORMED` | warning | Octets after the message body that do not form valid TLVs; the message itself is used. |
| `PTP_TIMESTAMP_INVALID` | warning | A timestamp with nanoseconds ≥ 10⁹ or beyond what a signed 64-bit nanosecond count holds (year 2262). |

Frames skipped as ordinary non-PTP traffic are listed in the inventory ("Not analysed") without a finding.
