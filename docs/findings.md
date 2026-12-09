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

## Check results

Every analyzer from A2 on also reports one result per port session it applies to (shown in the **Checks**
section of the text report):

| Status | Meaning |
|---|---|
| `PASS` | No finding at warning level or above (info findings may exist; they are listed with `-v`). |
| `WARN` | The worst finding of the check for this session is a warning. |
| `FAIL` | The worst finding is an error. |
| `N/A` | The check applies but cannot be evaluated (for example a single message); the reason is printed. |

The status is derived from the severity of the findings only, so `--fail-on` and the exit code always agree
with the statuses shown.

## Profiles

Checks that depend on the profile (rates, clockClass meaning, priority1, destination addresses) use the profile
of the domain: suggested from the traffic, forced with `--profile NAME`, or loaded with `--profile-file TOML`
(a built-in `base` plus overridden fields). A forced profile is applied even where the traffic contradicts it;
each contradiction is a `PROFILE_*` finding. Without any matching profile the profile-specific rules are
skipped, nominal intervals come from `logMessageInterval` or the median, and clockClass is read with the
IEEE 1588 table.

## A2 `announce`

| Code | Severity | Meaning |
|---|---|---|
| `ANNOUNCE_GM_CHANGED` | warning | The grandmaster of the domain changed: a port announced a different grandmasterIdentity, or another port took over after the previous one stopped. Frames: last Announce of the old and first of the new grandmaster. |
| `ANNOUNCE_MULTIPLE_GM` | info | Several grandmasters were announced at the same time for longer than the receipt timeout (for example a mirror port seeing two masters); no change is reported then. |
| `ANNOUNCE_CLOCK_CLASS_HOLDOVER` | warning | clockClass in the profile's holdover category (G.8275.x: 7, 135; IEEE 1588: 7, 14), since capture start or after a worse or better state. |
| `ANNOUNCE_CLOCK_CLASS_DEGRADED` | error | clockClass in the degraded category (G.8275.x: 140, 150, 160, 165, 248; IEEE 1588: 52, 58, 187, 193): the grandmaster is out of its holdover specification or free-running. |
| `ANNOUNCE_CLOCK_CLASS_DEFAULT` | info | clockClass 248 where the profile treats it as a normal grandmaster without external reference (IEEE 1588 default profiles, gPTP). |
| `ANNOUNCE_CLOCK_CLASS_RECOVERED` | info | clockClass returned to the locked category. |
| `ANNOUNCE_CLOCK_CLASS_UNEXPECTED` | warning | clockClass the profile does not define (255 slave-only is always unexpected in Announce). |
| `ANNOUNCE_CLOCK_QUALITY_CHANGED` | info | clockAccuracy, offsetScaledLogVariance or clockClass changed within the same category. |
| `ANNOUNCE_TRACEABILITY_LOST` | warning | timeTraceable and/or frequencyTraceable cleared. |
| `ANNOUNCE_TRACEABILITY_RESTORED` | info | timeTraceable and/or frequencyTraceable set again. |
| `ANNOUNCE_SYNC_UNCERTAIN` | warning | synchronizationUncertain (IEEE 1588-2019) set. |
| `ANNOUNCE_TIMESCALE_CHANGED` | warning | ptpTimescale flag changed (PTP ↔ ARB). |
| `ANNOUNCE_UTC_OFFSET_CHANGED` | warning | currentUtcOffset changed without a matching leap second announcement. |
| `ANNOUNCE_LEAP_SECOND_APPLIED` | info | currentUtcOffset changed by the leap second that leap61/leap59 announced. |
| `ANNOUNCE_LEAP_PENDING` | info | leap61 or leap59 announced. |
| `ANNOUNCE_PRIORITY_CHANGED` | info | priority1 or priority2 changed. |
| `ANNOUNCE_STEPS_REMOVED_CHANGED` | info | stepsRemoved changed while the grandmaster stayed the same (a boundary clock path changed). |
| `ANNOUNCE_TIME_SOURCE_CHANGED` | info | timeSource changed (for example GNSS → internal oscillator). |
| `ANNOUNCE_PRIORITY1_PROFILE` | warning | priority1 differs from the value the profile requires (128 in G.8275.x). |

## A3 `addressing`

| Code | Severity | Meaning |
|---|---|---|
| `ADDR_DESTINATION_UNEXPECTED` | warning | Group destination outside the profile (L2) or outside the PTP groups 224.0.1.129, 224.0.0.107, ff0X::181, ff02::6b (UDP). |
| `ADDR_UNICAST_FLAG_MISMATCH` | warning | unicastFlag set on messages to a group address, or messages to an individual address without it (the group bit of the first MAC octet decides for L2). |
| `ADDR_MULTICAST_SOURCE` | warning | Source MAC with the group bit set; a source address must be individual. |
| `ADDR_SOURCE_MAC_CHANGED` | warning | One stream sent from several MAC addresses (replaced hardware, or two senders with one port identity). |
| `ADDR_VLAN_CHANGED` | warning | One stream seen on several VLAN tag stacks. |
| `ADDR_IDENTITY_CHANGED` | warning | A MAC address sent first as one port identity and later as another (restart or reconfiguration). |
| `ADDR_CLOCK_IDENTITY_MAC_MISMATCH` | info | An EUI-64 clockIdentity (with FFFE) not derived from the sending MAC; usual for boundary clocks. |
| `PROFILE_TRANSPORT_MISMATCH` | warning | Transport the profile does not allow (for example UDP with G.8275.1). |
| `PROFILE_DELAY_MECHANISM_MISMATCH` | warning | Delay messages of the other mechanism (Pdelay with an end-to-end profile or the reverse). |
| `PROFILE_SDO_MISMATCH` | warning | majorSdoId (transportSpecific) different from the profile's. |
| `PROFILE_DOMAIN_OUT_OF_RANGE` | warning | Domain number outside the profile's range. |

Problems with addresses are merged per port, code and set of addresses; the message names every affected
message type.

## A4 `sequence`

Sender-numbered streams: Announce, Sync, Follow_Up, Delay_Req, Pdelay_Req (per destination for unicast).
Responses repeat the requester's sequenceId and are judged by A7/A8.

| Code | Severity | Meaning |
|---|---|---|
| `SEQ_GAP` | warning | Messages missing from the numbering (lost before the capture point); the wrap 65535 → 0 is consecutive. |
| `SEQ_DUPLICATE` | warning | A sequenceId repeated within two typical intervals of the original. |
| `SEQ_REORDERED` | warning | A message that arrived after a later one and fills an earlier gap. |
| `SEQ_RESET` | warning | The numbering restarted (a step back to a value not seen recently, or a jump far larger than the elapsed time allows): sender restarted or reconfigured. |

## A5 `intervals`

Announce and Sync, judged separately from the transmitter's own timestamps (PTP, t1 from Follow_Up for
two-step Sync) and from capture times. The rule of IEEE 1588-2019 9.5.9.2 and IEEE 802.1AS-2020 10.7.2.3: the
mean interval within ±30 % of 2^logMessageInterval and at least 90 % of the intervals within ±30 % (both
values come from the profile). Intervals across lost messages and pauses beyond the receipt timeout are kept
out of the statistics.

| Code | Severity | Meaning |
|---|---|---|
| `INTERVAL_GAP_TIMEOUT` | error | A pause longer than (receipt timeout + tolerance) intervals: receivers time out. |
| `INTERVAL_PAUSE_OTHER_MASTER` | info | Such a pause while another port of the domain sent the same message type (master role handed over). |
| `INTERVAL_PTP_NONCOMPLIANT` | error | The transmitter's own timestamps break the 90 % / ±30 % rule: the source sends irregularly. |
| `INTERVAL_PTP_OUTLIERS` | warning | Single intervals of the transmitter's timestamps outside the tolerance. |
| `INTERVAL_CAPTURE_OUTLIERS` | warning | Capture intervals outside the tolerance: irregular reception (network queues or a busy receiving host). A symptom; the cause is not attributed here. |
| `INTERVAL_LOG_MISMATCH` | warning | The mean interval differs by more than the tolerance from the declared logMessageInterval. |
| `INTERVAL_RATE_OUTSIDE_PROFILE` | warning | Declared logMessageInterval outside the range the profile allows. |
| `INTERVAL_LOG_CHANGED` | info | logMessageInterval changed within the stream; each segment is judged with its own interval. |
| `INTERVAL_LOG_UNSPECIFIED` | info | Multicast messages declare no interval (0x7F); the nominal interval is the median. Unicast messages with 0x7F are normal and not reported. |

## A6 `two_step`

| Code | Severity | Meaning |
|---|---|---|
| `TWO_STEP_FUP_MISSING` | warning | Two-step Sync without its Follow_Up (the receiver cannot use them). |
| `TWO_STEP_FUP_ORPHAN` | warning | Follow_Up without its Sync (Sync lost or not captured), or Follow_Up from a port that sends no Sync. |
| `TWO_STEP_FUP_LATE` | warning | Follow_Up captured after the next Sync. |
| `TWO_STEP_FLAG_INCONSISTENT` | warning | TWO_STEP flag mixed within a stream, or Follow_Up for a Sync without the flag. |

Messages within one interval of the capture start or end are not judged.

## A7 `delay_e2e`

Delay_Req ↔ Delay_Resp paired by requestingPortIdentity and sequenceId from any master of the domain. The
nominal request interval is the logMinDelayReqInterval granted in Delay_Resp, else the profile default, else
the median. Requests are sent at random intervals in (0, 2T], so the ±30 % rule does not apply to single
intervals.

| Code | Severity | Meaning |
|---|---|---|
| `DRESP_NONE` | error | No request of the slave answered at all: no delay measurement possible (or the responses are not visible at this capture point). |
| `DRESP_MISSING` | warning | Some requests without a response (the last interval of the capture is not judged). |
| `DRESP_ORPHAN` | info | Responses to requests not in the capture, or responses of a master to ports that send no visible request. |
| `DRESP_DUPLICATE` | warning | A request answered more than once by the same master. |
| `DRESP_MULTIPLE_MASTERS` | warning | A request answered by more than one master. |
| `DRESP_LATE` | warning | Response captured later than the request interval after its request. |
| `DREQ_GAP` | warning | Pause between requests longer than (2 + tolerance) x the request interval: the slave transmitted late. |
| `DREQ_RATE_HIGH` | warning | Mean request interval shorter than the granted interval by more than the tolerance (needs 30 intervals). |
| `DREQ_RATE_LOW` | warning | Mean request interval longer than the granted interval by more than the tolerance (needs 30 intervals). |

## A8 `delay_p2p`

Pdelay_Req ↔ Pdelay_Resp ↔ Pdelay_Resp_Follow_Up per requesting port. Turnaround = (t3 − t2) plus the
correctionFields of both responses (two-step), or the Pdelay_Resp correctionField (one-step).

| Code | Severity | Meaning |
|---|---|---|
| `PDELAY_NONE` | error | No request of the port answered at all. |
| `PDELAY_RESP_MISSING` | warning | Some requests without Pdelay_Resp. |
| `PDELAY_FUP_MISSING` | warning | Two-step Pdelay_Resp without Pdelay_Resp_Follow_Up. |
| `PDELAY_ORPHAN` | info | Responses to requests not in the capture, or to ports that send no visible request. |
| `PDELAY_MULTIPLE_RESPONDERS` | warning | A request answered by more than one port: the link is not point-to-point (a device without peer delay support in between). |
| `PDELAY_RESP_LATE` | warning | Pdelay_Resp later than the request interval. |
| `PDELAY_TURNAROUND_NEGATIVE` | warning | Responder turnaround below zero (t3 < t2): the responder's timestamps are wrong. |
| `PDELAY_REQ_GAP` | warning | Pause between requests longer than (2 + tolerance) x the request interval. |
