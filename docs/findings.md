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

## A9 `capture_relation`

How far PTP times sit from the capture clock, per direction. Forward: Δ_fwd = capture(Sync) − (t1 +
correctionField of Sync and Follow_Up), with t1 from the Follow_Up of two-step Sync. Reverse: Δ_rev =
(t4 − correctionField of Delay_Resp) − capture(Delay_Req), per slave port. Both contain the path delay, the
reception or transmission latency at the capture point, and the offset and drift of the capture clock against
the PTP time. The slow part (offset and drift) is removed with a robust line (Theil–Sen, pieces of at most
10 minutes); the residuals measure how the delay varies and feed the episodes. Fewer than 30 pairs make the
check N/A.

A level change that persists for at least 30 s and 64 samples on both sides is a step. A step in the forward
and the reverse direction at the same moment (within 1 s) with opposite signs and sizes within 25 % moved the
capture clock; any other step changed the path.

| Code | Severity | Meaning |
|---|---|---|
| `RELATION_PATH_STEP` | warning | The forward or reverse delay changed and stayed changed: route, link or transparent clock change on the path (or a change in the capture host's receive or transmit path). |
| `RELATION_CAPTURE_CLOCK_STEP` | warning | Forward and reverse delay moved by the same amount in opposite directions at the same moment: the capture clock was stepped (e.g. phc2sys or NTP on the capturing host), not the network. |
| `RELATION_CAPTURE_CLOCK` | info | How the capture clock relates to this PTP time: on the PTP timescale, on UTC derived from it (offset −currentUtcOffset), or not aligned; plus its drift in ppm. |
| `RELATION_NO_T1` | info | Two-step Sync without any Follow_Up stream: no t1 to compare with the capture time. |

## A10 `correction`

correctionField per stream of Sync, Follow_Up, Delay_Resp, two-step Pdelay_Resp and Pdelay_Resp_Follow_Up
(one-step Pdelay_Resp carries the responder turnaround there and is judged by A8).

| Code | Severity | Meaning |
|---|---|---|
| `CORRECTION_PRESENT` | info | Non-zero correctionField: transparent clocks or path corrections between the sender and the capture point (minimum, median, maximum). |
| `CORRECTION_NEGATIVE` | info | Negative correctionField (asymmetry correction, or a sender error). |
| `CORRECTION_INVALID` | warning | correctionField beyond ±1 s: not a residence or path delay; corrupted or misused field. |
| `CORRECTION_STEP` | warning | The correctionField level changed and stayed (transparent clocks or route changed); same step rule as A9 with a 1 µs floor. |

## A11 `capture_quality`

Judges the file, not port sessions: the result is the **Quality** line of the report header (timestamp
resolution, time order, silence, drops, and the Sync interval jitter of the steadiest Sync stream as a
yardstick for the timing results).

| Code | Severity | Meaning |
|---|---|---|
| `CAPTURE_RESOLUTION_COARSE` | info | Capture timestamps of 1 µs or coarser: timing below that cannot be resolved (`tcpdump --time-stamp-precision=nano` gives ns). |
| `CAPTURE_NON_MONOTONIC` | info | PTP frames with a timestamp earlier than the frame before them; usual for software timestamps of sent vs received frames. |
| `CAPTURE_SILENCE` | warning | No PTP frame at all for longer than max(1 s, 3 Sync or Announce intervals): capture stopped, host stalled or every sender silent. |
| `CAPTURE_DROPS` | warning | The capture tool reports dropped packets (pcapng interface statistics): missing messages may be capture losses, not network losses. |

## Episodes and incidents

Findings say what is wrong with the protocol; episodes say **when the timing left its own norm and for how
long**, also below the protocol thresholds. Episodes do not change check statuses.

- **Inputs.** Metric series from the analyzers (one sample per message) and point events behind protocol
  findings at warning or above (one per sequence gap, missing response, pause, Announce condition, ...).

  | Metric | Level | From | What it measures |
  |---|---|---|---|
  | `tx_timing` | L1 | A5 | How much longer than nominal a Sync interval was, from t1 (sender irregularity). |
  | `rx_timing` | L3 | A5 | How much longer than nominal an interval was at the capture point (Announce, and Sync without t1). |
  | `delta_fwd` | L3 | A9 | Forward delay variation (detrended residual). |
  | `delta_rev` | L3 | A9 | Reverse delay variation (detrended residual). |
  | `fup_delay` | L2 | A6 | Follow_Up delay after its Sync. |
  | `dreq_gap` | L2 | A7 | Gap between Delay_Req transmissions of a slave. |
  | `dresp_turnaround` | L2 | A7 | Delay_Resp response time at the capture point. |
  | `pdelay_turnaround` | L2 | A8 | Pdelay_Resp response time at the capture point. |
  | `pdelay_responder` | L2 | A8 | Responder turnaround t3 − t2. |
  | `correction` | L1 | A10 | correctionField (streams where it is not always 0). |

- **Baseline.** Median and median absolute deviation (MAD) of the whole series: the healthy majority of the
  capture defines the norm, so a short problem does not raise it. Series with fewer than 30 samples are not
  evaluated. A problem lasting more than half the capture becomes the norm; only the protocol checks catch it.
- **Anomaly.** A deviation larger than max(k × MAD, absolute floor, fraction of the nominal interval,
  4 × timestamp resolution), above the median for delays and gaps, on either side for delay variation and
  correctionField.
- **Episode.** Anomalies of one series closer than max(2 s, 16 nominal intervals) form one episode; it extends
  over neighbouring samples above half the threshold. Point events of one code and subject merge the same way.
- **Severity.** A single anomaly is `info` (a one-off spike); two or more anomalies, or a protocol finding at
  warning or above of the same port session inside the episode, make it a `warning`. Episodes are never
  errors.
- **Incident.** Warning episodes of any metric and stream closer than 2 s form one incident; an info episode
  joins only if it lies inside the incident (spikes never stretch an incident); the remaining info episodes
  form info incidents. Incidents at or above `--fail-on` set exit code 1 (so only with `--fail-on warning`).
- **Parameters.** Built into every profile and overridable in TOML (`[episodes]`, `[episodes.<metric>]`, see
  the README). Built-in values, calibrated on the lab corpus with software timestamping and checked on a
  held-out corpus:

  | Metric | k | Floor |
  |---|---|---|
  | `tx_timing` | 10 | 5 ms or 0.1 interval |
  | `rx_timing` | 10 | 5 ms |
  | `delta_fwd`, `delta_rev` | 10 | 1 ms |
  | `fup_delay`, `dresp_turnaround`, `pdelay_turnaround` | 10 | 3 ms |
  | `pdelay_responder` | 10 | 1 ms |
  | `dreq_gap` | 2.6 | 1.3 intervals (≈ 2.3 T above the median, as A7) |
  | `correction` | 10 | 100 µs |

## Hypotheses (diagnosis)

Incidents say *when*; hypotheses say **where the problem most likely is**. Every incident at warning or above
is diagnosed; info incidents (single spikes) are not. Hypotheses never change check statuses or the exit code.

- **Hypotheses** (stable names): `source` (grandmaster or master clock), `path_forward` (network master ->
  slave), `path_reverse` (network slave -> master), `master_overload` (master or boundary clock overloaded),
  `slave_ptp_app` (PTP application on the slave), `slave_host` (slave CPU, interrupts, network stack),
  `capture_artifact` (the capture itself).
- **Strength.** `strong`: the full signature is present and nothing in the incident contradicts it.
  `moderate`: the signature fits, but an alternative cannot be excluded from this capture. `weak`: only side
  effects or minor evidence point here.
- **Signals.** The episodes of an incident are grouped into signals:

  | Signal | Episodes |
  |---|---|
  | `source_state` | Announce events (grandmaster change, holdover, degraded clockClass, traceability lost, timescale change), sequence restart of a master stream |
  | `source_timing` | `tx_timing`, `correction` (L1: the master's own timestamps) |
  | `forward` | `delta_fwd`, `rx_timing`, `fup_delay`, `INTERVAL_CAPTURE_OUTLIERS`, `TWO_STEP_FUP_LATE`, duplicates and reordering of master streams |
  | `forward_loss` | `SEQ_GAP`, `INTERVAL_GAP_TIMEOUT` of master streams, `TWO_STEP_FUP_MISSING` |
  | `dreq_tx` | `dreq_gap`, `DREQ_GAP`, `PDELAY_REQ_GAP`, gaps, timeouts, duplicates and reordering of Delay_Req/Pdelay_Req streams |
  | `reverse` | `delta_rev` |
  | `response` | `dresp_turnaround`, `pdelay_turnaround`, `pdelay_responder`, `DRESP_MISSING`, `DRESP_LATE`, `PDELAY_RESP_LATE`, `PDELAY_TURNAROUND_NEGATIVE` |
  | `capture` | `CAPTURE_SILENCE`; `RELATION_CAPTURE_CLOCK_STEP` inside the incident |
  | `capture_drops` | `CAPTURE_DROPS` reported for the file, when the incident shows lost messages |

  Reception irregularity (`forward`) is refined by the grandmasters it affects: *isolated* (one grandmaster;
  another one is visible and unaffected), *single* (one grandmaster and no other visible), *multi* (different
  grandmasters affected at the same time, within one nominal interval).
- **Side effects and dominance.** A signal gives at most a weak hypothesis when it is a side effect of another
  signal of the incident whose volume is at least 20 % of its own: `response` of `forward`, `forward_loss`,
  `reverse` and `dreq_tx` (a Delay_Resp is delayed or lost on the forward path, by a reverse delay, or by a
  pausing slave alike); `dreq_tx`, `response` and `forward_loss` of `source_state` (slaves pause while the
  grandmaster changes); everything of `capture`. It is also weak when its volume (anomalies and occurrences)
  is below 20 % of the largest other signal, or when it consists of single spikes only. `source_state`,
  `capture` and `capture_drops` hold whatever their volume.
- **Rules** (`--capture-point`; S strong, M moderate, W weak):

  | Signal | slave | mirror | master |
  |---|---|---|---|
  | `source_state`, `source_timing` | source S | source S | source S |
  | `forward` isolated | path_forward S, slave_host W | path_forward S | master_overload S |
  | `forward` single | path_forward M, slave_host M | path_forward S | master_overload S |
  | `forward` multi | slave_host S, path_forward W | path_forward S | path_forward M |
  | `forward_loss` | path_forward M, source W | path_forward M, source W | source M |
  | `dreq_tx` | slave_ptp_app S, slave_host W | slave_ptp_app M, slave_host M | slave_ptp_app M, slave_host M, path_reverse M |
  | `reverse` | path_reverse S, master_overload W | path_reverse S, master_overload W | slave_ptp_app M, slave_host M, path_reverse M |
  | `response` | master_overload M, path_reverse M | master_overload M, path_reverse M | master_overload S |
  | `capture` | capture_artifact S | capture_artifact S | capture_artifact S |
  | `capture_drops` | capture_artifact M | capture_artifact M | capture_artifact M |

  A mirror does not see the slave's receive stalls; at the master, late Delay_Req cannot separate the slave
  from the reverse path.
- **Capture point `unknown`** (the default): every hypothesis with its strongest support over slave, mirror
  and master, and the capture points where it has that strength.
- **Ranking.** Per incident and in the summary (strongest support over all incidents): strength, then (with
  `unknown`) the number of capture points where it holds and slave before mirror before master (tcpdump on the
  slave is the usual capture), then the volume of evidence, then the order of the list above.
- **Report.** Header line `Taken at`; section *Hypotheses* before *Incidents* with one entry per hypothesis
  (moderate and strong ones, weak ones counted; all with evidence under `-v`); a `hypotheses:` line under each
  incident (`signals:` too under `-v`); with `-q` one line per moderate or strong hypothesis. Incidents whose
  signals match no rule are listed as unexplained.
