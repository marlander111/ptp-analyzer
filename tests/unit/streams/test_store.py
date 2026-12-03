"""Stream keys, column store, accounting and derived values."""

from ptp_analyzer.capture import SkipReason, Transport
from ptp_analyzer.codec import DecodeErrorReason, Flag, MessageType
from ptp_analyzer.codec.messages import PortIdentity, SignalingBody
from ptp_analyzer.streams import NO_REQUESTER, SAMPLE_LIMIT, StreamBuilder, StreamKey, format_address
from ptp_analyzer.streams.store import event_timestamp
from tests.builders import ptp
from tests.unit.streams.messages import GM, MAC, SLAVE, SLAVE2, add, frame, message


def test_columns_rates_and_intervals() -> None:
    builder = StreamBuilder()
    for index in range(17):
        sync = message(ptp.MessageType.SYNC, ptp.sync_body(0), index, flags=Flag.TWO_STEP, log_message_interval=-4)
        add(builder, index + 1, sync, 1_000_000_000 + index * 62_500_000, vlan_ids=(100,))
    streams = builder.finish()
    (stream,) = streams.streams.values()
    assert stream.count == 17
    assert list(stream.sequence_id) == list(range(17))
    assert stream.measured_rate() == 16.0
    assert stream.dominant_log_interval() == -4
    assert stream.two_step_share() == 1.0
    assert stream.vlan_stacks == {(100,)}
    assert stream.src_macs == {MAC}
    assert list(stream.requester) == [NO_REQUESTER] * 17
    assert streams.by_type(MessageType.SYNC) == [stream]
    assert streams.message_counts == {MessageType.SYNC: 17}


def test_degenerate_rates() -> None:
    builder = StreamBuilder()
    add(builder, 1, message(ptp.MessageType.SYNC, ptp.sync_body(0), log_message_interval=0x7F))
    (stream,) = builder.finish().streams.values()
    assert stream.measured_rate() is None
    assert stream.dominant_log_interval() is None
    builder = StreamBuilder()
    add(builder, 1, message(ptp.MessageType.SYNC, ptp.sync_body(0)), 5)
    add(builder, 2, message(ptp.MessageType.SYNC, ptp.sync_body(0), 1), 5)
    (same_time,) = builder.finish().streams.values()
    assert same_time.measured_rate() is None
    assert same_time.two_step_share() == 0.0


def test_responses_record_requester_and_timestamp() -> None:
    builder = StreamBuilder()
    add(builder, 1, message(ptp.MessageType.DELAY_RESP, ptp.delay_resp_body(5_000_000_123, SLAVE), 1))
    add(builder, 2, message(ptp.MessageType.DELAY_RESP, ptp.delay_resp_body(6_000_000_000, SLAVE2), 1))
    add(builder, 3, message(ptp.MessageType.DELAY_RESP, ptp.delay_resp_body(7_000_000_000, SLAVE), 2))
    streams = builder.finish()
    (stream,) = streams.streams.values()
    assert [streams.ports[index] for index in stream.requester] == [
        PortIdentity(SLAVE.clock_identity, 1),
        PortIdentity(SLAVE2.clock_identity, 1),
        PortIdentity(SLAVE.clock_identity, 1),
    ]
    assert stream.requester_counts() == {0: 2, 1: 1}
    assert list(stream.timestamp_ns) == [5_000_000_123, 6_000_000_000, 7_000_000_000]


def test_invalid_timestamps_are_zeroed_and_listed() -> None:
    builder = StreamBuilder()
    add(builder, 4, message(ptp.MessageType.FOLLOW_UP, ptp.follow_up_body(0, nanoseconds_override=2_000_000_000)))
    (stream,) = builder.finish().streams.values()
    assert list(stream.timestamp_ns) == [0]
    assert stream.invalid_timestamp_frames == [4]


def test_announce_changes_are_run_length_encoded() -> None:
    builder = StreamBuilder()
    classes = [6, 6, 7, 7, 140, 6]
    for index, clock_class in enumerate(classes):
        body = ptp.announce_body(ptp.AnnounceFields(GM.clock_identity, clock_class=clock_class, origin_ns=index))
        add(
            builder,
            index + 1,
            message(ptp.MessageType.ANNOUNCE, body, index, flags=Flag.TWO_STEP | Flag.TIME_TRACEABLE),
        )
    (stream,) = builder.finish().streams.values()
    assert [change.state.clock_class for change in stream.announce_changes] == [6, 7, 140, 6]
    assert [change.frame_no for change in stream.announce_changes] == [1, 3, 5, 6]
    assert stream.announce_changes[0].state.flags == Flag.TIME_TRACEABLE  # header flags outside Announce are dropped


def test_unicast_destination_splits_streams() -> None:
    builder = StreamBuilder()
    for index, destination in enumerate((b"\x0a\x00\x00\x0b", b"\x0a\x00\x00\x0c", b"\x0a\x00\x00\x0b")):
        sync = message(ptp.MessageType.SYNC, ptp.sync_body(0), index, flags=Flag.UNICAST)
        add(builder, index + 1, sync, transport=Transport.UDPV4, src_ip=b"\x0a\x00\x00\x01", dst_ip=destination)
    l2 = message(ptp.MessageType.SYNC, ptp.sync_body(0), 9, flags=Flag.UNICAST)
    add(builder, 4, l2, dst_mac=bytes.fromhex("020000000011"))
    keys = sorted(builder.finish().streams, key=lambda key: key.destination or b"")
    assert [key.destination for key in keys] == [b"\x02\x00\x00\x00\x00\x11", b"\x0a\x00\x00\x0b", b"\x0a\x00\x00\x0c"]
    assert str(keys[1]).endswith("-> 10.0.0.11")


def test_accounting_counts_every_frame() -> None:
    builder = StreamBuilder()
    builder.skip(1, 3_000, SkipReason.NON_PTP)
    builder.skip(2, None, SkipReason.NO_TIMESTAMP)
    add(builder, 3, message(ptp.MessageType.SYNC, ptp.sync_body(0)), 2_000)
    builder.decode_error(frame(4, 1_000, b"x"), DecodeErrorReason.TRUNCATED)
    add(builder, 5, message(0x5, b"\x00"), 4_000)
    add(builder, 6, message(ptp.MessageType.FOLLOW_UP, ptp.follow_up_body(0, b"\x00\x03\x00\x09")), 5_000)
    for number in range(7, 7 + SAMPLE_LIMIT + 3):
        builder.skip(number, 6_000 + number, SkipReason.NON_PTP)
    accounting = builder.finish().accounting
    assert accounting.packets == 6 + SAMPLE_LIMIT + 3
    assert accounting.ptp_messages == 3
    assert accounting.not_analysed == accounting.packets - accounting.ptp_messages
    assert accounting.skipped[SkipReason.NON_PTP].count == SAMPLE_LIMIT + 4
    assert len(accounting.skipped[SkipReason.NON_PTP].frames) == SAMPLE_LIMIT
    assert accounting.decode_errors[DecodeErrorReason.TRUNCATED].frames == [4]
    assert accounting.reserved_types[5].frames == [5]
    assert accounting.tlv_errors.frames == [6]
    assert (accounting.first_ns, accounting.last_ns) == (1_000, 6_000 + 6 + SAMPLE_LIMIT + 3)
    assert accounting.non_monotonic.frames == [3, 4]


def test_tlv_types_are_counted() -> None:
    builder = StreamBuilder()
    grant = ptp.grant_unicast_tlv(ptp.MessageType.SYNC, -4, 300)
    add(builder, 1, message(ptp.MessageType.SIGNALING, ptp.signaling_body(SLAVE, grant + grant)))
    (stream,) = builder.finish().streams.values()
    assert stream.tlv_types == {5: 2}
    assert list(stream.timestamp_ns) == [0]


def test_format_address_and_key_text() -> None:
    assert format_address(bytes.fromhex("001b19000001")) == "00:1b:19:00:00:01"
    assert format_address(bytes([10, 0, 0, 1])) == "10.0.0.1"
    assert format_address(bytes.fromhex("ff0e0000000000000000000000000181")) == "ff0e::181"
    key = StreamKey(24, 0, Transport.L2, PortIdentity(GM.clock_identity, 1), MessageType.SYNC)
    assert str(key) == "001b19.fffe.000001-1 Sync d24 L2"
    assert key.label == "Sync"


def test_event_timestamp_absent_for_signaling() -> None:
    assert event_timestamp(SignalingBody(PortIdentity(GM.clock_identity, 1))) is None
