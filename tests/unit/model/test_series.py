"""Metric series and point events: validation, column order and metric metadata."""

from array import array

import pytest

from ptp_analyzer.model import Severity
from ptp_analyzer.model.series import Level, Metric, MetricSeries, PointEvent, Side, Subject

SUBJECT = Subject("Sync from 001b19.fffe.000001-1 d24", "stream", 24, "001b19.fffe.000001-1")


def test_every_metric_has_metadata() -> None:
    for metric in Metric:
        assert metric.info.level in set(Level)
        assert metric.info.side in set(Side)
        assert metric.info.title
    assert Metric.DELTA_FWD.info == Metric.DELTA_REV.info.__class__(Level.L3, Side.BOTH, Metric.DELTA_FWD.info.title)
    assert Metric.DREQ_GAP.info.side is Side.UPPER


def test_build_keeps_time_order_and_reorders_only_when_needed() -> None:
    ordered = MetricSeries.build(
        Metric.DELTA_FWD, SUBJECT, 10, times=[1, 2, 2, 3], values=[5, 6, 7, 8], frames=[1, 2, 3, 4]
    )
    assert list(ordered.value) == [5, 6, 7, 8]
    shuffled = MetricSeries.build(
        Metric.DELTA_FWD, SUBJECT, 10, times=[3, 1, 2, 1], values=[30, 10, 20, 11], frames=[4, 1, 3, 2]
    )
    assert list(shuffled.time_ns) == [1, 1, 2, 3]
    assert list(shuffled.value) == [10, 11, 20, 30]
    assert list(shuffled.frame_no) == [1, 2, 3, 4]
    assert shuffled.count == 4


@pytest.mark.parametrize(
    ("columns", "nominal", "message"),
    [
        ((array("q", [1]), array("q", [1, 2]), array("Q", [1])), 10, "equal length"),
        ((array("q", [1]), array("q", [1]), array("Q", [1])), 0, "positive"),
    ],
)
def test_series_validation(columns: tuple[array[int], array[int], array[int]], nominal: int, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        MetricSeries(Metric.DELTA_FWD, SUBJECT, nominal, *columns)


def test_point_event_begin() -> None:
    event = PointEvent("SEQ_GAP", Severity.WARNING, SUBJECT, 100, 7, 10, value=3, start_ns=40)
    assert event.begin_ns == 40
    assert PointEvent("SEQ_GAP", Severity.WARNING, SUBJECT, 100, 7, 10).begin_ns == 100
    with pytest.raises(ValueError, match="starts after"):
        PointEvent("SEQ_GAP", Severity.WARNING, SUBJECT, 100, 7, 10, start_ns=101)
