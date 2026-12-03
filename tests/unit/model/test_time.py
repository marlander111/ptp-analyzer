import pytest

from ptp_analyzer.model import NS_PER_SECOND, format_utc, offset_seconds


@pytest.mark.parametrize(
    ("timestamp", "expected"),
    [
        (0, "1970-01-01T00:00:00.000000000Z"),
        (1, "1970-01-01T00:00:00.000000001Z"),
        (1_796_211_046_506_123_456, "2026-12-02T11:30:46.506123456Z"),
        (-1, "1969-12-31T23:59:59.999999999Z"),
        (951_782_400 * NS_PER_SECOND, "2000-02-29T00:00:00.000000000Z"),
    ],
)
def test_format_utc_keeps_nanoseconds(timestamp: int, expected: str) -> None:
    assert format_utc(timestamp) == expected


@pytest.mark.parametrize(
    ("timestamp", "origin", "expected"),
    [
        (12_000_000_250, 0, "+12.000000250"),
        (0, 0, "+0.000000000"),
        (0, 1, "-0.000000001"),
        (5 * NS_PER_SECOND, 7 * NS_PER_SECOND + 5, "-2.000000005"),
    ],
)
def test_offset_seconds_is_exact_and_signed(timestamp: int, origin: int, expected: str) -> None:
    assert offset_seconds(timestamp, origin) == expected


def test_fits_int64() -> None:
    from ptp_analyzer.model import fits_int64  # noqa: PLC0415

    assert fits_int64((1 << 63) - 1)
    assert fits_int64(-(1 << 63))
    assert not fits_int64(1 << 63)
    assert not fits_int64(-(1 << 63) - 1)
