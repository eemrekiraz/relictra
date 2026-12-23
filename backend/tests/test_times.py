from datetime import UTC, datetime

import pytest

from relictra.parsers.times import BadTime, parse_time


def at(*parts):
    return datetime(*parts, tzinfo=UTC)


@pytest.mark.parametrize(
    "raw,fmt,zone,utc,precision,basis",
    [
        ("2026-01-05T12:30:00Z", "iso", None, at(2026, 1, 5, 12, 30), "s", "utc_in_record"),
        ("2026-01-05T00:30:00+03:00", "iso", "UTC", at(2026, 1, 4, 21, 30), "s",
         "offset_in_record"),
        ("2026-01-05 12:30:00.123", "iso", "Europe/Istanbul", at(2026, 1, 5, 9, 30, 0, 123000),
         "ms", "assumed_zone"),
        ("2016-07-08T18:12:51.6816408Z", "iso", None, at(2016, 7, 8, 18, 12, 51, 681640), "100ns",
         "utc_in_record"),
        ("2026-01-05T12:30Z", "iso", None, at(2026, 1, 5, 12, 30), "min", "utc_in_record"),
        ("1767616200", "epoch_s", None, at(2026, 1, 5, 12, 30), "s", "epoch_utc"),
        ("1767616200.25", "epoch_s", None, at(2026, 1, 5, 12, 30, 0, 250000), "us", "epoch_utc"),
        ("1767616200123", "epoch_ms", None, at(2026, 1, 5, 12, 30, 0, 123000), "ms", "epoch_utc"),
        ("1767616200123456", "epoch_us", None, at(2026, 1, 5, 12, 30, 0, 123456), "us",
         "epoch_utc"),
        ("05.01.2026 12:30:00", "%d.%m.%Y %H:%M:%S", "Europe/Istanbul", at(2026, 1, 5, 9, 30),
         "s", "assumed_zone"),
    ],
)
def test_times(raw, fmt, zone, utc, precision, basis):
    t = parse_time(raw, fmt, zone)
    assert (t.utc, t.precision, t.basis) == (utc, precision, basis)


def test_local_time_without_a_known_zone_is_not_placed_on_the_timeline():
    t = parse_time("2026-01-05T12:30:00", "iso", None)
    assert t.utc is None
    assert t.basis == "unknown_zone"
    assert "zone" in t.note


def test_date_only_says_the_time_of_day_is_unknown():
    t = parse_time("2026-01-05", "iso", "UTC")
    assert t.precision == "day"
    assert "time of day" in t.note


def test_repeated_local_time_reports_both_possibilities():
    t = parse_time("2026-10-25 02:30:00", "iso", "Europe/Berlin")
    assert t.utc == at(2026, 10, 25, 0, 30)
    assert "2026-10-25T01:30:00" in t.note


def test_skipped_local_time_is_refused():
    with pytest.raises(BadTime, match="does not exist"):
        parse_time("2026-03-29 02:30:00", "iso", "Europe/Berlin")


@pytest.mark.parametrize(
    "raw,fmt",
    [("", "iso"), ("yesterday", "iso"), ("99", "%d.%m.%Y"), ("1e400", "epoch_s"),
     ("NaN", "epoch_s"), ("99999999999999", "epoch_s"), ("0001-01-01T00:00:00+14:00", "iso")],
)
def test_unreadable_times_raise(raw, fmt):
    with pytest.raises(BadTime):
        parse_time(raw, fmt, "UTC")
