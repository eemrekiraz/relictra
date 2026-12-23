"""Turn a source timestamp into UTC without hiding what was assumed on the way."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from zoneinfo import ZoneInfo

EPOCHS = {"epoch_s": (1_000_000, "s"), "epoch_ms": (1000, "ms"), "epoch_us": (1, "us")}
START = datetime(1970, 1, 1, tzinfo=UTC)


class BadTime(ValueError):
    pass


@dataclass(frozen=True)
class ParsedTime:
    utc: datetime | None
    precision: str  # 100ns | us | ms | s | min | day
    basis: str  # utc_in_record | offset_in_record | epoch_utc | assumed_zone | unknown_zone
    note: str = ""


def _fraction_precision(digits: int) -> str:
    return "s" if digits == 0 else "ms" if digits <= 3 else "us" if digits <= 6 else "100ns"


def _iso_precision(raw: str) -> str:
    if not re.search(r"\d[T ]\d", raw):
        return "day"
    clock = re.split(r"[T ]", raw, maxsplit=1)[1]
    if fraction := re.search(r"[.,](\d+)", clock):
        return _fraction_precision(len(fraction[1]))
    return "s" if re.match(r"\d\d:?\d\d:?\d\d", clock) else "min"


def _pattern_precision(pattern: str) -> str:
    if "%f" in pattern:
        return "us"
    if any(code in pattern for code in ("%S", "%T", "%X", "%c")):
        return "s"
    return "min" if "%M" in pattern else "day"


def _epoch(raw: str, unit: str) -> ParsedTime:
    scale, precision = EPOCHS[unit]
    try:
        value = Decimal(raw) * scale
        utc = START + timedelta(microseconds=int(value))
    except (InvalidOperation, ValueError, OverflowError) as error:
        raise BadTime(f"{raw!r} is not a usable epoch value") from error
    if "." in raw:
        precision = "us"
    return ParsedTime(utc, precision, "epoch_utc")


def _apply_zone(wall: datetime, zone: str | None) -> tuple[datetime | None, str, str]:
    if zone is None:
        return None, "unknown_zone", "Local time, but the time zone of the source is not known."
    tz = ZoneInfo(zone)
    first = wall.replace(tzinfo=tz, fold=0).astimezone(UTC)
    second = wall.replace(tzinfo=tz, fold=1).astimezone(UTC)
    if first == second:
        return first, "assumed_zone", ""
    if first.astimezone(tz).replace(tzinfo=None) != wall:
        raise BadTime(f"{wall} does not exist in {zone}: a clock change skipped it")
    return (
        first,
        "assumed_zone",
        (
            "A clock change repeated this local time. It may also be "
            f"{second:%Y-%m-%dT%H:%M:%S} UTC."
        ),
    )


def parse_time(raw: str, time_format: str, zone: str | None) -> ParsedTime:
    """`time_format` is "iso", an epoch unit, or a strptime pattern. An offset in the record
    always wins over `zone`."""
    raw = raw.strip()
    if not raw:
        raise BadTime("the time is empty")
    if time_format in EPOCHS:
        return _epoch(raw, time_format)
    try:
        if time_format == "iso":
            wall, precision = datetime.fromisoformat(raw), _iso_precision(raw)
        else:
            wall, precision = datetime.strptime(raw, time_format), _pattern_precision(time_format)
    except (ValueError, re.error) as error:
        raise BadTime(f"{raw!r} does not match the chosen time format") from error
    try:
        if wall.tzinfo is not None:
            utc, note = wall.astimezone(UTC), ""
            basis = "utc_in_record" if wall.utcoffset() == timedelta(0) else "offset_in_record"
        else:
            utc, basis, note = _apply_zone(wall, zone)
    except OverflowError as error:
        raise BadTime(f"{raw!r} is outside the range of dates that can be stored") from error
    if precision == "day":
        note = f"{note} Only the date is known, not the time of day.".strip()
    return ParsedTime(utc, precision, basis, note)


@dataclass(frozen=True)
class Stamp:
    """A binary timestamp: how it is written out, and what it means."""

    raw: str
    time: ParsedTime


FILETIME_START = datetime(1601, 1, 1, tzinfo=UTC)
WEBKIT_START = FILETIME_START


def filetime(value: int | None) -> Stamp | None:
    """Windows counts 100 ns steps since 1601, in UTC. 0 and the highest value mean "never"."""
    if not value or value < 0 or value >= 0x7FFF_FFFF_FFFF_FFFF:
        return None
    try:
        utc = FILETIME_START + timedelta(microseconds=value // 10)
    except OverflowError:
        return None
    raw = f"{utc:%Y-%m-%dT%H:%M:%S}.{value % 10_000_000:07d}Z"
    return Stamp(raw, ParsedTime(utc, "100ns", "utc_in_record"))


def _from(start: datetime, microseconds: int, precision: str) -> Stamp | None:
    try:
        utc = start + timedelta(microseconds=microseconds)
    except OverflowError:
        return None
    digits = {"us": 6, "ms": 3, "s": 0}[precision]
    fraction = f".{utc.microsecond:06d}"[: digits + 1] if digits else ""
    return Stamp(f"{utc:%Y-%m-%dT%H:%M:%S}{fraction}Z", ParsedTime(utc, precision, "utc_in_record"))


def webkit(value: int | None) -> Stamp | None:
    """Chrome and Edge count microseconds since 1601, in UTC."""
    return _from(WEBKIT_START, value, "us") if value and value > 0 else None


def unix(value: int | None, precision: str = "s") -> Stamp | None:
    scale = {"s": 1_000_000, "ms": 1000, "us": 1}[precision]
    return _from(START, value * scale, precision) if value and value > 0 else None


def wall_clock(wall: datetime, zone: str | None, precision: str = "s") -> Stamp | None:
    """A local time without an offset. It is placed only when the time zone is known."""
    try:
        utc, basis, note = _apply_zone(wall, zone)
    except (BadTime, OverflowError) as error:
        utc, basis, note = None, "unknown_zone", str(error)
    return Stamp(wall.isoformat(sep=" "), ParsedTime(utc, precision, basis, note))
