"""CSV, JSON and JSON Lines. The analyst says which field is what; nothing is assumed silently."""

import csv
import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from itertools import islice
from pathlib import Path

from .base import About, Fields, ParsedEvent, ParseFailure, ParseIssue
from .times import EPOCHS, BadTime, parse_time

SAMPLE_ROWS = 20
MAX_JSON_BYTES = 200 * 1024 * 1024
MAX_FIELD_CHARS = 16 * 1024 * 1024
ENCODINGS = ("auto", "utf-8", "utf-16", "cp1254", "cp1252")
csv.field_size_limit(MAX_FIELD_CHARS)


def _encoding(path: Path, chosen: str) -> str:
    if chosen != "auto":
        return "utf-8-sig" if chosen == "utf-8" else chosen
    with path.open("rb") as f:
        return "utf-16" if f.read(2) in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"


@contextmanager
def _open_text(path: Path, encoding: str):
    try:
        with path.open(encoding=_encoding(path, encoding), newline="") as f:
            yield f
    except UnicodeError as error:
        raise ParseFailure(
            "The text is not in the expected encoding. Choose the encoding and try again."
        ) from error


def _delimiter(path: Path, encoding: str) -> str:
    with _open_text(path, encoding) as f:
        lines = list(islice((line for line in f if line.strip()), SAMPLE_ROWS))
    scores = {}
    for d in ",;\t|":
        rows = list(csv.reader(lines, delimiter=d))
        width = len(rows[0]) if rows else 0
        scores[d] = (sum(len(r) == width for r in rows) if width > 1 else 0, width)
    best = max(scores, key=lambda d: scores[d])
    return best if scores[best][0] else ","


def flatten(value: dict, prefix: str = "") -> dict[str, object]:
    flat = {}
    for key, item in value.items():
        name = f"{prefix}{key}"
        if isinstance(item, dict) and item:
            flat |= flatten(item, f"{name}.")
        else:
            flat[name] = item
    return flat


def as_text(value) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


# Each reader yields (locator, flat fields, original record) or a ParseIssue.


def _read_csv(path: Path, encoding: str):
    delimiter = _delimiter(path, encoding)
    with _open_text(path, encoding) as f:
        reader = csv.reader(f, delimiter=delimiter)
        header: list[str] | None = None
        line = 1
        while True:
            try:
                row = next(reader)
            except StopIteration:
                return
            except csv.Error as error:
                yield ParseIssue(f"line {line}", f"Not readable as CSV: {error}", "skipped")
                line = reader.line_num + 1
                continue
            start, line = line, reader.line_num + 1
            if not row:
                continue
            if header is None:
                header = _unique(row)
                continue
            fields = dict(zip(header, row, strict=False))
            if len(row) > len(header):
                fields["(extra fields)"] = delimiter.join(row[len(header):])
            yield f"line {start}", fields, dict(fields)
            if len(row) != len(header):
                yield ParseIssue(
                    f"line {start}", f"Expected {len(header)} fields but found {len(row)}."
                )


def _unique(names: list[str]) -> list[str]:
    seen: dict[str, int] = {}
    result = []
    for position, name in enumerate(names, 1):
        name = name.strip() or f"column {position}"
        seen[name] = seen.get(name, 0) + 1
        result.append(name if seen[name] == 1 else f"{name} ({seen[name]})")
    return result


def _read_jsonl(path: Path, encoding: str):
    with _open_text(path, encoding) as f:
        for number, line in enumerate(f, 1):
            if not line.strip():
                continue
            locator = f"line {number}"
            try:
                record = json.loads(line)
            except (ValueError, RecursionError) as error:
                yield ParseIssue(locator, f"Not valid JSON: {error}", "skipped")
                continue
            if not isinstance(record, dict):
                yield ParseIssue(locator, "Not a JSON object, so it has no fields.", "skipped")
                continue
            yield locator, flatten(record), record


def _read_json(path: Path, encoding: str):
    if path.stat().st_size > MAX_JSON_BYTES:
        raise ParseFailure("This JSON document is over 200 MB. Convert it to JSON Lines first.")
    with _open_text(path, encoding) as f:
        try:
            document = json.load(f)
        except (ValueError, RecursionError) as error:
            raise ParseFailure(f"Not valid JSON: {error}") from error
    prefix = ""
    if isinstance(document, dict):
        lists = [
            k for k, v in document.items()
            if isinstance(v, list) and any(isinstance(i, dict) for i in v)
        ]
        if len(lists) > 1:
            raise ParseFailure(
                f"Several lists of records were found ({', '.join(lists)}). "
                "Add each one as its own file."
            )
        prefix, document = (lists[0], document[lists[0]]) if lists else ("", [document])
    if not isinstance(document, list):
        raise ParseFailure("The document holds no list of records.")
    for index, record in enumerate(document):
        locator = f"{prefix}[{index}]"
        if isinstance(record, dict):
            yield locator, flatten(record), record
        else:
            yield ParseIssue(locator, "Not a JSON object, so it has no fields.", "skipped")


READERS = {"csv": _read_csv, "json": _read_json, "jsonl": _read_jsonl}


class TabularParser:
    version = "1"
    engine = "relictra"

    def __init__(self, id: str):
        self.id = id
        self._read = READERS[id]

    def fields(self, path: Path, encoding: str = "auto") -> Fields:
        columns: dict[str, None] = {}
        rows = []
        for item in islice(self._read(path, encoding), SAMPLE_ROWS * 5):
            if isinstance(item, ParseIssue):
                continue
            columns |= dict.fromkeys(item[1])
            rows.append(item[1])
            if len(rows) == SAMPLE_ROWS:
                break
        if not rows:
            raise ParseFailure("No records were found in this file.")
        names = list(columns)
        table = [[as_text(row.get(name))[:200] for name in names] for row in rows]
        return Fields(names, table, suggest(names, table))

    def parse(
        self, path: Path, config: dict, about: About = About()
    ) -> Iterator[ParsedEvent | ParseIssue]:
        m = config
        for item in self._read(path, m.get("encoding", "auto")):
            if isinstance(item, ParseIssue):
                yield item
                continue
            locator, fields, record = item

            def value(role, fields=fields):
                column = m.get(f"{role}_column")
                return as_text(fields.get(column)).strip() or None if column else None

            raw = value("time")
            time = issue = None
            if m.get("time_column"):
                try:
                    time = parse_time(raw or "", m["time_format"], m.get("time_zone"))
                except BadTime as error:
                    issue = ParseIssue(locator, f"No usable time: {error}")
            yield ParsedEvent(
                locator=locator,
                event_type="imported.record",
                event_code=value("type"),
                summary=value("summary") or _describe(fields, m.get("time_column")),
                payload=record,
                time_raw=raw,
                time=time,
                time_meaning=f"Field {m['time_column']!r}" if m.get("time_column") else "",
                user_name=value("user"),
                computer=value("computer"),
            )
            if issue:
                yield issue


def _describe(fields: dict, skip: str | None) -> str:
    parts = [f"{k}={as_text(v)}" for k, v in fields.items() if k != skip and v not in (None, "")]
    return ", ".join(parts) or "Record with no other fields"


# Suggestions are shown in the form for the analyst to confirm. They are never applied silently.

NAMES = {
    "time_column": r"time|date|zaman|tarih|\bts\b|@timestamp|created",
    "type_column": r"event.?type|event.?id|action|^event$|operation|^op$|^type$|işlem|olay",
    "summary_column": r"message|summary|description|details?$|mesaj|açıklama",
    "user_column": r"user|account|actor|kullanıcı",
    "computer_column": r"computer|host|machine|device.?name|bilgisayar",
}


def suggest(columns: list[str], rows: list[list[str]]) -> dict:
    result: dict = {}
    samples = {c: [r[i] for r in rows if r[i].strip()] for i, c in enumerate(columns)}
    named = [c for c in columns if re.search(NAMES["time_column"], c, re.I)]
    for column in [*named, *(c for c in columns if c not in named)]:
        if found := guess_time_format(samples[column], named=column in named):
            result |= {"time_column": column, "time_format": found}
            break
    else:
        result |= {"time_column": named[0] if named else None, "time_format": None}
    for role, pattern in NAMES.items():
        if role != "time_column":
            result[role] = next(
                (c for c in columns
                 if c != result["time_column"] and re.search(pattern, c, re.I)), None
            )
    return result


def guess_time_format(values: list[str], named: bool = True) -> str | None:
    """A format every sample fits, or None when the samples leave more than one reading open."""

    def fits(time_format: str) -> bool:
        try:
            return all(parse_time(v, time_format, "UTC") for v in values)
        except BadTime:
            return False

    if not values:
        return None
    if all(re.fullmatch(r"\d{10}(\.\d+)?|\d{13}|\d{16}", v) for v in values):
        lengths = {len(v.split(".")[0]) for v in values}
        if not named or len(lengths) != 1:
            return None
        return dict(zip((10, 13, 16), EPOCHS, strict=True))[lengths.pop()]
    if all(re.match(r"\d{4}-\d\d-\d\d", v) for v in values) and fits("iso"):
        return "iso"
    clocks = ("", " %H:%M", " %H:%M:%S", " %H:%M:%S.%f", " %I:%M:%S %p", " %I:%M %p")
    for clock in clocks:
        if fits(f"%d.%m.%Y{clock}"):  # dotted dates are written day first
            return f"%d.%m.%Y{clock}"
        readings = [p for p in (f"%d/%m/%Y{clock}", f"%m/%d/%Y{clock}") if fits(p)]
        if len(readings) == 1:
            return readings[0]
        if readings:
            return None  # 05/01 could be January or May
    return None
