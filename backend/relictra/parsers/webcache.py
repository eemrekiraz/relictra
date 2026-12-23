"""WebCacheV01.dat: the history of Internet Explorer and of Edge before 2020.

Windows itself writes to it too, on Windows 11 as well: a file opened from Explorer is listed there
like a page that was visited. The tables are described by the libesedb and Plaso projects.
"""

import re
from collections import defaultdict
from collections.abc import Iterator
from datetime import datetime, timedelta
from urllib.parse import unquote

from .base import About, ParsedEvent, ParseIssue
from .browser import _shown, _site
from .shell import compact, stamped
from .times import filetime, wall_clock

VISIT = (
    "The last time this address was opened. Earlier visits are only counted. Programs that show "
    "web pages inside their own windows use the same history."
)
FILE = (
    "The last time Windows added this file to the web history, which it does when a file is opened "
    "from Explorer and by some programs."
)
LISTS = re.compile(r"MSHist01(\d{8})(\d{8})")


def web_cache(tables: dict, about: About) -> Iterator:
    kept = []
    for row in _rows("Containers", tables["Containers"], ("ContainerId", "Name", "Directory")):
        if isinstance(row, ParseIssue):
            yield row
        else:
            kept.append(row)
    # The main lists first. Those for a day or a week repeat them and add earlier visits.
    kept.sort(key=lambda r: (0 if r["Name"] == "History" else 2 if _week(r["Name"]) else 1))
    seen: dict[str, list[datetime]] = defaultdict(list)
    unfinished = 0
    for container in kept:
        name, number = container["Name"] or "", container["ContainerId"]
        table = tables.get(f"Container_{number}")
        if table is None or not (name in ("History", "iedownload") or LISTS.match(name)):
            continue
        old_edge = "microsoftedge" in (container["Directory"] or "").lower()
        browser = "Edge (before 2020)" if old_edge else "Internet Explorer"
        wanted = ("EntryId", "Url", "AccessedTime", "ModifiedTime", "AccessCount")
        for row in _rows(f"list {number}", table, (*wanted, "ResponseHeaders")):
            if isinstance(row, ParseIssue):
                yield row
                continue
            locator = f"list {number} ({name}), entry {row['EntryId']}"
            if name == "iedownload":
                event = _download(row, locator, browser, about)
                unfinished += event is None
            else:
                event = _visit(row, locator, browser, name, seen, about)
            if event:
                yield event
    if unfinished:
        yield ParseIssue(
            "downloads",
            f"Entries that name no file, such as downloads that did not begin: {unfinished:,}.",
            "note",
        )


def _visit(row, locator, browser, name, seen, about) -> ParsedEvent | None:
    if not (address := _address(row["Url"] or "")):
        return None
    shown, file = address
    week = _week(name)
    if week:  # Its other time says when the list was made
        moment = filetime(row["ModifiedTime"] or 0)
        stamp = moment and wall_clock(moment.time.utc.replace(tzinfo=None), about.zone, "ms")
    else:
        stamp = filetime(row["AccessedTime"] or 0)
    if stamp and (at := stamp.time and stamp.time.utc):
        if any(abs(at - other) < timedelta(seconds=1) for other in seen[shown]):
            return None
        seen[shown].append(at)
    meaning = FILE if file else VISIT
    if name != "History":
        span = "week" if week else "day"
        meaning = meaning.replace("The last time", f"The last time in that {span}")
    if week:
        meaning += " This list holds local time."
    return ParsedEvent(
        locator,
        "file.opened" if file else "web.visit",
        f"File opened: {shown}" if file else f"Visited {_shown(shown, None)}",
        compact(
            {
                "path" if file else "url": shown,
                "site": None if file else _site(shown),
                "browser": browser,
                "times_counted": row["AccessCount"],
            }
        ),
        computer=about.computer,
        user_name=about.user_name,
        user_sid=about.user_sid,
        **stamped(stamp, meaning),
    )


def _download(row, locator, browser, about) -> ParsedEvent | None:
    text = (row["ResponseHeaders"] or b"").decode("utf-16-le", "replace")
    parts = re.findall(r"[^\0-\x1f\ufffd]{4,}", text)
    if len(parts) < 2 or not re.match(r"[A-Za-z]:\\|\\\\", parts[-1]):
        return None
    path, url = parts[-1], parts[-2]
    pages = [p for p in parts[:-2] if re.match(r"https?://", p)]
    return ParsedEvent(
        locator,
        "web.download",
        f"Downloaded {path} from {url}",
        compact(
            {
                "path": path,
                "url": url,
                "page": pages[0] if pages else None,
                "site": _site(url),
                "browser": browser,
            }
        ),
        computer=about.computer,
        user_name=about.user_name,
        user_sid=about.user_sid,
        **stamped(filetime(row["AccessedTime"] or 0), "When the browser last wrote this download."),
    )


def _address(entry: str) -> tuple[str, bool] | None:
    """The address without the account in front of it, and whether it is a file."""
    if match := re.match(r"(?:Visited|:\d{16}): [^@]*@(.*)", entry, re.DOTALL):
        entry = match[1]
    if not entry or entry.startswith(":Host:"):
        return None
    if match := re.match(r"file:(/*)(.*)", entry, re.IGNORECASE | re.DOTALL):
        path = unquote(match[2]).replace("/", "\\")
        return (path if re.match(r"[A-Za-z]:", path) else f"\\\\{path}"), True
    return entry, False


def _week(name: str | None) -> bool:
    if not (match := LISTS.match(name or "")):
        return False
    first, last = (datetime.strptime(part, "%Y%m%d") for part in match.groups())
    return last - first > timedelta(days=1)


def _rows(label: str, table, names: tuple[str, ...]) -> Iterator[dict | ParseIssue]:
    columns = {c.name: n for n, c in enumerate(table.columns)}
    for n in range(table.number_of_records):
        row = dict.fromkeys(names)
        try:
            record = table.get_record(n)
            for name in names:
                if (at := columns.get(name)) is None:
                    continue
                if name in ("Url", "Name", "Directory"):
                    row[name] = record.get_value_data_as_string(at)
                elif name == "ResponseHeaders":
                    row[name] = _long(record, at)
                else:
                    row[name] = record.get_value_data_as_integer(at)
        except (OSError, ValueError, OverflowError) as error:
            yield ParseIssue(f"{label}, record {n}", f"Damaged: {error}", "skipped")
            continue
        yield row


def _long(record, at: int) -> bytes | None:
    if record.is_long_value(at):
        return record.get_value_data_as_long_value(at).get_data()
    return record.get_value_data(at)
