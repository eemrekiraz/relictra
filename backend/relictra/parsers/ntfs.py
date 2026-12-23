"""The NTFS master file table ($MFT) and change journal ($UsnJrnl:$J).

The file table is read with the open-source `mft` library (Rust, github.com/omerbenamram). The
journal format is documented by Microsoft (USN_RECORD_V2 and V3) and is read here.
"""

import re
import struct
from collections.abc import Callable, Iterator
from functools import cache
from importlib.metadata import version as package_version
from pathlib import Path

import mft

from .base import About, ParsedEvent, ParseFailure, ParseIssue
from .scope import LEFT_OUT, of_interest
from .shell import compact, stamped
from .times import ParsedTime, Stamp, filetime

ROOT = 5
LOST = "(folder no longer known)"


def _stamp(moment) -> Stamp | None:
    if moment is None or moment.year <= 1601:
        return None
    return Stamp(f"{moment:%Y-%m-%dT%H:%M:%S.%f}Z", ParsedTime(moment, "us", "utc_in_record"))


def _origin(content: bytes) -> dict:
    """The mark that browsers and mail programs put on files from outside."""
    text = content.decode("utf-8", "replace")
    found = dict(re.findall(r"^(ZoneId|ReferrerUrl|HostUrl)=(.*?)\r?$", text, re.MULTILINE))
    return compact(
        {
            "zone": found.get("ZoneId"),
            "referrer": found.get("ReferrerUrl"),
            "url": found.get("HostUrl"),
        }
    )


def _last(path: str) -> str:
    return re.split(r"[\\/]", path)[-1].lower()


class MftParser:
    id = "mft"
    version = "1"
    engine = f"mft {package_version('mft')}"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        everything = config.get("files") == "all"
        try:
            table = mft.PyMftParser(str(path))
            entries = table.entries()
        except (RuntimeError, OSError, ValueError) as error:
            raise ParseFailure(f"The file table cannot be read: {error}") from error
        left_out = unreadable = unnamed = 0
        of_windows, lost = set(), []
        for n, entry in enumerate(entries):
            if n % 5000 == 0 and about.cancelled():
                return
            if isinstance(entry, Exception):
                unreadable += 1
                continue
            if entry.base_entry_id:
                continue  # a continuation of another entry, which the library follows itself
            try:
                name = entry.full_path
                if not name or name == "[UNKNOWN]":
                    unnamed += 1
                    continue
                if entry.is_dir and entry.is_allocated:
                    continue
                if not of_interest(name, everything):
                    left_out += 1
                    if entry.is_allocated:
                        of_windows.add(_last(name))
                    continue
                if not everything and name.startswith("[Orphaned]"):
                    lost.append(entry)
                    continue
                name = about.drive + name.replace("/", "\\").replace("[Orphaned]", LOST)
                yield from self._entry(entry, name, about)
            except (RuntimeError, OSError, ValueError) as error:
                yield ParseIssue(f"entry {entry.entry_id}", f"Damaged: {error}", "skipped")
        # Old copies of files of Windows and its programs, left by updates
        for entry in lost:
            if _last(entry.full_path) in of_windows:
                left_out += 1
                continue
            name = about.drive + entry.full_path.replace("/", "\\").replace("[Orphaned]", LOST)
            yield from self._entry(entry, name, about)
        if unreadable:
            yield ParseIssue(
                "file table", f"{unreadable:,} entries are damaged or were never used.", "note"
            )
        if unnamed:
            yield ParseIssue("file table", f"{unnamed:,} entries hold no name any more.", "note")
        if left_out:
            yield ParseIssue("file table", LEFT_OUT.format(count=left_out), "note")

    def _entry(self, entry, name: str, about: About) -> Iterator[ParsedEvent]:
        standard = first_name = None
        origin, streams = {}, []
        for attribute in entry.attributes():
            if isinstance(attribute, Exception):
                continue
            code = attribute.type_code
            if code == 0x10 and standard is None:
                standard = attribute.attribute_content
            elif code == 0x30 and first_name is None:
                first_name = attribute.attribute_content
            elif code == 0x80 and attribute.name:
                streams.append(attribute.name)
                if attribute.name == "Zone.Identifier":
                    content = getattr(attribute.attribute_content, "data", None)
                    origin = _origin(bytes(content)) if content else {}
        if standard is None:
            return
        made, changed = _stamp(standard.created), _stamp(standard.modified)
        entry_changed = _stamp(standard.mft_modified)
        named = first_name and _stamp(first_name.created)
        payload = compact(
            {
                "path": name,
                "entry": entry.entry_id,
                "sequence": entry.sequence,
                "file_size": entry.file_size,
                "deleted": not entry.is_allocated or None,
                "folder": entry.is_dir or None,
                "created": made and made.raw,
                "changed": changed and changed.raw,
                "entry_changed": entry_changed and entry_changed.raw,
                "name_created": named and named.raw,
                "streams": streams,
                "came_from": origin,
            }
        )
        locator = f"entry {entry.entry_id}-{entry.sequence}"
        gone = " (since deleted)" if payload.get("deleted") else ""

        def event(part, type_, summary, stamp, meaning):
            return ParsedEvent(
                f"{locator}, {part}",
                type_,
                summary,
                {**payload, "stated_time": part},
                computer=about.computer,
                **stamped(stamp, meaning),
            )

        yield event(
            "created",
            "file.created",
            f"File created{gone}: {name}",
            made,
            "When the file was created on this volume, as the file system states it. Copying "
            "gives a file a new time, and programs can set it.",
        )
        if changed and made and changed.time.utc != made.time.utc:
            older = changed.time.utc < made.time.utc
            yield event(
                "changed",
                "file.changed",
                f"File content last changed{gone}: {name}",
                changed,
                "When the content was last changed, as the file system states it."
                + (
                    " It is older than the creation time, which is usual for a copied file."
                    if older
                    else ""
                ),
            )
        if gone:
            yield event(
                "entry changed",
                "file.deleted_entry",
                f"Deleted file found: {name}",
                entry_changed,
                "When the file's entry last changed before it was read. That is often the "
                "deletion, but the file table does not say so.",
            )
        if origin:
            source = origin.get("url") or origin.get("referrer")
            yield event(
                "origin",
                "file.downloaded",
                f"File marked as coming from outside: {name}{f', from {source}' if source else ''}",
                made,
                "When the file was created. The mark itself has no time.",
            )


# The change journal

CREATED, DELETED, OLD_NAME, NEW_NAME, CLOSED = 0x100, 0x200, 0x1000, 0x2000, 0x80000000
CONTENT = 0x1 | 0x2 | 0x4
REASONS = {
    0x1: "content overwritten",
    0x2: "content added",
    0x4: "content cut",
    0x10: "stream overwritten",
    0x20: "stream added",
    0x40: "stream cut",
    0x100: "created",
    0x200: "deleted",
    0x400: "extended attributes changed",
    0x800: "permissions changed",
    0x1000: "old name",
    0x2000: "new name",
    0x8000: "times or attributes changed",
    0x10000: "hard link changed",
    0x200000: "stream changed",
    0x80000000: "closed",
}
PAGE = 4096
BLOCK = 1 << 20


def folders_of(table: Path) -> Callable[[int, int], str | None]:
    """Finds the folder that a journal record names by number, with the file table's help."""
    parser = mft.PyMftParser(str(table))
    known: dict[tuple[int, int], str | None] = {}

    def find(number: int, sequence: int) -> str | None:
        if number == ROOT:
            return ""
        key = (number, sequence)
        if key not in known:
            known[key] = None
            try:
                entry = parser.get_entry(number)
                # Deleting a folder raises its number by one. Any other number is a newer folder.
                if entry.sequence == sequence or (
                    not entry.is_allocated and entry.sequence == sequence + 1
                ):
                    known[key] = (entry.full_path or "").replace("/", "\\") or None
            except (RuntimeError, OSError, ValueError):
                pass
        return known[key]

    return find


class JournalParser:
    id = "usn_journal"
    version = "1"
    engine = "relictra"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        everything = config.get("files") == "all"
        folder = about.folder and _with_deleted_folders(about.folder, path, about)
        started: set[int] = set()
        renamed: dict[int, str] = {}
        left_out = 0
        for record in _records(path, about):
            if isinstance(record, ParseIssue):
                yield record
                continue
            usn, file, parent, moment, reason, attributes, name = record
            place = folder(*parent) if folder else None
            inner = f"{place}\\{name}" if place else name
            full = about.drive + inner if place is not None else name
            events = []
            if reason & CREATED and file not in started:
                started.add(file)
                events.append(("file.created", f"File created: {full}"))
            if reason & OLD_NAME:
                renamed[file] = full
            if reason & NEW_NAME and not reason & CLOSED:
                old = renamed.pop(file, None)
                events.append(("file.renamed", f"File renamed: {old or 'unknown name'} to {full}"))
            else:
                old = None
            if reason & DELETED:
                events.append(("file.deleted", f"File deleted: {full}"))
            elif (
                reason & CLOSED and reason & CONTENT and not reason & CREATED and place is not None
            ):
                events.append(("file.changed", f"File content changed: {full}"))
            if reason & CLOSED:
                started.discard(file)
            if not events or attributes & 0x10 and events[0][0] == "file.changed":
                continue
            wanted = (
                place is None
                or of_interest(inner, everything)
                or (old and of_interest(old.removeprefix(about.drive), everything))
            )
            if not wanted:
                left_out += len(events)
                continue
            for type_, summary in events:
                yield ParsedEvent(
                    f"record {usn}, {type_.partition('.')[2]}",
                    type_,
                    summary,
                    compact(
                        {
                            "path": full,
                            "old_path": old,
                            "name": name,
                            "folder_known": place is not None,
                            "folder": bool(attributes & 0x10) or None,
                            "entry": file & 0xFFFF_FFFF_FFFF,
                            "sequence": file >> 48,
                            "usn": usn,
                            "reasons": [t for bit, t in REASONS.items() if reason & bit],
                        }
                    ),
                    record_id=str(usn),
                    computer=about.computer,
                    **stamped(
                        filetime(moment),
                        "When the file system wrote this change to its "
                        "journal. The journal does not say who did it.",
                    ),
                )
        if left_out:
            yield ParseIssue(
                "journal",
                LEFT_OUT.format(count=left_out).replace("files", "changes to files", 1),
                "note",
            )


def _with_deleted_folders(
    find: Callable[[int, int], str | None], path: Path, about: About
) -> Callable[[int, int], str | None]:
    """The file table forgets a deleted folder. The journal holds its name and its own folder."""
    gone = {}
    for record in _records(path, about):
        if not isinstance(record, ParseIssue) and record[5] & 0x10:
            _, file, parent, *_, name = record
            gone[file & 0xFFFF_FFFF_FFFF, file >> 48] = (name, parent)

    @cache
    def look(number: int, sequence: int) -> str | None:
        key, names = (number, sequence), []
        while (place := find(*key)) is None or place.startswith("[Orphaned]"):
            if key not in gone or len(names) > 255:
                return None
            name, key = gone[key]
            names.append(name)
        return "\\".join([*filter(None, [place]), *reversed(names)])

    return look


def _records(path: Path, about: About) -> Iterator[tuple | ParseIssue]:
    damaged = 0
    with path.open("rb") as f:
        rest = b""
        while block := f.read(BLOCK):
            if about.cancelled():
                return
            data, rest = rest + block, b""
            at = 0
            while at + 60 <= len(data):
                size, major = struct.unpack_from("<IH", data, at)
                if size == 0:
                    at = (at // 8 + 1) * 8 if any(data[at : at + 8]) else _next_used(data, at)
                    continue
                if not 60 <= size <= 1024 or size % 8 or major not in (2, 3):
                    damaged += 1
                    at += 8
                    continue
                if at + size > len(data):
                    break
                yield _record(data, at, major)
                at += size
            rest = data[at:]
    if damaged > 1:
        yield ParseIssue("journal", f"{damaged:,} places hold no readable record.", "warning")


def _next_used(data: bytes, at: int) -> int:
    match = re.compile(rb"[^\0]").search(data, at)
    return match.start() // 8 * 8 if match else len(data)


def _record(data: bytes, at: int, major: int) -> tuple:
    if major == 2:
        file, parent, usn, moment, reason, _, _, attributes, length, start = struct.unpack_from(
            "<QQQQIIIIHH", data, at + 8
        )
    else:
        file, _, parent, _, usn, moment, reason, _, _, attributes, length, start = (
            struct.unpack_from("<QQQQQQIIIIHH", data, at + 8)
        )
    name = data[at + start : at + start + length].decode("utf-16-le", "replace")
    return (usn, file, (parent & 0xFFFF_FFFF_FFFF, parent >> 48), moment, reason, attributes, name)
