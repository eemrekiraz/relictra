"""Shortcuts, jump lists, prefetch files and the recycle bin.

Read with liblnk, libolecf and libscca (Joachim Metz, LGPL). The recycle bin format is small and is
read here.
"""

import re
import struct
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from importlib.metadata import version as package_version
from pathlib import Path

import pylnk
import pyolecf
import pyscca

from .base import About, ParsedEvent, ParseFailure, ParseIssue
from .times import Stamp, filetime

DRIVES = {
    0: "unknown",
    1: "no root",
    2: "removable",
    3: "fixed",
    4: "network",
    5: "optical",
    6: "RAM disk",
}
FAT_START = datetime(1980, 1, 1, tzinfo=UTC)
LNK_HEADER = bytes.fromhex("4c0000000114020000000000c000000000000046")
# The programs whose jump lists investigators ask for most. Others show their number.
APPLICATIONS = {
    "1b4dd67f29cb1962": "Windows Explorer",
    "5f7b5f1e01b83767": "Quick Access",
    "f01b4d95cf55d32a": "Windows Explorer",
    "9b9cdc69c1c24e2b": "Notepad",
    "918e0ecb43d17e23": "Notepad",
    "a7bd71699cd38d1c": "Word 2010",
    "fb3b0dbfee58fac8": "Word 2016",
    "b8ab77100df80ab2": "Excel 2016",
    "d00655d2aa12ff6d": "PowerPoint 2016",
    "12dc1ea8e34b5a6": "Paint",
    "1bc392b8e104a00e": "Remote Desktop",
    "9d1f905ce5044aee": "Edge",
    "5d696d521de238c3": "Chrome",
    "6824f4a902c78fbd": "Firefox",
    # Windows 11, and programs from the Store
    "ccba5a5986c77e43": "Edge",
    "a61657a5e5dfbdc": "Notepad",
    "e5e8d6a9806e3122": "Paint",
    "a52b0784bd667468": "Photos",
    "ae6df75df512bd06": "Media Player",
    "16f2f0042ddbe0e8": "Windows Terminal",
    "590aee7bdd69b59b": "PowerShell",
    "dd7c3b1adb1c168b": "Game Bar",
    "f5096e40dcc7bfaf": "Windows Subsystem for Android",
    "6dcad003123a22fe": "Android Studio",
}


def stamped(stamp: Stamp | None, meaning: str) -> dict:
    return {
        "time_raw": stamp and stamp.raw,
        "time": stamp and stamp.time,
        "time_meaning": meaning if stamp else "",
    }


def compact(values: dict) -> dict:
    return {k: v for k, v in values.items() if v not in (None, "", [], {})}


def _get(item, name: str):
    """libyal raises when a field is present but damaged. The other fields still count."""
    try:
        return getattr(item, name)
    except (OSError, ValueError, OverflowError):
        return None


def link_fields(link) -> dict:
    drive = _get(link, "drive_type")
    serial = _get(link, "drive_serial_number")
    return compact(
        {
            "path": _get(link, "local_path") or _get(link, "network_path"),
            "relative_path": _get(link, "relative_path"),
            "arguments": _get(link, "command_line_arguments"),
            "working_directory": _get(link, "working_directory"),
            "description": _get(link, "description"),
            "drive_type": None if drive is None else DRIVES.get(drive, str(drive)),
            "volume_serial": None if serial is None else f"{serial:08X}",
            "volume_label": _get(link, "volume_label"),
            "machine": _get(link, "machine_identifier"),
            "file_size": _get(link, "file_size"),
            "file_identifier": _get(link, "droid_file_identifier"),
            "volume_identifier": _get(link, "droid_volume_identifier"),
        }
    )


def _link_times(link) -> dict:
    found = {}
    for name in ("creation", "modification", "access"):
        try:
            found[name] = filetime(getattr(link, f"get_file_{name}_time_as_integer")())
        except (OSError, ValueError, OverflowError):
            found[name] = None
    return found


def _is_a_time(stamp) -> bool:
    """FAT stores no times for the top folder of a drive. Windows then says midnight on
    1980-01-01 in local time, which is a filler and not a time."""
    if not stamp:
        return False
    utc = stamp.time.utc
    filler = abs(utc - FAT_START) <= timedelta(hours=14) and utc.minute % 15 == 0
    return not (filler and utc.second == utc.microsecond == 0)


def target_of(fields: dict) -> str:
    return (
        fields.get("path")
        or fields.get("relative_path")
        or fields.get("description")
        or ("an item without a path")
    )


def link_events(link, locator: str, extra: dict, about: About) -> Iterator[ParsedEvent]:
    """The shortcut holds the target's own times as they were when Windows last wrote it."""
    fields = {**extra, **link_fields(link)}
    times = _link_times(link)
    target = target_of(fields)
    payload = {**fields, "target_times": {k: v.raw for k, v in times.items() if v}}
    where = {
        "removable": " on a removable drive",
        "network": " on a network drive",
    }.get(fields.get("drive_type", ""), "")
    shared = {"user_name": about.user_name, "user_sid": about.user_sid, "computer": about.computer}
    known = [(k, times[k]) for k in ("creation", "modification") if _is_a_time(times[k])]
    if not known:
        yield ParsedEvent(
            locator, "shortcut.target", f"Shortcut to {target}{where}", payload, **shared
        )
    for name, stamp in known:
        verb = "created" if name == "creation" else "last changed"
        yield ParsedEvent(
            f"{locator}, target {name} time",
            f"file.{'created' if verb == 'created' else 'changed'}",
            f"File {verb}, says a shortcut to it: {target}{where}",
            {**payload, "stated_time": name},
            **stamped(
                stamp,
                f"When the target was {verb}, as stored in the shortcut. It is not "
                "when the shortcut was used.",
            ),
            **shared,
        )


class LnkParser:
    id = "lnk"
    version = "1"
    engine = f"liblnk {package_version('liblnk-python')}"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        try:
            link = pylnk.open(str(path))
        except OSError as error:
            raise ParseFailure(f"The shortcut cannot be read: {error}") from error
        yield from link_events(link, "shortcut", {}, about)


def _application(filename: str) -> tuple[str, str]:
    number = filename.partition(".")[0].lower()
    return number, APPLICATIONS.get(number.lstrip("0"), f"the application {number}")


class JumpListParser:
    """What a program offers under "Recent". The list keeps when each entry was last used."""

    id = "jumplist"
    version = "1"
    engine = f"libolecf {package_version('libolecf-python')}, {LnkParser.engine}"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        if path.stat().st_size == 0:
            return
        with path.open("rb") as f:
            compound = f.read(8) == bytes.fromhex("d0cf11e0a1b11ae1")
        yield from (self._automatic if compound else self._custom)(path, about)

    def _automatic(self, path: Path, about: About) -> Iterator:
        number, application = _application(about.filename)
        try:
            root = pyolecf.open(str(path)).root_item
            if root is None:  # nothing was ever listed, or the list was cleared
                return
            streams = {i.name: i for i in root.sub_items}
            listed = streams["DestList"]
            data = listed.read(listed.size) if listed.size else b""
        except KeyError as error:
            raise ParseFailure("This is not a jump list: it holds no list of entries.") from error
        except OSError as error:
            raise ParseFailure(f"The jump list cannot be read: {error}") from error
        for entry in _destinations(data):
            if isinstance(entry, ParseIssue):
                yield entry
                continue
            fields = {}
            if (stream := streams.get(f"{entry['entry']:x}")) and stream.size:
                try:
                    link = pylnk.file()
                    link.open_file_object(_Bytes(stream.read(stream.size)))
                    fields = link_fields(link)
                except OSError as error:
                    yield ParseIssue(
                        f"entry {entry['entry']}", f"The shortcut of this entry is damaged: {error}"
                    )
            stamp = entry.pop("stamp")
            target, shown = _named(entry["path"], fields)
            fields = {
                **fields,
                **compact(entry),
                "application_id": number,
                "application": application,
            }
            where = " on a removable drive" if fields.get("drive_type") == "removable" else ""
            yield ParsedEvent(
                f"entry {entry['entry']}",
                "file.used",
                f"Used with {application}: {shown}{where}",
                {**fields, "path": target},
                user_name=about.user_name,
                user_sid=about.user_sid,
                computer=about.computer or entry["machine"],
                **stamped(
                    stamp,
                    "The last time this entry of the jump list was used. Earlier uses "
                    "are only counted.",
                ),
            )

    def _custom(self, path: Path, about: About) -> Iterator:
        number, application = _application(about.filename)
        data = path.read_bytes()
        starts = [m.start() for m in re.finditer(re.escape(LNK_HEADER), data)]
        for n, start in enumerate(starts, 1):
            end = starts[n] if n < len(starts) else len(data)
            try:
                link = pylnk.file()
                link.open_file_object(_Bytes(data[start:end]))
            except OSError as error:
                yield ParseIssue(f"shortcut {n}", f"Damaged: {error}", "skipped")
                continue
            yield from link_events(
                link,
                f"shortcut {n}",
                {"application_id": number, "application": application},
                about,
            )


class _Bytes:
    """libyal reads file objects through read, seek, tell and get_size."""

    def __init__(self, data: bytes):
        self.data, self.at = data, 0

    def read(self, size=-1):
        end = len(self.data) if size is None or size < 0 else self.at + size
        part = self.data[self.at : end]
        self.at += len(part)
        return part

    def seek(self, offset, whence=0):
        self.at = offset + {0: 0, 1: self.at, 2: len(self.data)}[whence]

    def tell(self):
        return self.at

    def get_offset(self):
        return self.at

    def get_size(self):
        return len(self.data)


def _named(listed: str, link: dict) -> tuple[str, str]:
    """The path of an entry and what to call it. Some programs list a number, or a folder by its
    GUID. The shortcut of the entry says what is meant."""
    if listed.startswith("knownfolder:"):
        return (link.get("path") or listed,) * 2
    if re.fullmatch(r"[0-9a-f]{16}", listed) and link.get("path"):
        command = f"{link['path']} {link.get('arguments', '')}".strip()
        return link["path"], link.get("description") or command
    return listed, listed


def _destinations(data: bytes) -> Iterator[dict | ParseIssue]:
    if len(data) < 32:
        return
    form, count = struct.unpack_from("<II", data)
    # Windows 10 and 11 write version 3 and up, with 16 more bytes before the path.
    fixed, tail = (112, 0) if form == 1 else (128, 4)
    at = 32
    for _ in range(count):
        if at + fixed + 2 > len(data):
            yield ParseIssue("list of entries", "The list ends before its last entry.")
            return
        number = struct.unpack_from("<I", data, at + 88)[0]
        used, pin = struct.unpack_from("<Qi", data, at + 100)
        uses = struct.unpack_from("<I", data, at + 116)[0] if form > 1 else None
        length = struct.unpack_from("<H", data, at + fixed)[0] * 2
        text = data[at + fixed + 2 : at + fixed + 2 + length]
        yield {
            "entry": number,
            "stamp": filetime(used),
            "uses": uses,
            "pinned": pin >= 0 or None,
            "machine": data[at + 72 : at + 88].split(b"\0")[0].decode("ascii", "replace"),
            "path": text.decode("utf-16-le", "replace"),
        }
        at += fixed + 2 + length + tail


class PrefetchParser:
    """Windows writes these files to start programs faster. They keep the last eight runs."""

    id = "prefetch"
    version = "1"
    engine = f"libscca {package_version('libscca-python')}"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        try:
            file = pyscca.open(str(path))
            name = file.executable_filename or "an unnamed program"
            files = list(file.filenames)
            runs = []
            for n in range(8 if file.format_version >= 26 else 1):
                if stamp := filetime(file.get_last_run_time_as_integer(n)):
                    runs.append(stamp)
            volumes = [
                compact(
                    {
                        "path": v.device_path,
                        "serial": f"{v.serial_number:08X}",
                        "created": (s := filetime(v.get_creation_time_as_integer())) and s.raw,
                    }
                )
                for v in file.volumes
            ]
        except OSError as error:
            raise ParseFailure(f"The prefetch file cannot be read: {error}") from error
        # The name is cut after 29 characters, so the list of loaded files says more.
        full = next((f for f in files if f.rpartition("\\")[2].startswith(name)), None)
        shown, elsewhere = _place_of(full, files, volumes) if full else (name, None)
        payload = compact(
            {
                "program": name,
                "path": shown,
                "device_path": full,
                "volume_serial": elsewhere,
                "run_count": file.run_count,
                "prefetch_hash": f"{file.prefetch_hash:08X}",
                "volumes": volumes,
                "files_loaded": files[:300],
            }
        )
        if len(files) > 300:
            payload["files_loaded_count"] = len(files)
        if not runs:
            yield ParsedEvent(
                "file",
                "program.run",
                f"Program ran, time not known: {shown}",
                payload,
                computer=about.computer,
            )
        for n, stamp in enumerate(runs, 1):
            yield ParsedEvent(
                f"run {n}",
                "program.run",
                f"Program started: {shown}",
                {**payload, "run": n},
                computer=about.computer,
                **stamped(
                    stamp,
                    "When Windows recorded this start. A prefetch file does not say "
                    "who started the program.",
                ),
            )


def _place_of(path: str, files: list[str], volumes: list[dict]) -> tuple[str, str | None]:
    """The file names volumes, not drive letters. A path on the volume that holds Windows is given
    without it. Any other keeps it, and the serial number of that volume tells which one it is."""
    core = "\\WINDOWS\\SYSTEM32\\NTDLL.DLL"
    windows = next((f[: -len(core)] for f in files if f.upper().endswith(core)), None)
    for volume in volumes:
        if (start := volume.get("path")) and path.startswith(start):
            if start == windows or len(volumes) == 1:
                return path[len(start) :], None
            return path, volume.get("serial")
    return path, None


class RecycleBinParser:
    """The $I files: one for each file that was moved to the recycle bin."""

    id = "recycle_bin"
    version = "1"
    engine = "relictra"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        data = path.read_bytes()
        if len(data) < 28 or (form := struct.unpack_from("<Q", data)[0]) not in (1, 2):
            raise ParseFailure("This is not a recycle bin record.")
        size, deleted = struct.unpack_from("<QQ", data, 8)
        start = 24 if form == 1 else 28
        original = data[start:].decode("utf-16-le", "replace").split("\0")[0]
        yield ParsedEvent(
            "record",
            "file.recycled",
            f"Moved to the recycle bin: {original}",
            {
                "path": original,
                "file_size": size,
                "content_kept_as": re.sub(r"\$I", "$R", about.filename) if about.filename else "",
            },
            user_name=about.user_name,
            user_sid=about.user_sid,
            computer=about.computer,
            **stamped(filetime(deleted), "When the file was moved to the recycle bin."),
        )
