"""Builds small Windows artefacts from made-up content. Everything made here is SYNTHETIC.

The formats are written by hand after their public descriptions, so the tests and the demo image
need no data of a real person.
"""

import codecs
import sqlite3
import struct
from datetime import UTC, datetime, timedelta
from pathlib import Path

EPOCH = datetime(1601, 1, 1, tzinfo=UTC)


def filetime(when: str | datetime | None) -> int:
    if when is None:
        return 0
    if isinstance(when, str):
        when = datetime.fromisoformat(when)
    return (when - EPOCH) // timedelta(microseconds=1) * 10


# Registry hives


class DWord(int):
    pass


def key(when=None, values=None, **keys) -> dict:
    """A registry key: `key(time, {"Name": value}, Sub=key(...))`. Names with spaces: `{**{}}`."""
    return {"when": when, "values": values or {}, "keys": keys}


def tree(paths: dict[str, tuple]) -> dict:
    """{"A\\\\B": (time, {name: value})} as nested keys."""
    root = key("2026-01-01T00:00:00+00:00")
    for path, (when, values) in paths.items():
        here = root
        for name in path.split("\\"):
            here = here["keys"].setdefault(name.replace("|", "\\"), key(when))
        here["when"] = when
        here["values"].update(values)
    return root


def hive(root: dict, name: str = "SYNTHETIC") -> bytes:
    cells = bytearray(32)  # room for the header of the only block

    def cell(data: bytes) -> int:
        at = len(cells)
        size = (len(data) + 4 + 7) // 8 * 8
        cells.extend(struct.pack("<i", -size) + data.ljust(size - 4, b"\0"))
        return at

    def value(name: str, data) -> int:
        if isinstance(data, DWord):
            kind, raw = 4, struct.pack("<I", data)
        elif isinstance(data, bytes):
            kind, raw = 3, data
        else:
            kind, raw = 1, (data + "\0").encode("utf-16-le")
        if len(raw) <= 4:
            size, where = len(raw) | 0x80000000, struct.unpack("<I", raw.ljust(4, b"\0"))[0]
        else:
            size, where = len(raw), cell(raw)
        text = name.encode("latin-1")
        return cell(b"vk" + struct.pack("<HIIIHH", len(text), size, where, kind, 1, 0) + text)

    def write(name: str, k: dict, parent: int, top: bool) -> int:
        text = name.encode("latin-1")
        at = cell(bytes(76 + len(text)))
        subs = [(n, write(n, s, at, False)) for n, s in sorted(
            k["keys"].items(), key=lambda i: i[0].upper()
        )]
        values = [value(n, v) for n, v in k["values"].items()]
        listed = cell(
            b"lf" + struct.pack("<H", len(subs))
            + b"".join(struct.pack("<I4s", o, n[:4].encode("latin-1")) for n, o in subs)
        ) if subs else 0xFFFFFFFF
        held = cell(struct.pack(f"<{len(values)}I", *values)) if values else 0xFFFFFFFF
        data = b"nk" + struct.pack(
            "<HQIIIIIIIIIIIIIIIHH", 0x2C if top else 0x20, filetime(k["when"]), 0, parent,
            len(subs), 0, listed, 0xFFFFFFFF, len(values), held, 0xFFFFFFFF, 0xFFFFFFFF,
            0, 0, 0, 0, 0, len(text), 0,
        ) + text
        cells[at + 4 : at + 4 + len(data)] = data
        return at

    root_at = write("ROOT", root, 0, True)
    size = (len(cells) + 8 + 4095) // 4096 * 4096
    cells.extend(struct.pack("<i", size - len(cells)) + bytes(size - len(cells) - 4))
    cells[:32] = b"hbin" + struct.pack("<IIQQI", 0, size, 0, 0, 0)
    head = b"regf" + struct.pack(
        "<IIQIIIIIII", 1, 1, filetime(root["when"]), 1, 5, 0, 1, root_at, size, 1
    ) + name.encode("utf-16-le")[:64].ljust(64, b"\0")
    head = bytearray(head.ljust(4096, b"\0"))
    total = 0
    for (word,) in struct.iter_unpack("<I", head[:508]):
        total ^= word
    struct.pack_into("<I", head, 508, total)
    return bytes(head + cells)


def user_assist(path: str, when: str, count: int) -> tuple[str, bytes]:
    data = struct.pack("<IIII", 0, count, count, 0).ljust(60, b"\0")
    return codecs.encode(path, "rot13"), data + struct.pack("<QI", filetime(when), 0)


def system_hive(computer="DEMO-PC", zone="Turkey Standard Time", usb=(), extra=None) -> bytes:
    """`usb`: (vendor, product, serial, name, {property: time})"""
    control = "ControlSet001"
    paths = {
        "Select": ("2026-01-01T00:00:00+00:00", {"Current": DWord(1)}),
        f"{control}\\Control\\ComputerName\\ComputerName": (
            "2026-01-10T08:00:00+00:00", {"ComputerName": computer}),
        f"{control}\\Control\\TimeZoneInformation": (
            "2026-01-10T08:00:00+00:00", {"TimeZoneKeyName": zone}),
        **(extra or {}),
    }
    for vendor, product, serial, name, times in usb:
        base = f"{control}\\Enum\\USBSTOR\\Disk&Ven_{vendor}&Prod_{product}&Rev_1.00\\{serial}&0"
        paths[base] = (max(times.values()), {"FriendlyName": name})
        for number, when in times.items():
            paths[f"{base}\\Properties\\{{83da6326-97a6-4088-9453-a1923f573b29}}\\{number}"] = (
                when, {"": struct.pack("<Q", filetime(when))})
    return hive(tree(paths), "SYSTEM")


# Files of a user


def lnk(path: str, *, drive=3, serial=0x1234ABCD, label="", times=(None, None, None), size=0
        ) -> bytes:
    """A shortcut to a file on a local (3) or removable (2) drive."""
    head = bytes.fromhex("4c0000000114020000000000c000000000000046") + struct.pack(
        "<IIQQQIIIHHII", 0x02 | 0x80, 0x20, *map(filetime, times), size, 0, 1, 0, 0, 0, 0
    )
    volume = struct.pack("<IIII", 17 + len(label), drive, serial, 16) + label.encode() + b"\0"
    base = path.encode("cp1252", "replace") + b"\0"
    info = struct.pack(
        "<IIIIII", 28, 1, 28, 28 + len(volume), 0, 28 + len(volume) + len(base)
    ) + volume + base + b"\0"
    return head + struct.pack("<I", len(info) + 4) + info + bytes(4)


def recycled(path: str, when: str, size: int) -> bytes:
    text = path + "\0"
    return struct.pack("<QQQI", 2, size, filetime(when), len(text)) + text.encode("utf-16-le")


def journal(changes) -> bytes:
    """`changes`: (time, name, reasons, entry, parent entry). A folder's name ends with "\\"."""
    out = bytearray()
    for when, name, reasons, entry, parent in changes:
        text = name.rstrip("\\").encode("utf-16-le")
        kind = 0x10 if name.endswith("\\") else 0x20
        size = (60 + len(text) + 7) // 8 * 8
        out += struct.pack(
            "<IHHQQQQIIIIHH", size, 2, 0, entry | 1 << 48, parent | 1 << 48, len(out),
            filetime(when), reasons, 0, 0, kind, len(text), 60,
        ) + text.ljust(size - 60, b"\0")
    return bytes(out)


def _webkit(when: str) -> int:
    return filetime(when) // 10


def chrome_history(path: Path, visits=(), downloads=()) -> Path:
    """`visits`: (time, url, title, transition); `downloads`: (time, target, url, size)"""
    db = sqlite3.connect(path)
    db.executescript(
        "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER,"
        " typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);"
        "CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,"
        " from_visit INTEGER, transition INTEGER, segment_id INTEGER, visit_duration INTEGER);"
        "CREATE TABLE downloads(id INTEGER PRIMARY KEY, current_path TEXT, target_path TEXT,"
        " start_time INTEGER, total_bytes INTEGER, state INTEGER, danger_type INTEGER,"
        " opened INTEGER, referrer TEXT, tab_url TEXT, mime_type TEXT);"
        "CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT);"
    )
    known: dict[str, int] = {}
    for n, (when, url, title, kind) in enumerate(visits, 1):
        if url not in known:
            known[url] = len(known) + 1
            db.execute("INSERT INTO urls VALUES(?,?,?,0,0,0,0)", (known[url], url, title))
        db.execute("UPDATE urls SET visit_count = visit_count + 1 WHERE id = ?", (known[url],))
        db.execute(
            "INSERT INTO visits VALUES(?,?,?,0,?,0,0)", (n, known[url], _webkit(when), kind)
        )
    for n, (when, target, url, size) in enumerate(downloads, 1):
        db.execute(
            "INSERT INTO downloads VALUES(?,?,?,?,?,1,0,0,'',?,'')",
            (n, target, target, _webkit(when), size, url),
        )
        db.execute("INSERT INTO downloads_url_chains VALUES(?,0,?)", (n, url))
    db.commit()
    db.close()
    return path


def empty_jump_list() -> bytes:
    """What Windows leaves behind when a program has nothing under "Recent": a compound file whose
    only entry is its root."""
    none = b"\xff" * 4
    header = (
        bytes.fromhex("d0cf11e0a1b11ae1") + bytes(16)
        + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(10)
        + struct.pack("<IIIIIIIII", 1, 1, 0, 4096, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0, 0)
        + none * 108
    )
    table = struct.pack("<II", 0xFFFFFFFD, 0xFFFFFFFE) + none * 126
    name = "Root Entry".encode("utf-16-le")
    root = name.ljust(64, b"\0") + struct.pack("<HBB", len(name) + 2, 5, 0) + none * 3
    root = root.ljust(116, b"\0") + struct.pack("<III", 0xFFFFFFFE, 0, 0)
    free = (bytes(68) + none * 3).ljust(128, b"\0")
    return header + table + root + free * 3


def _pickled(*values) -> bytes:
    """Bytes and texts are written with their length, numbers as (format, value)."""
    out = b""
    for value in values:
        if isinstance(value, tuple):
            out += struct.pack(*value)
            continue
        data = value if isinstance(value, bytes) else value.encode("utf-16-le")
        out += struct.pack("<i", len(data) if isinstance(value, bytes) else len(value))
        out += data.ljust((len(data) + 3) // 4 * 4, b"\0")
    return out


def chrome_session(pages, command=6, version=1) -> bytes:
    """`pages`: (time, url, title, referrer)"""
    out = b"SNSS" + struct.pack("<i", version)
    for when, url, title, source in pages:
        body = _pickled(
            ("<ii", 7, 0), url.encode(), title, b"state", ("<ii", 0, 0), source.encode(),
            ("<i", 2), url.encode(), ("<iq", 0, _webkit(when)), ("<i", 200),
        )
        body = struct.pack("<I", len(body)) + body
        out += struct.pack("<HB", len(body) + 1, command) + body
    return out


def chrome_cache(folder: Path, entries) -> Path:
    """`entries`: (time, key, content type, size). All hang on the first slot of the index."""
    folder.mkdir(parents=True, exist_ok=True)
    count = len(entries)
    index = bytearray(368 + 4 * 0x10000)
    struct.pack_into("<I", index, 0, 0xC103CAC3)
    struct.pack_into("<I", index, 28, 0x10000)
    struct.pack_into("<I", index, 368, 2 << 28 | 1 << 31 | 1 << 16)
    slots, heads = bytearray(256 * count), bytearray(1024 * count)
    for n, (when, key, kind, *page) in enumerate(entries):
        head = bytes(28) + f"HTTP/1.1 200\0content-type: {kind}\0\0".encode()
        heads[1024 * n : 1024 * n + len(head)] = head
        after = 2 << 28 | 1 << 31 | 1 << 16 | n + 1 if n + 1 < count else 0
        struct.pack_into("<III", slots, 256 * n, 0, after, 1 << 28 | 1 << 31)
        struct.pack_into("<Qi", slots, 256 * n + 24, _webkit(when), len(key))
        struct.pack_into("<ii", slots, 256 * n + 40, len(head), *(page or [99]))
        struct.pack_into("<I", slots, 256 * n + 56, 3 << 28 | 1 << 31 | 2 << 16 | n)
        slots[256 * n + 96 : 256 * n + 96 + len(key)] = key.encode()
    start = struct.pack("<I", 0xC104CAC3).ljust(8192, b"\0")
    used = _webkit("2026-03-12T12:30:00Z")
    (folder / "data_0").write_bytes(start + struct.pack("<Q", used).ljust(36, b"\0"))
    (folder / "data_1").write_bytes(start + slots)
    (folder / "data_2").write_bytes(start + heads)
    (folder / "index").write_bytes(index)
    return folder / "index"
