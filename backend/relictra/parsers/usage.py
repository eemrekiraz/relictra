"""ESE databases: which program used the network, by the hour (SRUDB.dat), and the web history of
Windows (WebCacheV01.dat, read in webcache.py). Also device installation (setupapi.dev.log).
The databases are read with libesedb (Joachim Metz, LGPL)."""

import re
import struct
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from importlib.metadata import version as package_version
from pathlib import Path

import pyesedb

from .base import About, ParsedEvent, ParseFailure, ParseIssue
from .shell import compact, stamped
from .times import ParsedTime, Stamp, wall_clock
from .webcache import web_cache

TRAFFIC = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"
OLE_START = datetime(1899, 12, 30, tzinfo=UTC)


def _sid(data: bytes) -> str:
    count = data[1]
    parts = struct.unpack_from(f"<{count}I", data, 8)
    return "-".join(["S", str(data[0]), str(int.from_bytes(data[2:8], "big")), *map(str, parts)])


class UsageParser:
    id = "esedb"
    version = "1"
    engine = f"libesedb {package_version('libesedb-python')}"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        try:
            database = pyesedb.open(str(path))
            tables = {t.name: t for t in database.tables}
        except OSError as error:
            raise ParseFailure(f"The database cannot be opened: {error}") from error
        if "Containers" in tables:
            yield from web_cache(tables, about)
            return
        if TRAFFIC not in tables or "SruDbIdMapTable" not in tables:
            yield ParseIssue(
                "database",
                "This ESE database holds no network usage and no web history. RELICTRA reads "
                "SRUDB.dat and WebCacheV01.dat.",
                "skipped",
            )
            return
        names = self._names(tables["SruDbIdMapTable"])
        table = tables[TRAFFIC]
        columns = {c.name: n for n, c in enumerate(table.columns)}
        for n in range(table.number_of_records):
            try:
                record = table.get_record(n)
                at = struct.unpack("<d", record.get_value_data(columns["TimeStamp"]))[0]
                app = names.get(record.get_value_data_as_integer(columns["AppId"]))
                user = names.get(record.get_value_data_as_integer(columns["UserId"]))
                sent = record.get_value_data_as_integer(columns["BytesSent"]) or 0
                received = record.get_value_data_as_integer(columns["BytesRecvd"]) or 0
                number = record.get_value_data_as_integer(columns["AutoIncId"])
            except (OSError, struct.error, TypeError, KeyError) as error:
                yield ParseIssue(f"record {n}", f"Damaged: {error}", "skipped")
                continue
            moment = OLE_START + timedelta(seconds=round(at * 86400))
            path = app and re.sub(r"^\\Device\\HarddiskVolume\d+", "", app, flags=re.IGNORECASE)
            # A record without a program and a user counts everything on one network.
            total = not app and not user
            shown = path or ("all programs together" if total else "a program without a name")
            sid = user if user and user.startswith("S-1-") else None
            yield ParsedEvent(
                f"network record {number}",
                "network.usage",
                f"Network used by {shown}: {_size(sent)} sent, {_size(received)} received",
                compact({"path": path, "programs": "all together" if total else None})
                | {"bytes_sent": sent, "bytes_received": received, "record": number},
                computer=about.computer,
                user_sid=sid,
                user_name=about.names.get(sid or ""),
                **stamped(
                    Stamp(f"{moment:%Y-%m-%dT%H:%M:%S}Z", ParsedTime(moment, "s", "utc_in_record")),
                    "When Windows saved this count, about once an hour. The "
                    "traffic came before it.",
                ),
            )

    def _names(self, table) -> dict[int, str]:
        columns = {c.name: n for n, c in enumerate(table.columns)}
        found = {}
        for n in range(table.number_of_records):
            try:
                record = table.get_record(n)
                kind = record.get_value_data_as_integer(columns["IdType"])
                number = record.get_value_data_as_integer(columns["IdIndex"])
                data = record.get_value_data(columns["IdBlob"])
            except OSError:
                continue
            if data:
                found[number] = (
                    _sid(data)
                    if kind == 3 and len(data) >= 8
                    else data.decode("utf-16-le", "replace").rstrip("\0")
                )
        return found


def _size(count: float) -> str:
    for unit in ("bytes", "KB", "MB", "GB"):
        if count < 1024 or unit == "GB":
            return f"{count:,.0f} {unit}" if unit == "bytes" else f"{count:,.1f} {unit}"
        count /= 1024
    raise AssertionError


class DeviceLogParser:
    """setupapi.dev.log: a line for each device that Windows set up, in local time."""

    id = "setupapi"
    version = "1"
    engine = "relictra"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        section = None
        with path.open(encoding="utf-8", errors="replace") as f:
            for number, line in enumerate(f, 1):
                if found := re.match(r">>>\s+\[(.+?) - (.+)\]\s*$", line):
                    section = found[1], found[2]
                elif section and (
                    found := re.match(
                        r">>>\s+Section start (\d{4}/\d\d/\d\d \d\d:\d\d:\d\d\.\d{3})", line
                    )
                ):
                    action, device = section
                    section = None
                    if not re.match(
                        r"(USBSTOR|USB|SWD\\WPDBUSENUM|STORAGE\\VOLUME)", device, re.IGNORECASE
                    ):
                        continue
                    wall = datetime.strptime(found[1], "%Y/%m/%d %H:%M:%S.%f")
                    stamp = wall_clock(wall, config.get("time_zone") or about.zone, "ms")
                    storage = "USBSTOR" in device.upper()
                    yield ParsedEvent(
                        f"line {number}",
                        "device.installed",
                        f"{'USB storage' if storage else 'USB device'} set up: {device}",
                        compact(
                            {
                                "action": action,
                                "device": device,
                                "device_path": device,
                                "serial": _serial(device) if storage else None,
                            }
                        ),
                        computer=about.computer,
                        **stamped(
                            stamp,
                            "When Windows began to set up the device, in the local time "
                            "of the computer.",
                        ),
                    )


def _serial(device: str) -> str | None:
    pieces = re.split(r"[\\#]", device)
    at = next((n for n, p in enumerate(pieces) if p.upper().endswith("USBSTOR")), None)
    if at is None or len(pieces) <= at + 2 or pieces[at + 2][1:2] == "&":
        return None
    return pieces[at + 2].rpartition("&")[0] or pieces[at + 2]
