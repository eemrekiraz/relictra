"""Windows registry hives: SYSTEM, SOFTWARE, SAM, NTUSER.DAT, UsrClass.dat and Amcache.hve.

Read with libregf (Joachim Metz, LGPL). Only keys whose meaning is documented become events. Each
event names its key, so that the analyst can check it with any other registry tool.
"""

import codecs
import re
import struct
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from importlib.metadata import version as package_version
from pathlib import Path

import pyregf

from .base import About, ParsedEvent, ParseFailure, ParseIssue
from .shell import compact, stamped
from .times import Stamp, filetime, unix, wall_clock
from .zones import WINDOWS_ZONES

KEY_WRITTEN = (
    "When the registry key was last written. Windows keeps this for the whole key, not for "
    "each value in it."
)
EXPLORER = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"
KNOWN_FOLDERS = {
    "{6D809377-6AF0-444B-8957-A3773F02200E}": "Program Files",
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": "Program Files (x86)",
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": "Windows\\System32",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": "Windows\\SysWOW64",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": "Windows",
    "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": "ProgramData\\Microsoft\\Windows\\Start "
    "Menu\\Programs",
    "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": "(profile)\\AppData\\Roaming\\Microsoft\\Internet "
    "Explorer\\Quick Launch\\User Pinned",
    "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": "(profile)\\AppData\\Roaming\\Microsoft\\Windows\\"
    "Start Menu\\Programs",
}


@dataclass
class Hive:
    root: pyregf.key
    about: About
    issues: list[ParseIssue]
    control: str = ""  # the control set in use, for SYSTEM

    def key(self, path: str):
        """Key names ignore case. A damaged part of the hive must not hide the rest."""
        key = self.root
        for name in path.split("\\"):
            key = next((k for k in self.keys(key) if k.name.casefold() == name.casefold()), None)
            if key is None:
                return None
        return key

    def keys(self, key) -> Iterator:
        if key is None:
            return
        try:
            count = key.number_of_sub_keys
        except OSError as error:
            self.issues.append(ParseIssue("registry key", f"Keys cannot be read: {error}"))
            return
        for n in range(count):
            try:
                child = key.get_sub_key(n)
                name = child.name
            except OSError as error:
                self.issues.append(ParseIssue("registry key", f"A key cannot be read: {error}"))
                continue
            if name is not None:
                yield child

    def values(self, key) -> dict[str, object]:
        found = {}
        if key is None:
            return found
        for n in range(key.number_of_values):
            try:
                value = key.get_value(n)
                found[value.name or ""] = _content(value)
            except (OSError, ValueError, OverflowError) as error:
                self.issues.append(
                    ParseIssue(f"key {key.name}", f"A value cannot be read: {error}")
                )
        return found

    def written(self, key) -> Stamp | None:
        try:
            return filetime(key.get_last_written_time_as_integer())
        except (OSError, OverflowError):
            return None

    def event(
        self,
        key: str,
        type_: str,
        summary: str,
        payload: dict,
        stamp: Stamp | None,
        meaning: str,
        part: str = "",
        **who,
    ) -> ParsedEvent:
        shared = {
            "computer": self.about.computer,
            "user_name": self.about.user_name,
            "user_sid": self.about.user_sid,
            **who,
        }
        return ParsedEvent(
            f"{key}{f', {part}' if part else ''}",
            type_,
            summary,
            compact({"key": key, **payload}),
            **stamped(stamp, meaning),
            **shared,
        )


def _content(value):
    kind = value.type
    if kind in (1, 2, 6):
        return (value.data_as_string or "") if value.data_size else ""
    if kind in (4, 5, 11):
        return value.data_as_integer
    if kind == 7:
        return list(value.get_data_as_multi_string() or [])
    return value.data or b""


def _text(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-16-le", "replace").split("\0")[0]
    return "" if value is None else str(value)


# SYSTEM


def computer_of(hive: Hive) -> str | None:
    key = hive.key(f"{hive.control}\\Control\\ComputerName\\ComputerName")
    return _text(hive.values(key).get("ComputerName")) or None


def zone_of(hive: Hive) -> str | None:
    values = hive.values(hive.key(f"{hive.control}\\Control\\TimeZoneInformation"))
    name = _text(values.get("TimeZoneKeyName")) or _text(values.get("StandardName"))
    if values.get("DynamicDaylightTimeDisabled"):
        return None  # the usual rules of the zone do not hold on this computer
    return WINDOWS_ZONES.get(name)


DEVICE_TIMES = {
    "0064": ("device.installed", "installed", "When Windows installed the driver of the device."),
    "0065": (
        "device.first_connected",
        "first connected",
        "When Windows first installed this device on this computer.",
    ),
    "0066": ("device.connected", "last connected", "The last time the device was connected."),
    "0067": ("device.removed", "last removed", "The last time the device was removed."),
}
PROPERTIES = "{83da6326-97a6-4088-9453-a1923f573b29}"


def _usb_storage(h: Hive) -> Iterator[ParsedEvent]:
    base = f"{h.control}\\Enum\\USBSTOR"
    letters = _drive_letters(h)
    for model in h.keys(h.key(base)):
        parts = dict(p.partition("_")[::2] for p in model.name.split("&") if "_" in p)
        for unit in h.keys(model):
            values = h.values(unit)
            serial = unit.name.rpartition("&")[0] or unit.name
            # Windows makes up a number when the device has none. That one says nothing.
            made_up = len(unit.name) > 1 and unit.name[1] == "&"
            name = (
                _text(values.get("FriendlyName"))
                or " ".join(
                    parts.get(p, "").replace("_", " ").strip() for p in ("Ven", "Prod")
                ).strip()
                or model.name
            )
            payload = {
                "device": f"{name}, serial {serial}" if not made_up else name,
                "name": name,
                "serial": None if made_up else serial,
                "windows_made_up_the_serial": made_up or None,
                "vendor": parts.get("Ven"),
                "product": parts.get("Prod"),
                "revision": parts.get("Rev"),
                "container": _text(values.get("ContainerID")),
                "drive_letters": sorted(letters.get(unit.name.casefold(), ())),
            }
            path = f"{base}\\{model.name}\\{unit.name}"
            shown = payload["device"]
            timed = False
            properties = next((k for k in h.keys(unit) if k.name == "Properties"), None)
            group = next((k for k in h.keys(properties) if k.name.lower() == PROPERTIES), None)
            for prop in h.keys(group):
                known = DEVICE_TIMES.get(prop.name[-4:])
                holder = next(iter(h.keys(prop)), prop)  # Windows 7 keeps the value one key deeper
                found = h.values(holder)
                data = found.get("Data", found.get(""))
                if not known or not isinstance(data, bytes) or len(data) < 8:
                    continue
                type_, verb, meaning = known
                if stamp := filetime(struct.unpack_from("<Q", data)[0]):
                    timed = True
                    yield h.event(
                        path,
                        type_,
                        f"USB storage {verb}: {shown}",
                        {**payload, "stated_time": verb},
                        stamp,
                        meaning,
                        verb,
                    )
            if not timed:
                yield h.event(
                    path,
                    "device.known",
                    f"USB storage known to this computer: {shown}",
                    payload,
                    h.written(unit),
                    KEY_WRITTEN,
                )


def _drive_letters(h: Hive) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for name, data in h.values(h.key("MountedDevices")).items():
        if name.startswith("\\DosDevices\\") and isinstance(data, bytes):
            text = data.decode("utf-16-le", "replace")
            if "USBSTOR#" in text and len(pieces := text.split("#")) > 2:
                found.setdefault(pieces[2].casefold(), set()).add(name[12:])
    return found


def _background_programs(h: Hive) -> Iterator[ParsedEvent]:
    for service in ("bam\\State", "bam", "dam\\State", "dam"):
        base = f"{h.control}\\Services\\{service}\\UserSettings"
        for user in h.keys(h.key(base)):
            for name, data in h.values(user).items():
                if not isinstance(data, bytes) or len(data) < 8:
                    continue
                yield h.event(
                    f"{base}\\{user.name}",
                    "program.run",
                    f"Program ran: {_volume_path(name)}",
                    {"path": _volume_path(name), "device_path": name},
                    filetime(struct.unpack_from("<Q", data)[0]),
                    "The last time the background activity service saw this program run.",
                    name,
                    user_sid=user.name,
                    user_name=h.about.names.get(user.name),
                )


def _volume_path(path: str) -> str:
    return re.sub(r"^\\Device\\HarddiskVolume\d+", "", path, flags=re.IGNORECASE) or path


def _program_cache(h: Hive) -> Iterator[ParsedEvent]:
    """The compatibility cache ("ShimCache") of Windows 8.1, 10 and 11."""
    path = f"{h.control}\\Control\\Session Manager\\AppCompatCache"
    data = h.values(h.key(path)).get("AppCompatCache")
    if not isinstance(data, bytes) or len(data) < 0x34:
        return
    at = struct.unpack_from("<I", data)[0]
    if data[at : at + 4] != b"10ts":
        h.issues.append(
            ParseIssue(
                path, "This is the program cache of an older Windows, which is not read.", "note"
            )
        )
        return
    number = 0
    while at + 14 <= len(data) and data[at : at + 4] == b"10ts":
        size, length = struct.unpack_from("<IH", data, at + 8)
        name = data[at + 14 : at + 14 + length].decode("utf-16-le", "replace")
        name = name.removeprefix("\\\\?\\")
        end = at + 14 + length
        number += 1
        if end + 8 <= len(data) and name and "\t" not in name:
            yield h.event(
                path,
                "program.known",
                f"Program file known to Windows: {name}",
                {"path": name, "position": number},
                filetime(struct.unpack_from("<Q", data, end)[0]),
                "When the program file itself was last changed. The cache does not say when, or "
                "whether, the program ran.",
                f"entry {number}",
                user_name=None,
                user_sid=None,
            )
        at += 12 + size


def _shutdown(h: Hive) -> Iterator[ParsedEvent]:
    path = f"{h.control}\\Control\\Windows"
    data = h.values(h.key(path)).get("ShutdownTime")
    if isinstance(data, bytes) and len(data) == 8:
        yield h.event(
            path,
            "system.stopped",
            "Last regular shutdown",
            {},
            filetime(struct.unpack("<Q", data)[0]),
            "When Windows last shut down.",
        )


def _services(h: Hive) -> Iterator[ParsedEvent]:
    """Services whose program lies outside the Windows and program folders."""
    base = f"{h.control}\\Services"
    for service in h.keys(h.key(base)):
        values = h.values(service)
        image = _text(values.get("ImagePath"))
        if values.get("Type") not in (0x10, 0x20, 0x50, 0x60, 0x110, 0x120) or not image:
            continue
        if re.search(
            r"^\"?(\\\?\?\\)?(%systemroot%|\\?systemroot|system32|[a-z]:\\windows\\(?!temp\\)"
            r"|[a-z]:\\program files|%programfiles)",
            image,
            re.IGNORECASE,
        ):
            continue
        yield h.event(
            f"{base}\\{service.name}",
            "startup.service",
            f"Service {service.name} runs {image}",
            {
                "ServiceName": service.name,
                "command": image,
                "start_type": values.get("Start"),
                "account": _text(values.get("ObjectName")),
            },
            h.written(service),
            KEY_WRITTEN,
        )


# SOFTWARE


def profiles_of(hive: Hive) -> dict[str, str]:
    """Profile folders by SID, which ties a SID to a user name."""
    found = {}
    for user in hive.keys(hive.key("Microsoft\\Windows NT\\CurrentVersion\\ProfileList")):
        if user.name.startswith(("S-1-5-21-", "S-1-12-1-")) and "." not in user.name:
            found[user.name] = _text(hive.values(user).get("ProfileImagePath"))
    return found


def _windows(h: Hive) -> Iterator[ParsedEvent]:
    path = "Microsoft\\Windows NT\\CurrentVersion"
    values = h.values(h.key(path))
    name = _text(values.get("ProductName")) or "Windows"
    build = _text(values.get("CurrentBuild"))
    if build.isdecimal() and int(build) >= 22000:
        name = name.replace("Windows 10", "Windows 11")  # the registry kept the old name
    if isinstance(installed := values.get("InstallDate"), int):
        yield h.event(
            path,
            "system.installed",
            f"Windows installed: {name}, build {build}",
            {
                "product": name,
                "build": build,
                "version": _text(values.get("DisplayVersion")),
                "owner": _text(values.get("RegisteredOwner")),
            },
            unix(installed),
            "When this Windows was installed. A large update sets it again.",
        )


def _systemtime(data) -> datetime | None:
    if not isinstance(data, bytes) or len(data) < 16:
        return None
    year, month, _, day, hour, minute, second, milli = struct.unpack_from("<8H", data)
    try:
        return datetime(year, month, day, hour, minute, second, milli * 1000)
    except ValueError:
        return None


def _networks(h: Hive) -> Iterator[ParsedEvent]:
    base = "Microsoft\\Windows NT\\CurrentVersion\\NetworkList"
    gateways = {}
    for kind in h.keys(h.key(f"{base}\\Signatures")):
        for signature in h.keys(kind):
            values = h.values(signature)
            mac = values.get("DefaultGatewayMac")
            gateways[_text(values.get("ProfileGuid"))] = compact(
                {
                    "gateway_mac": mac.hex(":") if isinstance(mac, bytes) else None,
                    "dns_suffix": _text(values.get("DnsSuffix")),
                }
            )
    kinds = {6: "wired", 23: "VPN", 71: "wireless", 243: "mobile"}
    for profile in h.keys(h.key(f"{base}\\Profiles")):
        values = h.values(profile)
        name = _text(values.get("ProfileName")) or profile.name
        payload = {
            "network": name,
            "kind": kinds.get(values.get("NameType")),
            "description": _text(values.get("Description")),
            **gateways.get(profile.name, {}),
        }
        for field, type_, verb in (
            ("DateCreated", "network.first_connected", "First connection to network"),
            ("DateLastConnected", "network.connected", "Last connection to network"),
        ):
            if wall := _systemtime(values.get(field)):
                yield h.event(
                    f"{base}\\Profiles\\{profile.name}",
                    type_,
                    f"{verb} {name}",
                    {**payload, "stated_time": field},
                    wall_clock(wall, h.about.zone, "ms"),
                    f"{verb}, in the local time of the computer.",
                    field,
                )


def _run_keys(*roots: str) -> Callable[[Hive], Iterator[ParsedEvent]]:
    base = "Microsoft\\Windows\\CurrentVersion"
    ways = ("Run", "RunOnce", "Policies\\Explorer\\Run")  # the last is not in any settings page

    def read(h: Hive) -> Iterator[ParsedEvent]:
        for path in (f"{root}{base}\\{way}" for root in roots for way in ways):
            key = h.key(path)
            for name, command in h.values(key).items():
                if command := _text(command):
                    yield h.event(
                        path,
                        "startup.program",
                        f"Starts with Windows: {name or '(default)'} runs {command}",
                        {"name": name, "command": command},
                        h.written(key),
                        KEY_WRITTEN,
                        name or "(default)",
                    )

    return read


def _installed(root: str) -> Callable[[Hive], Iterator[ParsedEvent]]:
    def read(h: Hive) -> Iterator[ParsedEvent]:
        for base in (
            f"{root}Microsoft\\Windows\\CurrentVersion\\Uninstall",
            f"{root}WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ):
            for program in h.keys(h.key(base)):
                values = h.values(program)
                if not (name := _text(values.get("DisplayName"))) or values.get("SystemComponent"):
                    continue
                stamp, meaning = h.written(program), KEY_WRITTEN
                date = _text(values.get("InstallDate"))
                if re.fullmatch(r"(19|20)\d{6}", date):
                    try:
                        day = datetime.strptime(date, "%Y%m%d")
                        stamp = wall_clock(day, h.about.zone, "day")
                        meaning = "The installation date that the installer wrote."
                    except ValueError:
                        pass
                yield h.event(
                    f"{base}\\{program.name}",
                    "program.installed",
                    f"Program installed: {name}",
                    {
                        "name": name,
                        "version": _text(values.get("DisplayVersion")),
                        "publisher": _text(values.get("Publisher")),
                        "install_date": date,
                        "folder": _text(values.get("InstallLocation")),
                    },
                    stamp,
                    meaning,
                )

    return read


# SAM


def _accounts(h: Hive) -> Iterator[ParsedEvent]:
    base = "SAM\\Domains\\Account\\Users"
    domain = h.values(h.key("SAM\\Domains\\Account")).get("V")
    prefix = None
    if isinstance(domain, bytes) and len(domain) >= 12:
        prefix = "S-1-5-21-" + "-".join(str(n) for n in struct.unpack("<3I", domain[-12:]))
    created = {k.name: h.written(k) for k in h.keys(h.key(f"{base}\\Names"))}
    for user in h.keys(h.key(base)):
        values = h.values(user)
        fixed, varying = values.get("F"), values.get("V")
        if not isinstance(fixed, bytes) or not isinstance(varying, bytes) or len(fixed) < 68:
            continue
        rid, flags = (
            struct.unpack_from("<I", fixed, 0x30)[0],
            struct.unpack_from("<H", fixed, 0x38)[0],
        )
        offset, size = struct.unpack_from("<II", varying, 12)
        name = varying[0xCC + offset : 0xCC + offset + size].decode("utf-16-le", "replace")
        sid = f"{prefix}-{rid}" if prefix else None
        payload = {
            "TargetUserName": name,
            "TargetSid": sid,
            "rid": rid,
            "logon_count": struct.unpack_from("<H", fixed, 0x42)[0],
            "disabled": bool(flags & 1),
        }
        path = f"{base}\\{user.name}"
        who = {"user_name": name, "user_sid": sid}
        for type_, text, at, meaning in (
            (
                "account.last_logon",
                "Last logon of local account",
                0x08,
                "The last logon with this account that Windows counted.",
            ),
            (
                "account.password_set",
                "Password set for local account",
                0x18,
                "When the password was last set.",
            ),
            (
                "account.password_failed",
                "Last wrong password for local account",
                0x28,
                "The last time a wrong password was given.",
            ),
        ):
            if stamp := filetime(struct.unpack_from("<Q", fixed, at)[0]):
                yield h.event(path, type_, f"{text} {name}", payload, stamp, meaning, type_, **who)
        yield h.event(
            path,
            "account.known",
            f"Local account {name}{' (disabled)' if flags & 1 else ''}",
            payload,
            created.get(name),
            "When the entry for this name was written. It is usually when the account was made.",
            "name",
            **who,
        )


# NTUSER.DAT


def _started_programs(h: Hive) -> Iterator[ParsedEvent]:
    for kind in h.keys(h.key(f"{EXPLORER}\\UserAssist")):
        for name, data in h.values(
            next((k for k in h.keys(kind) if k.name == "Count"), None)
        ).items():
            shown = codecs.decode(name, "rot13")
            if not isinstance(data, bytes) or len(data) != 72 or shown.startswith("UEME_"):
                continue
            count, focus, milliseconds = struct.unpack_from("<III", data, 4)
            path = re.sub(
                r"^\{[0-9A-F-]{36}\}",
                lambda m: KNOWN_FOLDERS.get(m[0].upper(), m[0]),
                shown,
                flags=re.IGNORECASE,
            )
            if h.about.user_name:
                path = path.replace("(profile)", f"Users\\{h.about.user_name}", 1)
            stamp = filetime(struct.unpack_from("<Q", data, 60)[0])
            yield h.event(
                f"{EXPLORER}\\UserAssist\\{kind.name}\\Count",
                "program.run" if stamp else "program.known",
                f"{'Program started from the desktop' if stamp else 'Program seen'}: {path}",
                {
                    "path": path,
                    "stored_name": shown,
                    "run_count": count,
                    "focus_count": focus,
                    "focus_seconds": round(milliseconds / 1000),
                },
                stamp,
                "The last time this user started the program from the desktop or the start menu.",
                shown,
            )


def _mru(data) -> list[int]:
    if not isinstance(data, bytes):
        return []
    return [
        n
        for n in struct.unpack(f"<{len(data) // 4}I", data[: len(data) // 4 * 4])
        if n != 0xFFFFFFFF
    ]


def _recent_documents(h: Hive) -> Iterator[ParsedEvent]:
    """Only the newest entry of a list has a time: writing it is what changed the key."""
    base = f"{EXPLORER}\\RecentDocs"
    top = h.key(base)
    for key in [top, *h.keys(top)] if top else []:
        values = h.values(key)
        path = base if key is top else f"{base}\\{key.name}"
        for place, number in enumerate(_mru(values.get("MRUListEx"))):
            if not (name := _text(values.get(str(number)))):
                continue
            newest = place == 0
            yield h.event(
                path,
                "file.used",
                f"In the list of recent documents: {name}",
                {"path": name, "position": place + 1},
                h.written(key) if newest else None,
                "When the list last changed. This entry is the newest in it.",
                f"entry {number}",
            )


def _typed(h: Hive) -> Iterator[ParsedEvent]:
    key = h.key(f"{EXPLORER}\\RunMRU")
    values = h.values(key)
    for place, letter in enumerate(_text(values.get("MRUList"))):
        if command := _text(values.get(letter)).removesuffix("\\1"):
            yield h.event(
                f"{EXPLORER}\\RunMRU",
                "command.typed",
                f"Typed into the Run box: {command}",
                {"command": command, "position": place + 1},
                h.written(key) if place == 0 else None,
                "When the list last changed. This entry is the newest in it.",
                f"entry {letter}",
            )
    for path, type_, text in (
        (f"{EXPLORER}\\TypedPaths", "folder.typed", "Typed into the Explorer address bar"),
        (
            "Software\\Microsoft\\Internet Explorer\\TypedURLs",
            "web.typed",
            "Typed into the Internet Explorer address bar",
        ),
    ):
        key = h.key(path)
        for name, value in h.values(key).items():
            if name.lower().startswith("url") and (value := _text(value)):
                yield h.event(
                    path,
                    type_,
                    f"{text}: {value}",
                    {"path": value, "position": name[3:]},
                    h.written(key) if name[3:] == "1" else None,
                    "When the list last changed. This entry is the newest in it.",
                    name,
                )


def _search_words(h: Hive) -> Iterator[ParsedEvent]:
    path = f"{EXPLORER}\\WordWheelQuery"
    key = h.key(path)
    values = h.values(key)
    for place, number in enumerate(_mru(values.get("MRUListEx"))):
        if words := _text(values.get(str(number))):
            yield h.event(
                path,
                "search.typed",
                f"Searched for in Explorer: {words}",
                {"words": words, "position": place + 1},
                h.written(key) if place == 0 else None,
                "When the list last changed. This entry is the newest in it.",
                f"entry {number}",
            )


def _mounted(h: Hive) -> Iterator[ParsedEvent]:
    base = f"{EXPLORER}\\MountPoints2"
    for key in h.keys(h.key(base)):
        share = key.name.startswith("##")
        if not share and not re.fullmatch(r"\{[0-9a-fA-F-]{36}\}", key.name):
            continue
        name = key.name.replace("#", "\\") if share else key.name
        yield h.event(
            f"{base}\\{key.name}",
            "network.share_used" if share else "volume.used",
            f"{'Network share' if share else 'Volume'} opened by this user: {name}",
            {"share" if share else "volume": name},
            h.written(key),
            KEY_WRITTEN,
        )


def _remote_desktops(h: Hive) -> Iterator[ParsedEvent]:
    base = "Software\\Microsoft\\Terminal Server Client\\Servers"
    for key in h.keys(h.key(base)):
        hint = _text(h.values(key).get("UsernameHint"))
        yield h.event(
            f"{base}\\{key.name}",
            "remote.connected",
            f"Remote Desktop used to reach {key.name}{f' as {hint}' if hint else ''}",
            {"address": key.name, "user_hint": hint},
            h.written(key),
            KEY_WRITTEN,
        )


# UsrClass.dat


def _folders(h: Hive) -> Iterator[ParsedEvent]:
    """Folders that were opened in Explorer ("shellbags"), also on drives that are gone."""
    base = "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU"
    # Cloud drives and other programs give their folder a number and write its name here.
    names = {
        k.name.upper(): name
        for k in h.keys(h.key("CLSID"))
        if (name := _text(h.values(k).get("")))
    }
    stack = [(h.key(base) or h.key("Software\\Microsoft\\Windows\\Shell\\BagMRU"), "", base)]
    while stack:
        key, parent, path = stack.pop()
        if key is None:
            continue
        values = h.values(key)
        order = _mru(values.get("MRUListEx"))
        for child in h.keys(key):
            data = values.get(child.name)
            if not isinstance(data, bytes):
                continue
            name = _folder_name(data, names)
            # A drive and the user's own folders stand on their own. They need no "This PC".
            shown = f"{parent}\\{name}" if parent and parent != "This PC" else name
            newest = bool(order) and child.name == str(order[0])
            yield h.event(
                f"{path}\\{child.name}",
                "folder.opened",
                f"Folder opened in Explorer: {shown}",
                {"path": shown},
                h.written(key) if newest else None,
                "When the list of the folder above it last changed. This folder is the newest in "
                "that list.",
            )
            if len(path) < 1000:
                stack.append((child, shown, f"{path}\\{child.name}"))


def _folder_name(data: bytes, names: dict[str, str]) -> str:
    """The name in a shell item. The layouts are those that libfwsi documents."""
    kind = data[2] if len(data) > 2 else 0
    # The long name stands in an extension block, after a short one for old programs.
    if kind & 0x70 in (0x30, 0x70) and (at := data.find(b"\x04\x00\xef\xbe")) > 4:
        version = struct.unpack_from("<H", data, at - 2)[0]
        start = at + {3: 16, 7: 34, 8: 38, 9: 42}.get(version, 42)
        if name := data[start:].decode("utf-16-le", "replace").split("\0")[0]:
            return name
    if kind in (0x1F, 0x2E) and len(data) >= 20 and data[3]:
        return _place(data[4:20], names)
    if kind == 0x1F and data[6:10] == b"\x10\xb7\xa6\xf5" and data[14:16] == b":\\":
        return data[13:15].decode("ascii", "replace")  # a drive opened as it was plugged in
    if kind == 0x1F and data[6:10] == b"\xd5\xdf\xa3\x23":
        return "Search results"
    # Windows 11 writes a zero before the number, where older versions keep the place in the list.
    if kind == 0x1F and len(data) >= 20 and (place := _place(data[4:20], names))[0] != "{":
        return place
    if kind & 0x70 == 0x20:
        return data[3:].split(b"\0")[0].decode("cp1252", "replace").rstrip("\\") or "a drive"
    if kind & 0x70 == 0x30:
        return data[14:].split(b"\0")[0].decode("cp1252", "replace") or "a folder"
    if kind & 0x70 == 0x40:
        return data[5:].split(b"\0")[0].decode("cp1252", "replace") or "a network place"
    if kind == 0x71 and len(data) >= 30:
        return _place(data[14:30], names)
    if kind == 0x01 and data[4:8] == b"\x84\x21\xde\x39" and data[8] < len(CONTROL_PANEL):
        return CONTROL_PANEL[data[8]]
    return f"an item of kind 0x{kind:02X}"


def _place(raw: bytes, names: dict[str, str]) -> str:
    guid = f"{{{uuid.UUID(bytes_le=raw)}}}".upper()
    return PLACES.get(guid) or names.get(guid) or guid


PLACES = {
    "{20D04FE0-3AEA-1069-A2D8-08002B30309D}": "This PC",
    "{645FF040-5081-101B-9F08-00AA002F954E}": "Recycle Bin",
    "{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}": "Network",
    "{450D8FBA-AD25-11D0-98A8-0800361B1103}": "Documents",
    "{59031A47-3F72-44A7-89C5-5595FE6B30EE}": "User folder",
    "{679F85CB-0220-4080-B29B-5540CC05AAB6}": "Quick access",
    "{26EE0668-A00A-44D7-9371-BEB064C98683}": "Control Panel",
    "{031E4825-7B94-4DC3-B131-E946B44C8DD5}": "Libraries",
    "{018D5C66-4533-4307-9B53-224DE2ED1FE6}": "OneDrive",
    "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}": "Desktop",
    "{088E3905-0323-4B02-9826-5D99428E115F}": "Downloads",
    "{374DE290-123F-4565-9164-39C4925E467B}": "Downloads",
    "{D3162B92-9365-467A-956B-92703ACA08AF}": "Documents",
    "{A8CDFF1C-4878-43BE-B5FD-F8091C1C60D0}": "Documents",
    "{24AD3AD4-A569-4530-98E1-AB02F9417AA8}": "Pictures",
    "{3ADD1653-EB32-4CB0-BBD7-DFA0ABB5ACCA}": "Pictures",
    "{3DFDF296-DBEC-4FB4-81D1-6A3438BCF4DE}": "Music",
    "{1CF1260C-4DD0-4EBB-811F-33C572699FDE}": "Music",
    "{F86FA3AB-70D2-4FC7-9C99-FCBF05467F3A}": "Videos",
    "{A0953C92-50DC-43BF-BE83-3742FED03C9C}": "Videos",
    "{0DB7E03F-FC29-4DC6-9020-FF41B59E513A}": "3D Objects",
    "{754AC886-DF64-4CBA-86B5-F7FBF4FBCEF5}": "Desktop",
    "{BB06C0E4-D293-4F75-8A90-CB05B6477EEE}": "System",
    "{F874310E-B6B7-47DC-BC84-B9E6B38F5903}": "Home",
    "{B2B4A4D1-2754-4140-A2EB-9A76D9D7CDC6}": "Linux",
    "{4026492F-2F69-46B8-B9BF-5654FC07E423}": "Windows Defender Firewall",
    "{025A5937-A6BE-4686-A844-36FE4BEC8B6D}": "Power Options",
}
CONTROL_PANEL = (
    "All items", "Appearance and Personalization", "Hardware and Sound", "Network and Internet",
    "Sound, Speech and Audio Devices", "System and Security", "Clock, Language and Region",
    "Ease of Access", "Programs", "User Accounts", "Security Center", "Mobile PC",
)


# Amcache.hve


def _inventory(h: Hive) -> Iterator[ParsedEvent]:
    base = "Root\\InventoryApplicationFile"
    for key in h.keys(h.key(base)):
        values = h.values(key)
        path = _text(values.get("LowerCaseLongPath")) or key.name
        sha1 = _text(values.get("FileId"))
        yield h.event(
            f"{base}\\{key.name}",
            "program.known",
            f"Program file listed by Windows: {path}",
            {
                "path": path,
                "name": _text(values.get("Name")),
                "publisher": _text(values.get("Publisher")),
                "version": _text(values.get("Version")),
                "product": _text(values.get("ProductName")),
                "file_size": values.get("Size"),
                "sha1": sha1[4:] if len(sha1) == 44 else None,
            },
            h.written(key),
            "When Windows listed this file in its inventory. The entry does not show that the "
            "program ran.",
        )


READERS: dict[str, tuple[str, tuple[Callable, ...]]] = {
    "system": (
        "Select",
        (_usb_storage, _background_programs, _program_cache, _shutdown, _services),
    ),
    "software": (
        "Microsoft\\Windows NT\\CurrentVersion",
        (
            _windows,
            _networks,
            _installed(""),
            _run_keys("", "WOW6432Node\\"),
        ),
    ),
    "sam": ("SAM\\Domains\\Account", (_accounts,)),
    "ntuser": (
        "Software\\Microsoft\\Windows\\CurrentVersion",
        (
            _started_programs,
            _recent_documents,
            _typed,
            _search_words,
            _mounted,
            _remote_desktops,
            _installed("Software\\"),
            _run_keys("Software\\"),
        ),
    ),
    "usrclass": ("Local Settings\\Software\\Microsoft\\Windows", (_folders,)),
    "amcache": ("Root\\InventoryApplicationFile", (_inventory,)),
}


def open_hive(path: Path, about: About) -> tuple[Hive, str | None]:
    try:
        root = pyregf.open(str(path)).root_key
    except OSError as error:
        raise ParseFailure(f"The registry hive cannot be opened: {error}") from error
    if root is None:
        raise ParseFailure("The registry hive holds no keys.")
    hive = Hive(root, about, [])
    kind = next((k for k, (marker, _) in READERS.items() if hive.key(marker)), None)
    if kind == "system":
        current = hive.values(hive.key("Select")).get("Current")
        hive.control = f"ControlSet{current or 1:03d}"
    return hive, kind


class RegistryParser:
    id = "registry"
    version = "1"
    engine = f"libregf {package_version('libregf-python')}"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        with path.open("rb") as f:
            head = f.read(12)
        first, second = struct.unpack_from("<II", head, 4) if len(head) == 12 else (0, 0)
        if first != second:
            yield ParseIssue(
                "hive header",
                "Windows had not finished writing this hive. Its newest changes are in the .LOG "
                "files next to it, which are not part of this file.",
            )
        hive, kind = open_hive(path, about)
        if kind is None:
            yield ParseIssue(
                "hive",
                "This is a registry hive, but not one that RELICTRA knows. It reads SYSTEM, "
                "SOFTWARE, SAM, NTUSER.DAT, UsrClass.dat and Amcache.hve.",
                "skipped",
            )
            return
        if kind == "system" and not about.computer:
            about.computer = computer_of(hive)
        for read in READERS[kind][1]:
            yield from read(hive)
            yield from hive.issues
            hive.issues.clear()


__all__ = ["RegistryParser", "computer_of", "open_hive", "profiles_of", "zone_of"]
