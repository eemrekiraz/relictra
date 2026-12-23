"""Relations and connections in the traces Windows leaves on disk: registry, prefetch, shortcuts,
browser history, the recycle bin and the file system."""

import ipaddress
from collections import defaultdict
from collections.abc import Callable, Iterable
from urllib.parse import urlsplit

from .entities import Draft, Entities, Id, Record, path_key

MOST_CITED = 200  # events that one finding lists; its title says how many there were


def _who(r: Record, e: Entities) -> Id | None:
    return e.account(r, r.user_name, r.user_sid)


def full_path(r: Record, name: str = "path") -> str | None:
    """Only a path with folders says which file is meant. "report.docx" could be any."""
    path = r.get(name)
    return path if path and "\\" in path.strip("\\") else None


def _by_user(kind: str, verb: str):
    def read(r: Record, e: Entities):
        yield _who(r, e), verb, e.local(kind, r, full_path(r))

    return read


def _program(r: Record, e: Entities):
    program = e.local("program", r, full_path(r))
    yield program, "ran on", e.computer(r)
    yield _who(r, e), "started", program


def shortcut(r: Record, e: Entities):
    yield _who(r, e), "has a shortcut to", e.local("file", r, full_path(r))


def _site(r: Record, e: Entities) -> Id | None:
    name = r.get("site")
    if name is None:
        try:
            name = urlsplit(r.get("url") or r.get("path") or r.get("came_from.url") or "").hostname
        except ValueError:
            return None
    try:
        ipaddress.ip_address(name or "")
    except ValueError:
        return e.anywhere("website", r, name and name.removeprefix("www."))
    return e.anywhere("address", r, name)


def _visit(verb: str):
    def read(r: Record, e: Entities):
        yield _who(r, e), verb, _site(r, e)

    return read


def _download(r: Record, e: Entities):
    file = e.local("file", r, full_path(r))
    yield _who(r, e), "downloaded", file
    yield file, "came from", _site(r, e)


def _device(r: Record, e: Entities):
    yield e.device(r, r.get("name") or r.get("device"), r.get("serial")), "was connected to", (
        e.computer(r)
    )


def _network(r: Record, e: Entities):
    name = r.get("network") or r.get("SSID") or r.get("Name")
    yield e.computer(r), "connected to", e.anywhere("network", r, name)


def _traffic(r: Record, e: Entities):
    yield e.local("program", r, full_path(r)), "used the network on", e.computer(r)


def _share(r: Record, e: Entities):
    yield _who(r, e), "opened", e.anywhere("file", r, r.get("share"))


def _remote(r: Record, e: Entities):
    name = r.get("address") or r.get("Value")
    yield _who(r, e), "used Remote Desktop to reach", e.anywhere("address", r, name)


def _logon(r: Record, e: Entities):
    yield e.account(r, r.user_name, r.get("TargetSid")), "logged on to", e.computer(r)


def _startup(r: Record, e: Entities):
    yield e.local("program", r, program_in(r.get("command"))), "starts by itself on", e.computer(r)


def _service(r: Record, e: Entities):
    yield e.local("service", r, r.get("ServiceName")), "is set up on", e.computer(r)


def program_in(command: str | None) -> str | None:
    """The program of a command line, when the line leaves no doubt which it is."""
    command = (command or "").strip()
    if command.startswith('"'):
        return command[1:].partition('"')[0] or None
    end = command.casefold().find(".exe")
    return command[: end + 4] if end > 0 else None


RELATIONS: dict[str, Callable] = {
    "program.run": _program,
    "file.used": _by_user("file", "opened"),
    "file.opened": _by_user("file", "opened"),
    "shortcut.target": shortcut,
    "file.recycled": _by_user("file", "moved to the recycle bin"),
    "file.downloaded": _download,
    "web.download": _download,
    "web.visit": _visit("visited"),
    "web.tab": _visit("had a page open of"),
    "web.typed": _visit("typed the address of"),
    "folder.typed": _by_user("file", "typed the path of"),
    "device.connected": _device,
    "device.first_connected": _device,
    "device.installed": _device,
    "device.removed": _device,
    "network.connected": _network,
    "network.first_connected": _network,
    "network.usage": _traffic,
    "network.share_used": _share,
    "remote.connected": _remote,
    "account.last_logon": _logon,
    "startup.program": _startup,
    "startup.service": _service,
}


# Connections

STEPS = {
    "web.download": "Downloaded", "file.downloaded": "Marked as downloaded",
    "file.created": "Created", "file.changed": "Changed", "file.renamed": "Renamed",
    "file.opened": "Opened", "file.used": "Opened", "program.run": "Run",
    "file.recycled": "Moved to the recycle bin", "file.deleted": "Deleted",
    "file.deleted_entry": "Deleted entry in the file table",
}
# What a person or program did with the file. The other steps only say more about these.
TELLING = {
    "Downloaded": "downloaded", "Marked as downloaded": "downloaded", "Opened": "opened",
    "Run": "run", "Moved to the recycle bin": "moved to the recycle bin", "Deleted": "deleted",
    "Deleted entry in the file table": "deleted",
}


def file_histories(records: list[Record]) -> Iterable[Draft]:
    """The same path in different places of the system."""
    by_path: dict[tuple[str, str], list[tuple[Record, str]]] = defaultdict(list)
    for r in records:
        if (step := STEPS.get(r.event_type)) and (path := full_path(r)):
            by_path[(r.computer or "").casefold(), path_key(path)].append((r, step))
    for items in by_path.values():
        told = list(dict.fromkeys(TELLING[step] for _, step in items if step in TELLING))
        if len(told) < 2:
            continue
        kept = _first_and_last(items)
        yield Draft(
            "file_history", "matched",
            f"{full_path(items[0][0])}: {', '.join(told[:-1])} and {told[-1]}",
            "These records name the same path. They come from different places that Windows or a "
            "browser keeps on its own. A path can be used again for another file, so check the "
            "times and sizes. Of a step that is recorded often, the first and last are listed.",
            kept,
        )


def _first_and_last(items: list[tuple[Record, str]]) -> list[tuple[Record, str]]:
    places: dict[str, list[int]] = defaultdict(list)
    for n, (_, step) in enumerate(items):
        places[step].append(n)
    wanted = {n for found in places.values() for n in (found[0], found[-1])}
    return [items[n] for n in sorted(wanted)]


def removable_drives(records: list[Record]) -> Iterable[Draft]:
    """A shortcut keeps the serial number of the volume its target was on."""
    volumes: dict[tuple[str, str], list[Record]] = defaultdict(list)
    letters: dict[tuple[str, str], list[Record]] = defaultdict(list)
    for r in records:
        here = (r.computer or "").casefold()
        if r.get("drive_type") == "removable" and (serial := r.get("volume_serial")):
            volumes[here, serial].append(r)
        elif r.event_type.startswith("device.") and (found := r.get("drive_letters")):
            for letter in found.split(", "):
                letters[here, letter.casefold()].append(r)
    for r in records:  # a prefetch file names a volume, not what kind it is
        known = ((r.computer or "").casefold(), r.get("volume_serial"))
        if not r.get("drive_type") and known in volumes:
            volumes[known].append(r)
    for (here, serial), items in volumes.items():
        items.sort(key=lambda r: (r.time is None, r.time or 0, r.key))
        paths = dict.fromkeys(p for r in items if (p := full_path(r)))
        used = {p[:2].casefold() for p in paths if p[1:2] == ":"}
        devices = [r for letter in sorted(used) for r in letters.get((here, letter), ())]
        label = next((v for r in items if (v := r.get("volume_label"))), None)
        text = (
            f"These records name the same removable volume, serial number {serial}. "
            "Formatting a drive gives it a new one."
        )
        if devices:
            text += (
                " The registry says which device had the same drive letter last. Another device "
                "can have had it when these files were used."
            )
        count = len(paths)
        yield Draft(
            "removable_drive", "matched",
            f"{count:,} {'item' if count == 1 else 'items'} used from removable drive "
            f"{label or serial}" + (f" on {items[0].computer}" if items[0].computer else ""),
            text,
            [(r, "Used from the drive") for r in items[:MOST_CITED]]
            + [(r, "Device that last had this letter") for r in devices[:20]],
        )


CONNECTIONS = (file_histories, removable_drives)
RULES = ("file_history", "removable_drive")
