"""Unusual activity: fixed rules that point at records worth a look.

None of these is proof of anything. Each rule says what it looked for, and which ordinary
explanations there are.
"""

import re
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime, timedelta

from .entities import Draft, Record, path_key
from .traces import MOST_CITED, STEPS, full_path, program_in

RUNS = {"program.run": "path", "process.created": "NewProcessName"}
PLACES = (
    (r"\\(temp|tmp)\\", "a folder for temporary files"),
    (r"\\\$recycle\.bin\\", "the recycle bin"),
    (r"^\\users\\public\\", "the folder that all users share"),
    (r"^\\perflogs\\", "a folder of Windows that is normally empty"),
    (r"^\\programdata\\[^\\]+$", "a folder for the data of programs"),
    (r"\\appdata\\(local|roaming)\\[^\\]+$", "a folder for the settings of programs"),
)
COMMANDS = (
    (r"powershell(\.exe)?\"?\s.*-e(nc|ncodedcommand|c)?\s+[a-z0-9+/=]{16}", "an encoded command"),
    (r"\bmshta(\.exe)?\b", "a script in a web page file (mshta)"),
    (r"\b[wc]script(\.exe)?\b", "a script"),
    (r"https?://", "an internet address"),
)
CLEANERS = {
    "ccleaner.exe": "CCleaner", "ccleaner64.exe": "CCleaner", "bleachbit.exe": "BleachBit",
    "bleachbit_console.exe": "BleachBit", "eraser.exe": "Eraser", "sdelete.exe": "SDelete",
    "sdelete64.exe": "SDelete", "privazer.exe": "PrivaZer", "privazer_free.exe": "PrivaZer",
}
REMOTE = {
    "anydesk.exe": "AnyDesk", "teamviewer.exe": "TeamViewer",
    "teamviewer_service.exe": "TeamViewer", "rustdesk.exe": "RustDesk",
    "aa_v3.exe": "Ammyy Admin", "ultraviewer_desktop.exe": "UltraViewer",
    "supremo.exe": "Supremo", "screenconnect.clientservice.exe": "ScreenConnect",
    "winvnc.exe": "a VNC server", "tvnserver.exe": "a VNC server", "vncserver.exe": "a VNC server",
    "rserver3.exe": "Radmin", "ateraagent.exe": "Atera", "psexec.exe": "PsExec",
    "psexec64.exe": "PsExec", "psexesvc.exe": "PsExec",
}
POLICY = "\\policies\\explorer\\run"
# Programs empty these by themselves, many files at a time
TIDIED = re.compile(
    r"\\(temp|tmp|caches?|inetcache|[^\\]*\.cache)\\|\\\$Extend\\\$Deleted\\.*\[\d+\]\.\w+$",
    re.IGNORECASE,
)
BURST, BURST_GAP = 20, timedelta(minutes=2)
BACKDATED = timedelta(hours=1)
SENT = 100 << 20
ACTIVE_DAYS, RARE_SHARE, FEWEST = 14, 0.05, 3


def _ran(r: Record) -> str | None:
    if r.event_type == "process.created":
        return r.get("NewProcessName") or r.get("Image")
    return r.get("path") if r.event_type == "program.run" else None


def _on(r: Record) -> str:
    return f" on {r.computer}" if r.computer else ""


def _place(path: str) -> str | None:
    key = path_key(path)
    if not key.startswith("\\") and not re.match(r"[a-z]:\\", key):
        return None
    return next((name for pattern, name in PLACES if re.search(pattern, key)), None)


def _per_program(records: list[Record], choose) -> dict[tuple, list[Record]]:
    found: dict[tuple, list[Record]] = defaultdict(list)
    for r in records:
        if (path := _ran(r)) and (reason := choose(path)):
            found[(r.computer or "").casefold(), path_key(path), reason].append(r)
    return found


def _name(path: str) -> str:
    return path.replace("/", "\\").rpartition("\\")[2].casefold()


def odd_places(records: list[Record]) -> Iterable[Draft]:
    def odd(path: str) -> str | None:  # shortcuts are listed too, and they do belong there
        return None if path.casefold().endswith(".lnk") else _place(path)

    for (_, _, place), items in _per_program(records, odd).items():
        yield Draft(
            "run_from_odd_place", "recorded", f"Program run from {place}: {_ran(items[0])}",
            "Programs are normally installed under Program Files or Windows. Malware often runs "
            "from places like this one, and so do installers and updates, which unpack themselves "
            "there for a moment.",
            [(r, "Run") for r in items[:MOST_CITED]],
        )


def known_tools(records: list[Record]) -> Iterable[Draft]:
    for rule, names, text, title in (
        ("cleaner_run", CLEANERS,
         "This program removes traces or files for good. Many people use one to free space. Where "
         "it ran, missing records say even less than usual.", "Cleaning program run: {}"),
        ("remote_tool_run", REMOTE,
         "This program lets somebody use the computer from elsewhere. Support teams use it every "
         "day, and so do intruders. The record does not say who was connected.",
         "Remote access program run: {}"),
    ):
        chosen = _per_program(records, lambda p, names=names: names.get(_name(p)))
        for (_, _, tool), items in chosen.items():
            yield Draft(
                rule, "recorded", title.format(tool) + _on(items[0]),
                f"The tool was recognised by its file name, {_ran(items[0])}, which anybody can "
                f"change. {text}", [(r, "Run") for r in items[:MOST_CITED]],
            )


def startup(records: list[Record]) -> Iterable[Draft]:
    """What starts by itself, from a place or in a way that is not usual."""
    names = ("command", "ImagePath", "ServiceFileName", "Command")
    for r in records:
        if r.event_type not in ("startup.program", "startup.service", "service.installed"):
            continue
        command = next((c for n in names if (c := r.get(n))), None)
        if command is None:
            continue
        program = program_in(command) or command
        place = _place(program)
        how = next((t for p, t in COMMANDS if re.search(p, command, re.IGNORECASE)), None)
        if (r.get("key") or "").casefold().endswith(POLICY):
            how = "a policy that the settings of Windows do not show"
        if place or how:
            name = r.get("name") or r.get("ServiceName")
            yield Draft(
                "odd_startup", "recorded",
                f"Starts by itself, {f'from {place}' if place else f'with {how}'}: "
                + (f"{name} ({program})" if name else program),
                f"Windows runs this without anybody asking: {command}. Malware uses this to stay "
                "on a computer. Some ordinary programs do the same.",
                [(r, "Set up to start")],
            )


def downloads_run(records: list[Record]) -> Iterable[Draft]:
    waiting: dict[tuple[str, str], Record] = {}
    for r in records:
        here = (r.computer or "").casefold()
        if r.event_type in ("web.download", "file.downloaded") and (path := full_path(r)):
            waiting.setdefault((here, path_key(path)), r)
        elif (path := _ran(r)) and (got := waiting.pop((here, path_key(path)), None)):
            yield Draft(
                "download_run", "matched", f"Downloaded, then run: {full_path(got)}",
                "The path of the download and of the program that ran are the same. This is how "
                "most software is installed. Look at where it came from.",
                [(got, "Download"), (r, "First run after it")],
            )


def deletions(records: list[Record]) -> Iterable[Draft]:
    """Only records that hold the moment of deletion."""
    bursts: dict[str, list[Record]] = defaultdict(list)

    def told(items: list[Record]) -> Iterable[Draft]:
        paths = {path_key(r.get("path") or r.key) for r in items}
        if len(paths) >= BURST:
            yield Draft(
                "mass_deletion", "timing",
                f"{len(paths):,} files deleted in a short time{_on(items[0])}",
                f"At least {BURST} files were deleted or moved to the recycle bin, with no pause "
                f"longer than {BURST_GAP.seconds // 60} minutes. Tidying up, uninstalling and "
                "synchronising look like this too. Folders for temporary files and caches, which "
                "programs empty by themselves, are not counted.",
                [(r, STEPS[r.event_type]) for r in items[:MOST_CITED]],
            )

    for r in records:
        if r.event_type not in ("file.deleted", "file.recycled") or r.time is None:
            continue
        if TIDIED.search(r.get("path") or ""):
            continue
        items = bursts[(r.computer or "").casefold()]
        if items and r.time - items[-1].time > BURST_GAP:
            yield from told(items)
            items.clear()
        items.append(r)
    for items in bursts.values():
        yield from told(items)


def _time(text: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(text) if text else None
    except ValueError:
        return None


def backdated(records: list[Record]) -> Iterable[Draft]:
    """NTFS keeps a second set of times with the name, which programs cannot set."""
    folders: dict[tuple[str, str], list[Record]] = defaultdict(list)
    for r in records:
        if r.event_type != "file.created" or not (path := full_path(r)):
            continue
        made, named = _time(r.get("created")), _time(r.get("name_created"))
        # Windows itself writes fractions of a second. A program that sets a time seldom does.
        if made and named and not made.microsecond and named - made > BACKDATED:
            folders[(r.computer or "").casefold(), path.rpartition("\\")[0]].append(r)
    for (_, folder), items in folders.items():
        one = len(items) == 1
        yield Draft(
            "backdated_file", "conflict",
            f"Creation time set by a program: {full_path(items[0])}" if one
            else f"Creation times of {len(items):,} files set by a program, in {folder}",
            f"The creation time that {'this file shows' if one else 'these files show'} is a whole "
            "second and earlier than the one that NTFS kept with the name. A program has set it. "
            "Unpacking an archive and synchronising do that, and so do tools that hide when a "
            "file came.",
            [(r, "Creation time") for r in items[:MOST_CITED]],
        )


def uploads(records: list[Record]) -> Iterable[Draft]:
    for r in records:
        if r.event_type != "network.usage" or not r.get("path"):
            continue
        sent, received = r.number("bytes_sent") or 0, r.number("bytes_received") or 0
        if sent >= SENT and sent > 2 * received:
            yield Draft(
                "large_upload", "recorded",
                f"{_name(r.get('path'))} sent {sent / (1 << 20):,.0f} MB within "
                "about an hour",
                f"It received {received / (1 << 20):,.0f} MB in the same time. Backups, "
                "synchronising and video calls send much too. The record does not say where the "
                "data went, or what it was.",
                [(r, "Network use")],
            )


def security_alerts(records: list[Record]) -> Iterable[Draft]:
    for r in records:
        if r.event_type == "malware.detected":
            yield Draft(
                "malware_reported", "recorded",
                f"Malware reported by Microsoft Defender: {r.get('Threat Name') or 'no name'}",
                "Defender can be wrong. The record says what it found and where, not whether it "
                "ran.", [(r, "Report")],
            )
        elif r.event_type == "protection.disabled":
            yield Draft(
                "protection_disabled", "recorded", f"Real-time protection switched off{_on(r)}",
                "Another antivirus program also switches it off when it is installed.",
                [(r, "Switched off")],
            )


BY_HAND = {
    "web.visit", "web.download", "file.opened", "file.used", "command.typed", "search.typed",
    "folder.opened", "program.run", "session.unlocked", "logon.success",
}
AT_THE_KEYBOARD = ("2", "7", "10", "11")


def _person(r: Record) -> str | None:
    if r.event_type in ("logon.success", "session.unlocked"):
        if r.event_type == "logon.success" and r.get("LogonType") not in AT_THE_KEYBOARD:
            return None
        sid, name = r.get("TargetUserSid"), r.get("TargetUserName")
    else:
        sid, name = r.user_sid, r.user_name
    if sid and not sid.startswith(("S-1-5-21-", "S-1-12-1-")):
        return None
    return (name or sid or "").rpartition("\\")[2].casefold() or None


def odd_hours(records: list[Record]) -> Iterable[Draft]:
    """Compares each person with themselves: hours in which they are otherwise hardly active."""
    people: dict[tuple[str, str], list[Record]] = defaultdict(list)
    for r in records:
        if r.time and r.event_type in BY_HAND and (person := _person(r)):
            people[(r.computer or "").casefold(), person].append(r)
    for (_, person), items in people.items():
        days = {r.time.date() for r in items}
        if len(days) < ACTIVE_DAYS:
            continue
        active: dict[int, set] = defaultdict(set)  # days with activity around each hour
        for r in items:
            for near in (-1, 0, 1):
                active[(r.time.hour + near) % 24].add(r.time.date())
        nights: dict[object, list[Record]] = defaultdict(list)
        for r in items:
            others = len(active[r.time.hour] - {r.time.date()})
            if others / (len(days) - 1) < RARE_SHARE:
                nights[r.time.date()].append(r)
        for day, found in sorted(nights.items()):
            if len(found) < FEWEST:
                continue
            first, last = found[0].time, found[-1].time
            yield Draft(
                "odd_hours", "timing",
                f"{person} active at an unusual hour, {day} {first:%H:%M} to {last:%H:%M} UTC"
                + _on(found[0]),
                f"The records show {person} on {len(days):,} days, and around these hours on "
                f"fewer than {RARE_SHARE:.0%} of the others. Travel, a deadline or a wrong clock "
                "explain this as well as another person at the computer.",
                [(r, "Activity") for r in found[:MOST_CITED]],
            )


RULES_FOUND = (
    security_alerts, downloads_run, odd_places, startup, known_tools, deletions, backdated,
    uploads, odd_hours,
)
RULES = (
    "malware_reported", "protection_disabled", "download_run", "run_from_odd_place", "odd_startup",
    "cleaner_run", "remote_tool_run", "mass_deletion", "backdated_file", "large_upload",
    "odd_hours",
)
# Found by the other rules, and unusual too
ALSO = ("failures_then_logon", "log_cleared", "clock_changed", "conflicting_records")
UNUSUAL = (*ALSO, *RULES)
