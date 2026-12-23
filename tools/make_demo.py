"""Builds demo/relictra-demo-SYNTHETIC.E01, a small disk image with a made-up story.

Nothing in it comes from a real person or computer. Names, serial numbers and times are invented,
and all websites use names that are reserved for examples. The image exists so that people can try
RELICTRA, and so that the tests can read a real NTFS volume.

Runs on Linux as root and needs ntfs-3g and ewf-tools:
    python tools/make_demo.py
"""

import ctypes
import ctypes.util
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend" / "tests"))
from build import (  # noqa: E402
    DWord,
    chrome_history,
    filetime,
    hive,
    journal,
    lnk,
    recycled,
    system_hive,
    tree,
    user_assist,
)

NAME = "relictra-demo-SYNTHETIC"
SIZE = 24 << 20
START = 1 << 20  # where the partition begins
LOCAL = timezone(timedelta(hours=3))  # Istanbul
SID = "S-1-5-21-1000000001-1000000002-1000000003-1001"
HOME = "Users/alex"
KESTREL = f"{HOME}/Documents/Kestrel"
STICK = "SYNTHETIC Stick 8GB USB Device"
CREATED, DELETED, CLOSED, ADDED, NEW_NAME = 0x100, 0x200, 0x80000000, 0x2, 0x2000


def at(text: str, extra: int = 0) -> str:
    """Local time of the story as UTC. A few odd microseconds, as real clocks have."""
    moment = datetime.fromisoformat(text).replace(tzinfo=LOCAL) + timedelta(microseconds=extra)
    return moment.astimezone(UTC).isoformat()


def run(*command) -> None:
    subprocess.run([str(c) for c in command], check=True, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL)


def visits() -> list[tuple]:
    pages = [
        ("https://intranet.example.com/", "Example Corp intranet", 1),
        ("https://mail.example.com/inbox", "Inbox", 2),
        ("https://intranet.example.com/projects/kestrel", "Project Kestrel", 0),
        ("https://news.example.org/", "Example News", 0),
        ("https://docs.example.net/bearings", "Bearing tables", 0),
    ]
    chance = random.Random(20260319)
    found = []
    day = datetime(2026, 2, 23)
    while day < datetime(2026, 3, 20):
        if day.weekday() < 5:
            for _ in range(chance.randint(6, 11)):
                when = day + timedelta(minutes=chance.randint(9 * 60, 17 * 60 + 40),
                                       seconds=chance.randint(0, 59))
                found.append((at(when.isoformat(), chance.randint(1, 999_999)),
                              *chance.choice(pages)))
        day += timedelta(days=1)
    night = [
        ("2026-03-19T23:31:12", "https://search.example.com/?q=copy+large+folder+to+usb",
         "copy large folder to usb - Example Search", 1),
        ("2026-03-19T23:52:40", "https://search.example.com/?q=delete+files+permanently",
         "delete files permanently - Example Search", 1),
        ("2026-03-19T23:53:25", "https://tools.example.net/sdelete", "Secure delete", 0),
    ]
    found += [(at(t, 123_457), *rest) for t, *rest in night]
    return sorted(found)


def user_hive() -> bytes:
    explorer = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"
    programs = "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}"
    return hive(tree({
        f"{explorer}\\UserAssist\\{programs}\\Count": (at("2026-03-19T23:55:10"), dict([
            user_assist("{6D809377-6AF0-444B-8957-A3773F02200E}\\Example CAD\\cad.exe",
                        at("2026-03-19T16:48:02", 311_207), 41),
            user_assist("C:\\Users\\alex\\Downloads\\sdelete64.exe",
                        at("2026-03-19T23:55:09", 648_113), 1),
        ])),
        f"{explorer}\\RunMRU": (at("2026-03-19T23:56:30", 5_511), {"a": "cmd\\1", "MRUList": "a"}),
        f"{explorer}\\TypedPaths": (at("2026-03-19T23:41:55", 77_001), {"url1": "E:\\backup"}),
        "Software\\Microsoft\\Windows\\CurrentVersion\\Run": (at("2026-03-02T10:20:31", 90_113), {
            "Example Sync": '"C:\\Program Files\\Example Sync\\sync.exe" /background',
            "Updater": "C:\\Users\\alex\\AppData\\Local\\Temp\\upd\\updater.exe",
        }),
    }), "NTUSER.DAT")


def software_hive() -> bytes:
    version = "Microsoft\\Windows NT\\CurrentVersion"
    installed = "Microsoft\\Windows\\CurrentVersion\\Uninstall"
    return hive(tree({
        version: (at("2026-01-10T11:02:00"), {
            "ProductName": "Windows 10 Pro", "CurrentBuild": "26100", "SystemRoot": "C:\\Windows",
            "InstallDate": DWord(int(datetime(2026, 1, 10, 8, 2, tzinfo=UTC).timestamp())),
            "RegisteredOwner": "SYNTHETIC DEMO",
        }),
        f"{version}\\ProfileList\\{SID}": (
            at("2026-01-10T11:05:00"), {"ProfileImagePath": "C:\\Users\\alex"}),
        f"{installed}\\ExampleCAD": (at("2026-01-12T09:30:00"), {
            "DisplayName": "Example CAD", "DisplayVersion": "7.1", "Publisher": "Example Corp",
            "InstallDate": "20260112"}),
    }), "SOFTWARE")


def build(volume: Path) -> dict[str, tuple[str, str]]:
    """Fills the mounted volume. Returns the creation and change time of each file."""
    times: dict[str, tuple[str, str]] = {}

    def put(path: str, data: bytes | str, created: str, changed: str | None = None) -> None:
        target = volume / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data if isinstance(data, bytes) else data.encode())
        times[path] = (created, changed or created)

    old = at("2026-01-10T11:00:00", 400_321)
    config = "Windows/System32/config"
    seen = {"0064": at("2026-03-19T23:38:20", 95_000), "0065": at("2026-03-19T23:38:20", 95_000),
            "0066": at("2026-03-19T23:38:20", 95_000), "0067": at("2026-03-19T23:58:02", 41_000)}
    bam = "ControlSet001\\Services\\bam\\State\\UserSettings\\" + SID
    put(f"{config}/SYSTEM", system_hive(
        usb=[("SYNTHET", "Stick_8GB", "SYN00012345", STICK, seen)],
        extra={bam: (at("2026-03-19T23:55:11"), {
            "|Device|HarddiskVolume3|Users|alex|Downloads|sdelete64.exe".replace("|", "\\"):
                struct.pack("<QQQ", filetime(at("2026-03-19T23:55:10", 2_113)), 0, 0)})},
    ), old, at("2026-03-19T23:59:40", 20_011))
    put(f"{config}/SOFTWARE", software_hive(), old, at("2026-03-19T23:59:40", 20_101))
    put(f"{HOME}/NTUSER.DAT", user_hive(), old, at("2026-03-19T23:59:41", 7_001))
    put("Windows/INF/setupapi.dev.log",
        "[Device Install Log]\r\n     OS Version = 10.0.26100\r\n\r\n"
        ">>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_SYNTHET&Prod_Stick_8GB"
        "&Rev_1.00\\SYN00012345&0]\r\n>>>  Section start 2026/03/19 23:38:20.017\r\n"
        "<<<  Section end 2026/03/19 23:38:21.240\r\n<<<  [Exit status: SUCCESS]\r\n",
        old, at("2026-03-19T23:38:21", 240_000))

    put(f"{HOME}/Desktop/READ ME - SYNTHETIC.txt",
        "SYNTHETIC DEMO DATA. Everything on this volume was made up to try RELICTRA.\r\n",
        at("2026-01-10T11:30:00", 818_202))
    put(f"{KESTREL}/design.docx", "SYNTHETIC design notes\r\n" * 40,
        at("2026-02-24T10:12:09", 531_004), at("2026-03-18T15:20:44", 100_207))
    put(f"{KESTREL}/budget.xlsx", "SYNTHETIC budget\r\n" * 60,
        at("2026-02-25T13:40:51", 77_120), at("2026-03-17T11:05:10", 300_909))
    # A whole second, and earlier than the volume says: this one was set by a program.
    put(f"{KESTREL}/minutes.docx", "SYNTHETIC minutes\r\n" * 12, at("2025-11-03T09:00:00"))
    drawings = [f"drawing-{n:02}.dwg" for n in range(1, 25)]
    for n, name in enumerate(drawings):
        put(f"{KESTREL}/drawings/{name}", f"SYNTHETIC drawing {n}\r\n" * 30,
            at("2026-03-02T09:30:00", n * 41_000_113 + 7))

    tool = f"{HOME}/Downloads/sdelete64.exe"
    put(tool, "SYNTHETIC. This is not a program.\r\n", at("2026-03-19T23:53:58", 902_114))
    (volume / f"{tool}:Zone.Identifier").write_bytes(
        b"[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://tools.example.net/sdelete\r\n"
        b"HostUrl=https://tools.example.net/files/sdelete64.exe\r\n")

    recent = f"{HOME}/AppData/Roaming/Microsoft/Windows/Recent"
    for name, path, drive, serial, label, first, last in (
        ("design.docx", "C:\\Users\\alex\\Documents\\Kestrel\\design.docx", 3, 0x5EEDC0DE, "",
         at("2026-02-24T10:12:20", 18_330), at("2026-03-19T23:35:04", 660_128)),
        ("design (backup).docx", "E:\\backup\\design.docx", 2, 0x57C1C8ED, "SYNTHETIC",
         at("2026-03-19T23:44:31", 209_557), at("2026-03-19T23:44:31", 209_557)),
        ("budget (backup).xlsx", "E:\\backup\\budget.xlsx", 2, 0x57C1C8ED, "SYNTHETIC",
         at("2026-03-19T23:46:02", 511_090), at("2026-03-19T23:46:02", 511_090)),
    ):
        copied = at("2026-03-19T23:42:18", 4_000)
        put(f"{recent}/{name}.lnk", lnk(path, drive=drive, serial=serial, label=label, size=960,
            times=(copied if drive == 2 else first,) * 3), first, last)

    history = volume.parent / "History"
    chrome_history(history, visits(), [(
        at("2026-03-19T23:53:57", 31_009), "C:\\Users\\alex\\Downloads\\sdelete64.exe",
        "https://tools.example.net/files/sdelete64.exe", 35)])
    put(f"{HOME}/AppData/Local/Google/Chrome/User Data/Default/History", history.read_bytes(),
        old, at("2026-03-19T23:54:00", 88_007))

    bin_ = f"$Recycle.Bin/{SID}"
    when = at("2026-03-19T23:49:20", 410_020)
    put(f"{bin_}/$IK3STRL.pptx",
        recycled("C:\\Users\\alex\\Documents\\Kestrel\\offer.pptx", when, 1960), when)
    put(f"{bin_}/$RK3STRL.pptx", "SYNTHETIC offer\r\n" * 115, at("2026-03-05T14:02:33", 60_706))

    # The drawings are deleted. The journal, written below, says when.
    folder = (volume / KESTREL / "drawings").stat().st_ino
    entries = {n: (volume / KESTREL / "drawings" / n).stat().st_ino for n in drawings}
    changes = [(at("2026-03-19T23:53:58", 902_114), "sdelete64.exe", CREATED | ADDED | CLOSED,
                (volume / tool).stat().st_ino, (volume / tool).parent.stat().st_ino)]
    for n, name in enumerate(drawings):
        changes.append((at("2026-03-19T23:56:41", n * 137_000), name, DELETED | CLOSED,
                        entries[name], folder))
        path = f"{KESTREL}/drawings/{name}"
        set_times(volume / path, *times.pop(path), at("2026-03-19T23:56:41", n * 137_000))
        (volume / path).unlink()
    (volume.parent / "journal").write_bytes(journal(changes))
    return times


def add_journal(volume: Path, data: Path) -> None:
    """The driver refuses to touch $Extend, but its library does not."""
    lib = ctypes.CDLL(ctypes.util.find_library("ntfs-3g"), use_errno=True)
    for name in ("ntfs_mount", "ntfs_pathname_to_inode", "ntfs_create"):
        getattr(lib, name).restype = ctypes.c_void_p
    lib.ntfs_pathname_to_inode.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p]
    lib.ntfs_create.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p, ctypes.c_uint8, ctypes.c_uint32]
    lib.ntfs_inode_close.argtypes = [ctypes.c_void_p]
    lib.ntfs_umount.argtypes = [ctypes.c_void_p, ctypes.c_int]
    opened = lib.ntfs_mount(str(volume).encode(), 0)
    folder = lib.ntfs_pathname_to_inode(opened, None, b"$Extend")
    name = "$UsnJrnl"
    file = lib.ntfs_create(folder, 0, name.encode("utf-16-le"), len(name), 0o100000)
    if not file:
        raise OSError(ctypes.get_errno(), "The change journal could not be created")
    lib.ntfs_inode_close(file)
    lib.ntfs_inode_close(folder)
    lib.ntfs_umount(opened, 0)
    run("ntfscp", "-f", "-N", "$J", volume, data, "$Extend/$UsnJrnl")


def set_times(path: Path, created: str, changed: str, entry: str | None = None) -> None:
    values = struct.pack("<QQQQ", *map(filetime, (created, changed, changed, entry or changed)))
    os.setxattr(path, "system.ntfs_times", values)


def settle_names(image: Path) -> None:
    """The driver writes the time of the build into each name. Put the time of the story there,
    except for the one file whose times are meant to disagree."""
    data = bytearray(image.read_bytes())
    cluster = struct.unpack_from("<H", data, 11)[0] * data[13]
    table = struct.unpack_from("<Q", data, 48)[0] * cluster
    odd = "minutes.docx".encode("utf-16-le")
    for place in range(table, len(data) - 1024, 1024):
        if data[place : place + 4] != b"FILE":
            break
        # The last two bytes of each sector are kept at the start of the entry.
        offset, count = struct.unpack_from("<HH", data, place + 4)
        kept = place + offset
        ends = [place + n * 512 - 2 for n in range(1, count)]
        for n, end in enumerate(ends, 1):
            data[end : end + 2] = data[kept + n * 2 : kept + n * 2 + 2]
        own, here = None, place + struct.unpack_from("<H", data, place + 20)[0]
        while here < place + 1000:
            kind, length = struct.unpack_from("<II", data, here)
            if kind == 0xFFFFFFFF or length < 24:
                break
            body = here + struct.unpack_from("<H", data, here + 20)[0]
            if kind == 0x10:
                own = bytes(data[body : body + 32])
            elif kind == 0x30 and own:
                name = data[body + 66 : body + 66 + data[body + 64] * 2]
                if name == odd:
                    own = struct.pack("<Q", filetime(at("2026-03-10T16:14:27", 385_116))) * 4
                data[body + 8 : body + 40] = own
            here += length
        for n, end in enumerate(ends, 1):
            data[kept + n * 2 : kept + n * 2 + 2] = data[end : end + 2]
            data[end : end + 2] = data[kept : kept + 2]
    image.write_bytes(data)


def main() -> None:
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        volume, mount = work / "volume.raw", work / "mount"
        with volume.open("wb") as f:
            f.truncate(SIZE - START)
        mount.mkdir()
        run("mkfs.ntfs", "-q", "-F", "-s", "512", "-p", str(START // 512), "-L", "SYNTHETIC",
            volume)
        run("ntfs-3g", "-o", "streams_interface=windows,show_sys_files", volume, mount)
        try:
            times = build(mount)
            for path, (created, changed) in times.items():
                set_times(mount / path, created, changed)
            for folder in sorted(p for p in mount.rglob("*") if p.is_dir()):
                name = folder.relative_to(mount).parts[0]
                if name != "$Extend":
                    set_times(folder, at("2026-01-10T11:00:00", 400_321),
                              at("2026-03-19T23:57:00", 1_009))
        finally:
            run("umount", mount)
        add_journal(volume, work / "journal")
        settle_names(volume)

        disk = work / f"{NAME}.raw"
        first, count = START // 512, (SIZE - START) // 512
        table = bytearray(512)
        table[440:444] = b"SYNT"
        table[446:462] = struct.pack("<B3sB3sII", 0, bytes(3), 7, bytes(3), first, count)
        table[510:] = b"\x55\xaa"
        disk.write_bytes(bytes(table).ljust(START, b"\0") + volume.read_bytes())
        run("ewfacquire", "-u", "-c", "deflate:best", "-S", "1GiB", "-m", "fixed", "-M", "logical",
            "-C", "SYNTHETIC", "-D", "SYNTHETIC demo image for RELICTRA", "-e", "RELICTRA",
            "-E", "DEMO-1", "-N", "Made up. No real person or computer.", "-t", work / NAME, disk)
        (ROOT / "demo").mkdir(exist_ok=True)
        shutil.copy(work / f"{NAME}.E01", ROOT / "demo" / f"{NAME}.E01")
    print(ROOT / "demo" / f"{NAME}.E01")


if __name__ == "__main__":
    main()
