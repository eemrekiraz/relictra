"""Readers of single Windows artefacts. Made-up files come from build.py, published ones from
samples/ (see its README)."""

import lzma
import sqlite3
import struct
import uuid
from pathlib import Path

import pytest
from build import (
    DWord,
    chrome_cache,
    chrome_history,
    chrome_session,
    empty_jump_list,
    hive,
    journal,
    lnk,
    recycled,
    system_hive,
    tree,
    user_assist,
)

from relictra.formats import detect
from relictra.parsers import PARSERS, About, ParsedEvent, ParseFailure, ParseIssue
from relictra.parsers.hive_logs import OLDER, finish
from relictra.parsers.scope import of_interest
from relictra.parsers.shell import _application, _named

SAMPLES = Path(__file__).parent / "samples"
NOON = "2026-03-01T12:00:00+00:00"


def read(parser: str, path: Path, config=None, **about):
    about.setdefault("filename", path.name)
    items = list(PARSERS[parser].parse(path, config or {}, About(**about)))
    events = [i for i in items if isinstance(i, ParsedEvent)]
    assert len({e.locator for e in events}) == len(events), "a locator must name one event"
    return events, [i for i in items if isinstance(i, ParseIssue)]


def made(tmp_path, data: bytes, name="file.bin") -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def unpacked(tmp_path, name: str) -> Path:
    return made(tmp_path, lzma.open(SAMPLES / f"{name}.xz").read(), name)


def only(events, type_):
    (event,) = [e for e in events if e.event_type == type_]
    return event


# Registry


def test_usb_history_from_a_system_hive(tmp_path):
    path = made(tmp_path, system_hive(usb=[(
        "SYN", "Stick", "SN0001", "SYNTHETIC Stick", {"0065": NOON, "0067": NOON})]))
    events, issues = read("registry", path)
    first = only(events, "device.first_connected")
    assert first.time.utc.isoformat() == NOON
    assert (first.payload["serial"], first.computer) == ("SN0001", "DEMO-PC")
    assert only(events, "device.removed").payload["name"] == "SYNTHETIC Stick"
    assert issues == []


def test_a_serial_number_that_windows_made_up_is_not_reported_as_one(tmp_path):
    path = made(tmp_path, system_hive(usb=[(
        "SYN", "Stick", "7&2b1f&0", "SYNTHETIC Stick", {"0065": NOON})]))
    events, _ = read("registry", path)
    assert "serial" not in only(events, "device.first_connected").payload


def test_services_outside_the_usual_folders(tmp_path):
    def service(image):
        return NOON, {"ImagePath": image, "Type": DWord(16), "Start": DWord(2)}

    base = "ControlSet001\\Services"
    path = made(tmp_path, system_hive(extra={
        f"{base}\\Normal": service("C:\\Windows\\System32\\svchost.exe -k x"),
        f"{base}\\Temp": service("C:\\Windows\\Temp\\a.exe"),
        f"{base}\\Odd": service("C:\\odd\\b.exe"),
    }))
    events, _ = read("registry", path)
    found = {e.payload["ServiceName"] for e in events if e.event_type == "startup.service"}
    assert found == {"Temp", "Odd"}


def test_programs_that_a_user_started(tmp_path):
    base = "Software\\Microsoft\\Windows\\CurrentVersion"
    count = f"{base}\\Explorer\\UserAssist\\{{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}}\\Count"
    path = made(tmp_path, hive(tree({
        count: (NOON, dict([user_assist("C:\\a\\tool.exe", NOON, 4)])),
        f"{base}\\Run": (NOON, {"Updater": "C:\\x\\up.exe"}),
    })))
    events, _ = read("registry", path, user_name="alex", user_sid="S-1-5-21-1-2-3-1001")
    ran = only(events, "program.run")
    assert (ran.payload["path"], ran.payload["run_count"]) == ("C:\\a\\tool.exe", 4)
    assert (ran.user_name, ran.user_sid) == ("alex", "S-1-5-21-1-2-3-1001")
    assert only(events, "startup.program").payload["command"] == "C:\\x\\up.exe"


def test_programs_that_a_policy_starts(tmp_path):
    """The one place where a hidden monitoring program set itself up on a published image."""
    base = "Microsoft\\Windows\\CurrentVersion"
    path = made(tmp_path, hive(tree({
        "Microsoft\\Windows NT\\CurrentVersion": (NOON, {"ProductName": "SYNTHETIC"}),
        f"{base}\\Policies\\Explorer\\Run": (NOON, {"application": "D:\\Watcher\\watcher.exe hs"}),
        f"WOW6432Node\\{base}\\RunOnce": (NOON, {"Once": "C:\\x\\once.exe"}),
    })))
    events, _ = read("registry", path)
    assert {e.payload["command"] for e in events if e.event_type == "startup.program"} == {
        "D:\\Watcher\\watcher.exe hs", "C:\\x\\once.exe"}


def shell_item(kind: int, rest: bytes) -> bytes:
    return struct.pack("<HB", len(rest) + 3, kind) + rest


def folder_item(name: str) -> bytes:
    """A folder as Explorer writes it: a short name, then a block with the long one."""
    long = name.encode("utf-16-le") + b"\0\0"
    block = struct.pack("<HHI", 46 + len(long) + 2, 9, 0xBEEF0004) + bytes(38) + long + b"\0\0"
    return bytes(9) + b"\x10\0" + b"SHORT~1\0" + block


def test_folders_opened_in_explorer(tmp_path):
    guid = uuid.UUID
    this_pc = shell_item(0x1F, b"\x50" + guid("20D04FE0-3AEA-1069-A2D8-08002B30309D").bytes_le)
    items = {
        "0": this_pc,
        "0\\0": shell_item(0x2F, b"C:\\".ljust(22, b"\0")),
        "0\\0\\0": shell_item(0x31, b"\0" + folder_item("Fotoğraflar")),
        "0\\1": shell_item(
            0x2E, b"\x80" + guid("B4BFCC3A-DB2C-424C-B029-7FE99A87C641").bytes_le),
        # A drive that Windows offered to open when it was plugged in
        "1": shell_item(0x1F, bytes.fromhex("002f0010b7a6f51900") + b"/E:\\".ljust(60, b"\0")),
        "1\\0": shell_item(0x31, b"\0" + folder_item("Watcher")),
        "2": shell_item(0x1F, b"\x44" + guid("59031A47-3F72-44A7-89C5-5595FE6B30EE").bytes_le),
        "2\\0": shell_item(0x74, b"\0\x1c\0CFSF\x16\0\x31\0" + folder_item("Cloud")),
        "3": shell_item(0x1F, b"\x42" + guid("11111111-2222-3333-4444-555555555555").bytes_le),
        "4": shell_item(0x1F, b"\x70" + guid("26EE0668-A00A-44D7-9371-BEB064C98683").bytes_le),
        "4\\0": shell_item(1, bytes.fromhex("008421de39050000000000")),
        "4\\0\\0": shell_item(
            0x71, b"\x80" + bytes(10) + guid("BB06C0E4-D293-4F75-8A90-CB05B6477EEE").bytes_le),
        # Windows 11 writes a zero before the number of the folder
        "6": shell_item(0x1F, b"\0" + guid("088E3905-0323-4B02-9826-5D99428E115F").bytes_le),
        "6\\0": shell_item(0x31, b"\0" + folder_item("Tools")),
        "5": shell_item(0x1F, bytes.fromhex("00d102d5dfa323c3020400000000") + bytes(80)),
    }
    base = "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU"
    keys = {base: (NOON, {})}
    for place, item in items.items():
        above, _, number = f"{base}\\{place}".rpartition("\\")
        keys[f"{base}\\{place}"] = (NOON, {})
        keys[above][1][number] = item
    keys["CLSID\\{11111111-2222-3333-4444-555555555555}"] = (NOON, {"": "SYNTHETIC Sync"})
    events, _ = read("registry", made(tmp_path, hive(tree(keys))), user_name="alex")
    assert {e.payload["path"] for e in events if e.event_type == "folder.opened"} == {
        "This PC", "C:", "C:\\Fotoğraflar", "Desktop", "E:", "E:\\Watcher", "User folder",
        "User folder\\Cloud", "SYNTHETIC Sync", "Control Panel",
        "Control Panel\\System and Security", "Control Panel\\System and Security\\System",
        "Search results", "Downloads", "Downloads\\Tools"}


def test_program_cache_writes_a_path_one_way(tmp_path):
    entries = b""
    for path in ("C:\\a.exe", "\\\\?\\C:\\b.exe"):
        text = path.encode("utf-16-le")
        body = struct.pack("<H", len(text)) + text + bytes(8) + bytes(4)
        entries += b"10ts" + bytes(4) + struct.pack("<I", len(body)) + body
    data = struct.pack("<I", 0x34).ljust(0x34, b"\0") + entries
    cache = "ControlSet001\\Control\\Session Manager\\AppCompatCache"
    system = system_hive(extra={cache: (NOON, {"AppCompatCache": data})})
    events, _ = read("registry", made(tmp_path, system))
    known = [e.payload["path"] for e in events if e.event_type == "program.known"]
    assert known == ["C:\\a.exe", "C:\\b.exe"]


def test_published_hives(tmp_path):
    events, _ = read("registry", unpacked(tmp_path, "NTUSER.DAT"))
    assert {"program.run", "startup.program"} <= {e.event_type for e in events}
    events, _ = read("registry", unpacked(tmp_path, "amcache.hve"))
    known = [e for e in events if e.event_type == "program.known"]
    assert len(known) > 100
    assert all(len(e.payload["sha1"]) == 40 for e in known if "sha1" in e.payload)


def test_an_unknown_hive_and_a_damaged_one_are_told_apart(tmp_path):
    events, issues = read("registry", made(tmp_path, hive(tree({"Other": (NOON, {"a": "b"})}))))
    assert events == []
    assert "not one that RELICTRA knows" in issues[0].message
    with pytest.raises(ParseFailure):
        read("registry", made(tmp_path, b"regf" + bytes(5000)))


def test_changes_waiting_in_the_log_files_are_added_to_a_working_copy(tmp_path):
    path = unpacked(tmp_path, "transactions_NTUSER.DAT")
    logs = [unpacked(tmp_path, f"transactions_ntuser.dat.log{n}") for n in (1, 2)]
    before = path.read_bytes()
    assert finish(path, logs) > 0
    after = path.read_bytes()
    assert after != before
    assert struct.unpack_from("<I", after, 4) == struct.unpack_from("<I", after, 8)
    assert finish(path, logs) == 0  # nothing is left to add
    assert read("registry", path)[0]


def test_log_files_older_than_the_hive_do_not_turn_it_back(tmp_path):
    """An image of a running computer copies the log files minutes before or after the hive."""
    path = unpacked(tmp_path, "transactions_NTUSER.DAT")
    logs = [unpacked(tmp_path, f"transactions_ntuser.dat.log{n}") for n in (1, 2)]
    hive_ = bytearray(path.read_bytes())
    root = 4096 + struct.unpack_from("<I", hive_, 36)[0] + 4
    assert hive_[root : root + 2] == b"nk"
    struct.pack_into("<Q", hive_, root + 4, 133_900_000_000_000_000)  # written in 2025
    path.write_bytes(hive_)
    assert finish(path, logs) == OLDER
    assert path.read_bytes() == hive_


# Files that a user opened


def test_shortcut_to_a_removable_drive(tmp_path):
    path = made(tmp_path, lnk("E:\\plan.docx", drive=2, serial=0x1234ABCD, label="STICK",
                              times=(NOON,) * 3), "plan.lnk")
    events, _ = read("lnk", path, user_name="alex")
    made_ = only(events, "file.created")
    assert made_.payload["path"] == "E:\\plan.docx"
    assert made_.payload["drive_type"] == "removable"
    assert made_.payload["volume_serial"] == "1234ABCD"
    assert made_.payload["volume_label"] == "STICK"
    assert "says a shortcut" in made_.summary


def test_the_empty_time_of_a_drive_is_not_a_time(tmp_path):
    """FAT has no times for the top folder of a drive. Windows then says 1980-01-01, local time."""
    empty = "1980-01-01T04:00:00+00:00"
    path = made(tmp_path, lnk("D:\\", drive=2, times=(empty,) * 3), "stick.lnk")
    events, _ = read("lnk", path)
    assert [(e.event_type, e.time) for e in events] == [("shortcut.target", None)]
    assert events[0].payload["target_times"]


def test_published_shortcut_jump_lists_and_recycle_bin_record():
    assert read("lnk", SAMPLES / "example.lnk")[0]
    events, _ = read("jumplist", SAMPLES / "1b4dd67f29cb1962.automaticDestinations-ms")
    assert only(events[:1], "file.used").payload["application"]
    assert read("jumplist", SAMPLES / "5afe4de1b92fc382.customDestinations-ms")[0]
    (gone,), _ = read("recycle_bin", SAMPLES / "$I103S5F.jpg")
    assert gone.payload["path"] == "C:\\Users\\random\\Downloads\\bunnies.jpg"
    assert gone.payload["file_size"] == 222255
    assert gone.payload["content_kept_as"] == "$R103S5F.jpg"


def test_a_well_known_folder_in_a_jump_list_shows_its_path(tmp_path):
    data = (SAMPLES / "1b4dd67f29cb1962.automaticDestinations-ms").read_bytes()
    folder = "C:\\Users\\bperry\\Downloads"
    known = "knownfolder:{374DE290-123F-4565-9164-39C4925E467B}"[: len(folder)]  # same length
    assert data.count(folder.encode("utf-16-le")) == 1
    data = data.replace(folder.encode("utf-16-le"), known.encode("utf-16-le"))
    events, _ = read("jumplist", made(tmp_path, data, "1b4dd67f29cb1962.automaticDestinations-ms"))
    assert folder in {e.payload["path"] for e in events}
    assert not [e for e in events if "knownfolder" in e.summary]


def test_a_jump_list_entry_that_is_only_a_number_tells_what_it_opened():
    link = {"path": "C:\\Windows\\System32\\mstsc.exe", "arguments": '/v:"192.0.2.7"',
            "description": "Connect to 192.0.2.7 with Remote Desktop Connection"}
    assert _named("a30fda5a21febf99", link) == (link["path"], link["description"])
    del link["description"]
    assert _named("a30fda5a21febf99", link)[1] == 'C:\\Windows\\System32\\mstsc.exe /v:"192.0.2.7"'
    assert _named("a30fda5a21febf99", {}) == ("a30fda5a21febf99",) * 2
    assert _named("D:\\plan.docx", link) == ("D:\\plan.docx",) * 2


def test_numbers_of_applications_belong_to_their_names():
    """Windows makes the number of a jump list from the name that a program registers."""
    def number(name: str) -> str:
        value = 2**64 - 1
        for byte in name.upper().encode("utf-16-le"):
            value ^= byte
            for _ in range(8):
                value = value >> 1 ^ (0x92C64265D32139A4 if value & 1 else 0)
        return f"{value:x}"

    programs = "{6D809377-6AF0-444B-8957-A3773F02200E}\\"
    windows = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\"
    for name, shown in {
        "Microsoft.Windows.RemoteDesktop": "Remote Desktop",
        "Microsoft.Windows.Explorer": "Windows Explorer",
        "Chrome": "Chrome",
        "MSEdge": "Edge",
        windows + "notepad.exe": "Notepad",
        windows + "WindowsPowerShell\\v1.0\\powershell.exe": "PowerShell",
        programs + "Android\\Android Studio\\bin\\studio64.exe": "Android Studio",
        "Microsoft.WindowsNotepad_8wekyb3d8bbwe!App": "Notepad",
        "Microsoft.WindowsTerminal_8wekyb3d8bbwe!App": "Windows Terminal",
        "Microsoft.Windows.Photos_8wekyb3d8bbwe!App": "Photos",
        "Microsoft.Paint_8wekyb3d8bbwe!App": "Paint",
        "Microsoft.XboxGamingOverlay_8wekyb3d8bbwe!App": "Game Bar",
        "Microsoft.ZuneMusic_8wekyb3d8bbwe!Microsoft.ZuneMusic": "Media Player",
        "MicrosoftCorporationII.WindowsSubsystemForAndroid_8wekyb3d8bbwe!App":
            "Windows Subsystem for Android",
    }.items():
        assert _application(f"{number(name)}.automaticDestinations-ms") == (number(name), shown)


def test_an_empty_jump_list_is_not_an_error(tmp_path):
    path = made(tmp_path, empty_jump_list(), "1b4dd67f29cb1962.automaticDestinations-ms")
    assert read("jumplist", path) == ([], [])


def test_recycle_bin_record(tmp_path):
    path = made(tmp_path, recycled("C:\\a\\ığüş.txt", NOON, 5), "$IAAAAAA.txt")
    (gone,), _ = read("recycle_bin", path)
    assert (gone.payload["path"], gone.time.utc.isoformat()) == ("C:\\a\\ığüş.txt", NOON)


def test_prefetch_gives_one_event_for_each_run_it_holds():
    events, _ = read("prefetch", SAMPLES / "CMD.EXE-087B4001.pf")
    assert {e.event_type for e in events} == {"program.run"}
    assert events[0].payload["run_count"] == 2
    assert events[0].payload["path"] == "\\WINDOWS\\SYSTEM32\\CMD.EXE"


def test_a_program_started_from_another_volume_keeps_the_number_of_that_volume():
    """The volume with Windows is the one that its core library was loaded from."""
    from relictra.parsers.shell import _place_of

    windows, stick = "\\VOLUME{01-aa}", "\\VOLUME{00-bb}"
    volumes = [{"path": stick, "serial": "BB"}, {"path": windows, "serial": "AA"}]
    files = [f"{windows}\\WINDOWS\\SYSTEM32\\NTDLL.DLL", f"{stick}\\W\\W.EXE"]
    assert _place_of(files[1], files, volumes) == (files[1], "BB")
    word = f"{windows}\\PROGRAM FILES\\WINWORD.EXE"
    assert _place_of(word, files, volumes) == ("\\PROGRAM FILES\\WINWORD.EXE", None)


# File system


def test_published_file_table(tmp_path):
    path = unpacked(tmp_path, "MFT")
    events, issues = read("mft", path)
    types = {e.event_type for e in events}
    assert types == {"file.created", "file.changed", "file.deleted_entry", "file.downloaded"}
    assert any("were not made into events" in i.message for i in issues)
    everything, _ = read("mft", path, {"files": "all"})
    assert len(everything) > 10 * len(events)
    assert not any("[UNKNOWN]" in e.summary or "[Orphaned]" in e.summary for e in everything)


@pytest.mark.parametrize(("path", "wanted"), [
    ("Users\\alex\\Documents\\plan.docx", True),
    ("[Orphaned]\\plan.docx", True),
    ("[Orphaned]\\alex\\Documents\\plan.docx", True),
    ("[Orphaned]\\tool.exe", True),
    ("[Orphaned]\\helper.dll", True),
    # What an upgrade of Windows leaves behind, a hundred thousand files at a time
    ("$WINDOWS.~BT\\Sources\\setup.exe", False),
    ("[Orphaned]\\$WINDOWS.~BT\\DUImageSandbox\\a.txt", False),
    ("$GetCurrent\\media\\sources\\boot.wim", False),
    ("[Orphaned]\\amd64_x_31bf3856ad364e35_10.0.1_none_01f6905614500308\\a.txt", False),
    ("[Orphaned]\\dpnsvr.exe.mui", False),
    ("[Orphaned]\\x~31bf3856ad364e35~amd64~~10.0.1.mum", False),
    ("[Orphaned]\\ServiceProfiles\\LocalService\\a.txt", False),
    ("[Orphaned]\\alex\\AppData\\Local\\Temp\\a.txt", False),
    ("[Orphaned]\\alex\\AppData\\Local\\Temp\\a.exe", True),
])
def test_which_files_become_events(path, wanted):
    assert of_interest(path) is wanted


def test_change_journal(tmp_path):
    events, _ = read("usn_journal", SAMPLES / "UsnJrnl.raw")
    assert [e.event_type for e in events] == [
        "file.created", "file.renamed", "file.created", "file.renamed"]
    assert events[1].payload["old_path"] == "Nieuw - Tekstdocument.txt"
    path = made(tmp_path, bytes(8192) + journal([(NOON, "a.txt", 0x80000200, 40, 5)]))
    (gone,), _ = read("usn_journal", path, folder=lambda entry, sequence: "Users\\alex")
    assert (gone.event_type, gone.payload["path"]) == ("file.deleted", "Users\\alex\\a.txt")


# Browsers and network


def test_the_journal_still_names_folders_that_are_gone(tmp_path):
    """The file table has forgotten them, but their own deletion is in the journal."""
    deleted = 0x80000200
    path = made(tmp_path, journal([
        (NOON, "old.txt", deleted, 90, 71),
        (NOON, "Inner\\", deleted, 71, 70),
        (NOON, "lost.txt", deleted, 91, 99),  # nothing names this folder
        (NOON, "Private\\", deleted, 70, 50),
        (NOON, "a.ico", deleted, 92, 60),
        (NOON, "Icons\\", deleted, 60, 50),
    ]), "$J")
    table = {50: "Users\\alex", 60: "[Orphaned]\\Icons"}
    events, _ = read("usn_journal", path, drive="C:\\", folder=lambda n, _: table.get(n))
    found = {e.payload["name"]: (e.payload["path"], e.payload["folder_known"]) for e in events}
    assert found == {
        "old.txt": ("C:\\Users\\alex\\Private\\Inner\\old.txt", True),
        "Inner": ("C:\\Users\\alex\\Private\\Inner", True),
        "Private": ("C:\\Users\\alex\\Private", True),
        "lost.txt": ("lost.txt", False),
        "a.ico": ("C:\\Users\\alex\\Icons\\a.ico", True),
        "Icons": ("C:\\Users\\alex\\Icons", True),
    }


def test_chrome_history(tmp_path):
    path = chrome_history(
        tmp_path / "History", [(NOON, "https://a.example.com/x", "A page", 1)],
        [(NOON, "C:\\d\\a.zip", "https://a.example.com/a.zip", 10)])
    events, _ = read("sqlite", path, filename="AppData\\Local\\Microsoft\\Edge\\User Data\\x")
    visit, download = events
    assert (visit.event_type, visit.time.utc.isoformat()) == ("web.visit", NOON)
    assert visit.payload["site"] == "a.example.com"
    assert (visit.payload["began_with"], visit.payload["browser"]) == ("typed", "Edge")
    assert (download.event_type, download.payload["path"]) == ("web.download", "C:\\d\\a.zip")


def test_history_that_is_still_in_the_write_ahead_log_is_read(tmp_path):
    path = chrome_history(tmp_path / "History")
    db = sqlite3.connect(path)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA wal_autocheckpoint=0")
    db.execute("INSERT INTO urls VALUES(1,'https://b.example.com/','B',1,0,0,0)")
    db.execute("INSERT INTO visits VALUES(1,1,13400000000000000,0,0,0,0)")
    db.commit()
    copy = tmp_path / "copy"
    copy.mkdir()
    (copy / "f0").write_bytes(path.read_bytes())
    assert read("sqlite", copy / "f0")[0] == []
    (copy / "f0-wal").write_bytes(path.with_name("History-wal").read_bytes())
    db.close()
    assert len(read("sqlite", copy / "f0")[0]) == 1


CHROME = "Users\\alex\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\"


def test_pages_in_open_and_closed_tabs(tmp_path):
    page = (NOON, "https://example.test/a", "Page Ä", "https://example.test/")
    path = made(tmp_path, chrome_session([page, page, (None, "chrome://newtab/", "New", "")]))
    (tab,), issues = read("chromium_session", path, filename=CHROME + "Current Session")
    assert (tab.event_type, tab.time.utc.isoformat()) == ("web.tab", NOON)
    assert tab.summary == "Page in a tab: https://example.test/a (Page Ä)"
    assert tab.payload["came_from"] == "https://example.test/"
    assert tab.payload["browser"] == "Chrome" and not issues

    path = made(tmp_path, chrome_session([page], command=1, version=3) + b"\x09\0\1cut")
    (tab,), issues = read("chromium_session", path, filename=CHROME + "Sessions\\Tabs_133")
    assert "closed tab" in tab.summary
    assert "middle of a record" in issues[0].message


def test_programs_noted_by_the_compatibility_assistant_of_windows_11(tmp_path):
    line = "C:\\Program Files\\Drawing\\drawing.exe|2026-03-01 12:00:00.000\r\n"
    path = made(tmp_path, line.encode() + b"cut off\r\n", "PcaAppLaunchDic.txt")
    assert detect(path.name, path.read_bytes(), 9).format == "pca"
    (ran,), (issue,) = read("pca", path)
    assert (ran.event_type, ran.time.utc.isoformat()) == ("program.run", NOON)
    assert ran.payload["path"] == "C:\\Program Files\\Drawing\\drawing.exe"
    assert issue.locator == "line 2"

    line = ("2026-03-01 12:00:00.000|2|%USERPROFILE%\\downloads\\setup.exe|a tool|"
            "a vendor|1.2|0006ab|Abnormal process exit with code 0x4c7\r\n")
    path = made(tmp_path, line.encode("utf-16-le"), "PcaGeneralDb0.txt")
    assert detect(path.name, path.read_bytes(), 9).format == "pca"
    (ran,), _ = read("pca", path)
    assert ran.summary == (
        "Program ran: %USERPROFILE%\\downloads\\setup.exe (Abnormal process exit with code 0x4c7)")
    assert (ran.payload["vendor"], ran.time.utc.isoformat()) == ("a vendor", NOON)


def test_commands_typed_into_powershell(tmp_path):
    text = "git clone https://example.test/a.git\r\nGet-Item `\r\n  -Path C:\\Ä\r\n\r\nls\r\n"
    path = made(tmp_path, text.encode(), "ConsoleHost_history.txt")
    assert detect(path.name, path.read_bytes(), 9).format == "powershell_history"
    events, _ = read("powershell_history", path, user_name="alex")
    assert [(e.locator, e.payload["command"]) for e in events] == [
        ("line 1", "git clone https://example.test/a.git"),
        ("line 2", "Get-Item \n  -Path C:\\Ä"),
        ("line 5", "ls"),
    ]
    assert {(e.event_type, e.time) for e in events} == {("command.typed", None)}
    assert events[0].user_name == "alex"


def test_a_session_file_that_cannot_be_read(tmp_path):
    for data in (b"other", chrome_session([], version=2)):
        with pytest.raises(ParseFailure):
            read("chromium_session", made(tmp_path, data), filename="Current Tabs")


def test_pages_in_the_browser_cache(tmp_path):
    site = "https://example.test"
    index = chrome_cache(tmp_path / "Cache", [
        (NOON, f"{site}/old", "text/html; charset=utf-8"),
        (NOON, f"1/0/_dk_{site} {site} {site}/new.pdf", "application/pdf"),
        (NOON, f"1/0/_dk_s_{site} {site} {site}/part", "text/html"),
        (NOON, f"{site}/a.png", "image/png"),
        (NOON, f"{site}/counter", "text/html", 0),
        (NOON, "https://googleads.g.doubleclick.net/pagead/ads?q=1", "text/html"),
        (NOON, "https://www.google.com/search?async=1&q=a+place", "application/json"),
        (NOON, "https://www.google.com/complete/search?q=a+pl", "text/javascript"),
    ])
    events, (note,) = read("chromium_cache", index, filename=CHROME + "Cache\\index")
    assert [e.payload["url"] for e in events] == [
        f"{site}/old", f"{site}/new.pdf", "https://www.google.com/search?async=1&q=a+place"
    ]
    assert {(e.event_type, e.time.utc.isoformat()) for e in events} == {("web.cached", NOON)}
    assert {e.payload["last_used"] for e in events} == {"2026-03-12T12:30:00+00:00"}
    assert note.message.startswith("5 images") and note.kind == "note"

    (tmp_path / "Cache" / "data_1").unlink()
    _, (issue,) = read("chromium_cache", index)
    assert issue.message == "Entries that could not be read: 1."


def test_firefox_history():
    (visit,), _ = read("sqlite", SAMPLES / "places.sqlite")
    assert visit.payload["url"] == "http://news.google.com/"
    assert visit.time_raw.startswith("2011-07-01T11:16:21.371935")


def test_another_sqlite_database_is_not_passed_off_as_history(tmp_path):
    path = tmp_path / "x.db"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE notes(a)")
    db.close()
    events, issues = read("sqlite", path)
    assert events == [] and "no browser history" in issues[0].message
    with pytest.raises(ParseFailure):
        read("sqlite", made(tmp_path, b"SQLite format 3\0" + b"\xff" * 5000))


def test_history_of_internet_explorer(tmp_path):
    path = unpacked(tmp_path, "WebCacheV01.dat")
    events, issues = read("esedb", path, user_name="test", zone="America/New_York")
    visits = [e for e in events if e.event_type == "web.visit"]
    assert len(visits) > 80
    assert {e.payload["browser"] for e in visits} == {"Internet Explorer"}
    assert not [e for e in visits if "@http" in e.payload["url"] or ":Host:" in e.payload["url"]]
    assert all(e.user_name == "test" and e.time.basis == "utc_in_record" for e in visits)
    # A daily list repeats the main one, to the thousandth of a second
    pairs = [(e.payload["url"], e.time.utc.replace(microsecond=0)) for e in visits]
    assert len(pairs) == len(set(pairs))
    assert [i.message for i in issues] == []


def test_history_and_downloads_of_the_first_edge(tmp_path):
    events, issues = read("esedb", unpacked(tmp_path, "PartitionsEx-WebCacheV01.dat"))
    assert {e.payload["browser"] for e in events} == {"Edge (before 2020)"}
    seven = next(e for e in events if e.payload.get("path", "").endswith("7z1900-x64.exe"))
    assert seven.event_type == "web.download"
    assert seven.payload["path"] == "C:\\Users\\John Doe\\Downloads\\7z1900-x64.exe"
    assert seven.payload["url"] == "https://www.7-zip.org/a/7z1900-x64.exe"
    assert seven.payload["page"] == "https://www.7-zip.org/"
    assert seven.time.utc.isoformat().startswith("2019-12-")
    assert len([e for e in events if e.event_type == "web.download"]) == 4
    assert issues == []


def test_files_and_weeks_in_the_web_history():
    """Windows also lists files that were opened. A list for a week holds local time."""
    from relictra.parsers.webcache import _address, _week

    assert _address("Visited: alex@file:///D:/my%20key.txt") == ("D:\\my key.txt", True)
    assert _address(":2026032320260330: alex@file://nas/plans/a.txt") == (
        "\\\\nas\\plans\\a.txt", True)
    assert _address("Visited: alex@https://a.example/?q=b@c") == ("https://a.example/?q=b@c", False)
    assert _address(":2026032320260330: alex@:Host: a.example") is None
    assert _week("MSHist012026032320260330") and not _week("MSHist012026032320260324")


def test_network_usage(tmp_path):
    events, _ = read("esedb", unpacked(tmp_path, "SRUDB.dat"))
    assert len(events) == 1840
    assert {e.event_type for e in events} == {"network.usage"}
    assert all(e.payload["bytes_sent"] >= 0 for e in events)

    # Windows also counts what all programs used together. That is not one more program.
    together = [e for e in events if e.payload.get("programs") == "all together"]
    assert together and not any("path" in e.payload for e in together)
    assert together[0].summary.startswith("Network used by all programs together: ")
    assert all("a program" not in e.summary for e in events)


def test_device_log_holds_local_times(tmp_path):
    path = made(tmp_path, (
        b"[Device Install Log]\r\n>>>  [Device Install - USBSTOR\\Disk&Ven_SYN\\SN0001&0]\r\n"
        b">>>  Section start 2026/03/19 23:38:20.017\r\n"
        b">>>  [Device Install - PCI\\VEN_8086]\r\n>>>  Section start 2026/03/19 23:39:20.017\r\n"
    ))
    (unknown,), _ = read("setupapi", path)
    assert unknown.time.utc is None and unknown.payload["serial"] == "SN0001"
    (placed,), _ = read("setupapi", path, zone="Europe/Istanbul")
    assert placed.time.utc.isoformat() == "2026-03-19T20:38:20.017000+00:00"
