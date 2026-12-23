"""Traces from disk: relations, connections and unusual activity, on SYNTHETIC records."""

from datetime import timedelta

from test_correlation import ALICE, START, found, relations

from relictra.correlation import correlate
from relictra.entities import Record, path_key
from relictra.unusual import ACTIVE_DAYS, BURST


def trace(n, event_type, minutes=0.0, user="alex", sid=None, computer="PC1", **data):
    return Record(
        key=f"t{n}", evidence="EV-001", event_type=event_type, code=None, provider=None,
        channel=None, computer=computer, record_id=None,
        time=None if minutes is None else START + timedelta(minutes=minutes),
        user_name=user, user_sid=sid, data=data,
    )


def titles(result, rule):
    return [c.title for c in found(result, rule)]


def test_one_path_written_in_several_ways_is_one_thing():
    same = {"C:\\Windows\\a.exe", "\\WINDOWS\\a.exe", "%SystemRoot%\\a.exe",
            "\\??\\C:\\windows\\a.exe",
            "Windows\\a.exe", "c:/windows/A.EXE"}
    assert {path_key(p) for p in same} == {"\\windows\\a.exe"}
    assert path_key("E:\\a.exe") != path_key("C:\\a.exe") != path_key("\\a.exe")
    assert path_key("D:\\Windows\\a.exe") != path_key("C:\\Windows\\a.exe")


def test_program_traces_from_different_places_meet():
    result = correlate([
        trace(1, "program.run", path="\\WINDOWS\\NOTEPAD.EXE", user=None),
        trace(2, "program.run", 5, path="C:\\Windows\\notepad.exe", sid=ALICE),
    ])
    (program,) = [e for e in result.entities if e.kind == "program"]
    assert len(program.events) == 2


def test_a_usb_device_is_the_same_on_every_computer_by_its_serial_number():
    data = {"name": "Stick", "serial": "SN0001"}
    result = correlate([
        trace(1, "device.connected", **data), trace(2, "device.connected", computer="PC2", **data),
        trace(3, "device.connected", computer="PC2", name="Stick"),
    ])
    devices = [e for e in result.entities if e.kind == "device"]
    assert sorted((d.identifier or "", len(d.events)) for d in devices) == [("", 1), ("SN0001", 2)]


def test_a_bare_file_name_names_no_file():
    result = correlate([trace(1, "file.used", path="plan.docx")])
    assert result.relations == []


def test_downloads_lead_to_a_website():
    result = correlate([trace(1, "web.download", path="C:\\d\\a.zip", url="https://www.x.example/a")])
    assert relations(result)["C:\\d\\a.zip", "came from", "x.example"] == 1


def test_a_download_that_ran_and_was_removed():
    path = "C:\\Users\\alex\\Downloads\\a.exe"
    result = correlate([
        trace(1, "web.download", 0, path=path), trace(2, "file.changed", 1, path=path),
        trace(3, "program.run", 2, path="\\USERS\\ALEX\\DOWNLOADS\\A.EXE"),
        trace(4, "program.run", 3, path=path), trace(5, "file.recycled", 9, path=path),
        trace(6, "program.run", 9, path="C:\\Users\\alex\\Downloads\\b.exe"),
    ])
    assert titles(result, "file_history") == [
        f"{path}: downloaded, run and moved to the recycle bin"]
    (link,) = found(result, "download_run")
    assert [c.key for c in link.events] == ["t1", "t3"]


def test_running_before_the_download_is_not_running_it():
    path = "C:\\d\\a.exe"
    result = correlate([
        trace(1, "program.run", 0, path=path), trace(2, "web.download", 5, path=path)])
    assert found(result, "download_run") == []


def test_places_where_programs_do_not_belong():
    def places(path):
        result = correlate([trace(1, "program.run", path=path)])
        return len(found(result, "run_from_odd_place"))

    assert places("C:\\Users\\alex\\AppData\\Local\\Temp\\7z\\a.exe") == 1
    assert places("\\USERS\\PUBLIC\\A.EXE") == 1
    assert places("E:\\Temp\\a.exe") == 1
    assert places("C:\\Users\\Public\\Desktop\\Editor.lnk") == 0  # shortcuts belong there
    assert places("C:\\Program Files\\Temporary Works\\a.exe") == 0
    assert places("C:\\Users\\alex\\AppData\\Local\\Example\\a.exe") == 0


def test_startup_commands():
    def odd(command, type_="startup.program"):
        return titles(correlate([trace(1, type_, None, name="X", command=command)]), "odd_startup")

    assert odd('"C:\\Program Files\\a\\a.exe" /b') == []
    assert odd("C:\\Users\\alex\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe /b") == []
    assert odd("C:\\Windows\\Temp\\a.exe", "startup.service") != []
    assert "an encoded command" in odd("powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3")[0]
    assert "an internet address" in odd("rundll32 url.dll,x http://x.example/a")[0]


def test_a_startup_entry_that_no_settings_page_shows():
    key = "Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run"
    result = correlate([trace(
        1, "startup.program", None, key=key, name="X", command="D:\\Watcher\\watcher.exe hs")])
    (title,) = titles(result, "odd_startup")
    assert title == ("Starts by itself, with a policy that the settings of Windows do not show: "
                     "X (D:\\Watcher\\watcher.exe)")


def test_tools_are_recognised_by_name_and_say_so():
    result = correlate([
        trace(1, "program.run", path="C:\\t\\SDelete64.exe"),
        trace(2, "process.created", NewProcessName="C:\\t\\AnyDesk.exe"),
    ])
    (cleaner,) = found(result, "cleaner_run")
    assert "which anybody can change" in cleaner.explanation
    assert titles(result, "remote_tool_run") == ["Remote access program run: AnyDesk on PC1"]


def test_mass_deletion_needs_many_files_without_a_pause():
    def gone(gap, count=BURST, folder="C:\\d"):
        return correlate([
            trace(n, "file.deleted", n * gap, path=f"{folder}\\{n}.txt") for n in range(count)])

    assert titles(gone(1), "mass_deletion") == [
        f"{BURST} files deleted in a short time on PC1"]
    assert found(gone(3), "mass_deletion") == []
    assert found(gone(1, BURST - 1), "mass_deletion") == []
    # Windows 11 moves files here while it deletes them. The old web cache writes "[1]" in names.
    waiting = "C:\\$Extend\\$Deleted\\0005"
    assert found(gone(1, folder=waiting), "mass_deletion")
    cache = [trace(n, "file.deleted", n, path=f"{waiting}\\{n}[1].js") for n in range(BURST)]
    assert found(correlate(cache), "mass_deletion") == []
    for tidied in ("AppData\\Local\\Temp\\_MEI1", "Dropbox\\.dropbox.cache\\x"):  # by programs
        assert found(gone(1, folder=f"C:\\Users\\alex\\{tidied}"), "mass_deletion") == []


def test_a_creation_time_that_a_program_set():
    def flagged(created, named):
        result = correlate([trace(
            1, "file.created", path="C:\\d\\a.docx", created=created, name_created=named)])
        return len(found(result, "backdated_file"))

    assert flagged("2025-01-01T00:00:00.000000Z", "2026-01-01T00:00:00.123000Z") == 1
    assert flagged("2025-01-01T00:00:00.123400Z", "2026-01-01T00:00:00.123000Z") == 0
    assert flagged("2026-01-01T00:00:00.000000Z", "2026-01-01T00:00:01.123000Z") == 0


def test_large_uploads():
    def sent(up, down):
        count = {"bytes_sent": up, "bytes_received": down}
        result = correlate([trace(1, "network.usage", path="\\a\\sync.exe", **count),
                            trace(2, "network.usage", programs="all together", **count)])
        return titles(result, "large_upload")

    assert sent(300 << 20, 1 << 20) == ["sync.exe sent 300 MB within about an hour"]
    assert sent(300 << 20, 200 << 20) == sent(50 << 20, 0) == []


def habit(days, extra=()):
    day = 24 * 60
    records = [trace(f"{d}-{n}", "web.visit", d * day + n * 90) for d in range(days)
               for n in range(5)]
    return correlate([*records, *extra])


def test_an_hour_in_which_a_person_is_otherwise_not_active():
    night = [trace(f"x{n}", "web.visit", 3 * 24 * 60 - 7 * 60 + n) for n in range(3)]
    (odd,) = found(habit(20, night), "odd_hours")
    assert "alex active at an unusual hour, 2026-01-08 02:00 to 02:02 UTC on PC1" == odd.title
    assert odd.basis == "timing"
    assert found(habit(20), "odd_hours") == []
    assert found(habit(20, night[:2]), "odd_hours") == []
    assert found(habit(ACTIVE_DAYS - 2, night), "odd_hours") == []  # too little to compare with


def test_files_used_from_a_removable_drive_and_the_device_that_had_its_letter():
    used = {"drive_type": "removable", "volume_serial": "1234ABCD", "volume_label": "STICK"}
    result = correlate([
        trace(1, "device.connected", 0, name="Stick", serial="SN1", drive_letters="E:"),
        trace(2, "device.connected", 0, name="Other", serial="SN2", drive_letters="F:"),
        trace(3, "file.opened", 1, path="E:\\a.docx", **used),
        trace(4, "file.opened", 2, path="E:\\b.docx", **used),
        # A prefetch file names the volume but does not say what kind it is.
        trace(5, "program.run", 3, path="\\VOLUME{0-1234abcd}\\W.EXE", volume_serial="1234ABCD"),
        trace(6, "program.run", 3, path="\\VOLUME{0-99999999}\\V.EXE", volume_serial="99999999"),
    ])
    (link,) = found(result, "removable_drive")
    assert link.title == "3 items used from removable drive STICK on PC1"
    assert [c.key for c in link.events] == ["t3", "t4", "t5", "t1"]
    assert "Another device can have had it" in link.explanation
