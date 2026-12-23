"""Disk images and archives, read through the API. The image is demo/relictra-demo-SYNTHETIC.E01:
every name, time and address in it is made up (tools/make_demo.py)."""

import hashlib
import io
import zipfile
from pathlib import Path

import pyewf
import pytest
from build import chrome_cache, chrome_history, chrome_session, recycled, system_hive
from conftest import upload, wait_job
from test_correlation import analyse
from test_parsing import SAMPLES, events, parse

from relictra.parsers import PARSERS

DEMO = Path(__file__).parents[2] / "demo" / "relictra-demo-SYNTHETIC.E01"
NOON = "2026-03-01T12:00:00+00:00"


@pytest.fixture(scope="session")
def raw():
    handle = pyewf.handle()
    handle.open([str(DEMO)])
    data = handle.read(handle.get_media_size())
    handle.close()
    return data


def add(client, case, name, body):
    r = upload(client, case["id"], name=name, body=body, synthetic=True)
    assert r.status_code == 201, r.text
    return r.json()


def files(client, run):
    return client.get(f"/api/runs/{run['id']}/files").json()


def issues(client, run):
    return client.get(f"/api/runs/{run['id']}/issues").json()


def every(client, evidence, **params):
    return events(client, evidence, limit=500, **params)["items"]


def test_an_image_is_read_file_by_file(client, case, settings):
    e = add(client, case, DEMO.name, DEMO.read_bytes())
    job, run = parse(client, e)
    assert (job["status"], run["status"]) == ("succeeded", "succeeded")
    assert "Sleuth Kit" in run["engine"]
    read = files(client, run)
    assert run["file_count"] == len(read)
    assert {f["parser"].split()[0] for f in read} == {
        "registry", "mft", "usn_journal", "setupapi", "lnk", "sqlite", "recycle_bin"}
    assert sum(f["event_count"] for f in read) == run["event_count"]
    assert not list((settings.data_dir / "work").iterdir())  # no working copy stays behind


def test_an_event_leads_to_its_file_inside_the_image_and_the_hash_of_that_file(client, case, raw):
    e = add(client, case, DEMO.name, DEMO.read_bytes())
    parse(client, e)
    (gone,) = every(client, e, event_type="file.recycled")
    assert gone["computer"] == "DEMO-PC"
    assert gone["user_name"] == "alex"  # from the SID of the folder and the list of profiles
    detail = client.get(f"/api/evidence/{e['id']}/events/{gone['seq']}").json()
    assert detail["file"]["path"].endswith("$IK3STRL.pptx")
    assert gone["locator"].startswith(detail["file"]["path"])
    at = raw.index(recycled(detail["payload"]["path"], gone["time_utc"], 1960))
    content = raw[at : at + detail["file"]["size"]]
    assert detail["file"]["sha256"] == hashlib.sha256(content).hexdigest()


def test_what_the_demo_image_tells(client, case):
    e = add(client, case, DEMO.name, DEMO.read_bytes())
    parse(client, e)
    deleted = every(client, e, event_type="file.deleted")
    assert len(deleted) == 24
    assert deleted[0]["summary"].startswith(
        "File deleted: C:\\Users\\alex\\Documents\\Kestrel\\drawings\\")
    log = next(i for i in every(client, e, event_type="device.installed")
               if "setupapi" in i["locator"])
    # The log has local time. The registry in the same image says which zone.
    assert log["time_utc"].startswith("2026-03-19T20:38:20.017")
    opened = every(client, e, event_type="file.opened", q="backup")
    assert {i["user_name"] for i in opened} == {"alex"}
    analyse(client, case)
    r = client.get(f"/api/cases/{case['id']}/connections").json()
    assert set(r["rules"]) == {
        "removable_drive", "file_history", "download_run", "odd_startup", "cleaner_run",
        "mass_deletion", "backdated_file", "odd_hours"}
    drive = next(i for i in r["items"] if i["rule"] == "removable_drive")
    assert drive["title"] == "2 items used from removable drive SYNTHETIC on DEMO-PC"


def test_raw_and_split_images_give_the_same_events_as_the_e01(client, case, raw):
    def summary(evidence):
        return [(i["event_type"], i["time_raw"], i["locator"], i["summary"])
                for i in every(client, evidence)]

    whole = add(client, case, DEMO.name, DEMO.read_bytes())
    parse(client, whole)
    disk = add(client, case, "disk.raw", raw)
    parse(client, disk)
    half = 9_000_123  # not on a sector boundary
    first = add(client, case, "split.001", raw[:half])
    add(client, case, "split.002", raw[half:])
    add(client, case, "other.002", b"\x01\x02\x03")
    _, run = parse(client, first)
    assert [s["label"] for s in run["config"]["segments"]] == ["EV-004"]
    assert summary(whole) == summary(disk) == summary(first)
    gaps = {g["id"]: g for g in client.get(f"/api/cases/{case['id']}/gaps").json()}
    assert "not_extracted" not in gaps  # the second part needs no extraction of its own


def test_a_later_part_is_not_read_on_its_own(client, case):
    e = add(client, case, "a.E02", b"EVF\x09\x0d\x0a\xff\x00\x01\x02\x00\x00\x00" + bytes(600))
    r = client.post(f"/api/evidence/{e['id']}/parse", json={})
    assert (r.status_code, r.json()["code"]) == (409, "later_segment")


def test_every_file_can_be_asked_for(client, case):
    e = add(client, case, DEMO.name, DEMO.read_bytes())
    _, some = parse(client, e)
    _, all_ = parse(client, e, files="all")
    assert all_["config"]["files"] == "all"
    assert all_["event_count"] > some["event_count"]
    assert files(client, some) == []  # the lists of an earlier run go with its events


def test_an_encrypted_volume_is_named(client, case, raw):
    data = bytearray(raw)
    data[(1 << 20) + 3 : (1 << 20) + 11] = b"-FVE-FS-"
    e = add(client, case, "disk.raw", bytes(data))
    job, run = parse(client, e)
    assert job["status"] == "failed"
    assert "BitLocker" in run["error"]


def test_broken_images_fail_with_a_reason(client, case, raw):
    for name, body, reason in (
        ("a.raw", raw[: 2 << 20], "holds no volume"),
        ("a.E01", DEMO.read_bytes()[:60_000], "cannot be read"),
        ("a.zip", b"PK\x03\x04" + bytes(300), "cannot be opened"),
    ):
        job, run = parse(client, add(client, case, name, body))
        assert job["status"] == "failed", name
        assert reason in run["error"], run["error"]


def test_a_damaged_file_does_not_stop_the_image(client, case, raw):
    at = raw.index(b"regf", raw.index(b"hbin"))  # a later hive than the first
    data = bytearray(raw)
    data[at + 4096 : at + 4600] = bytes(504)
    e = add(client, case, "disk.raw", bytes(data))
    job, run = parse(client, e)
    assert (job["status"], run["status"]) == ("succeeded", "partial")
    assert run["event_count"] > 100


class Panic(BaseException):
    """How a crash inside a Rust library arrives."""


@pytest.mark.parametrize("error", [AttributeError("no such thing"), Panic("index out of bounds")])
def test_a_reader_that_crashes_does_not_stop_the_image(client, case, monkeypatch, error):
    def crash(*_):
        raise error
        yield

    monkeypatch.setattr(PARSERS["lnk"].__class__, "parse", crash)
    job, run = parse(client, add(client, case, DEMO.name, DEMO.read_bytes()))
    assert (job["status"], run["status"]) == ("succeeded", "partial")
    assert run["event_count"] > 100
    stopped = [i for i in issues(client, run) if type(error).__name__ in i["message"]]
    assert stopped and all(".lnk" in i["locator"] for i in stopped)


# Archives


def packed(entries) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return out.getvalue()


def test_a_collection_in_an_archive(client, case, tmp_path):
    history = chrome_history(tmp_path / "h", [(NOON, "https://a.example.com/", "A", 0)])
    folder = "C/Users/ann/AppData/Local/Google/Chrome/User Data/Default/"
    index = chrome_cache(tmp_path / "cache", [(NOON, "https://b.example.com/", "text/html")])
    tab = (NOON, "https://c.example.com/", "C", "")
    body = packed({
        **{f"{folder}Cache/Cache_Data/{f.name}": f.read_bytes() for f in index.parent.iterdir()},
        folder + "Sessions/Session_133": chrome_session([tab]),
        "C/Windows/System32/config/SYSTEM": system_hive(computer="ONE"),
        folder + "History": history.read_bytes(),
        "D/Windows/System32/config/SYSTEM": system_hive(computer="TWO"),
        "D/$Recycle.Bin/S-1-5-21-1-2-3-1001/$IAAAAAA.txt": recycled("D:\\x.txt", NOON, 1),
        "exported/any name.evtx": (SAMPLES / "new-user-security.evtx").read_bytes(),
        "inner.zip": b"PK\x03\x04",
        "notes.txt": b"hello",
    })
    e = add(client, case, "collection.zip", body)
    _, run = parse(client, e)
    assert run["file_count"] == 7
    (visit,) = every(client, e, event_type="web.visit")
    assert (visit["computer"], visit["user_name"]) == ("ONE", "ann")
    (gone,) = every(client, e, event_type="file.recycled")
    (kept,), (page,) = (every(client, e, event_type=t) for t in ("web.cached", "web.tab"))
    assert (kept["computer"], page["computer"]) == ("ONE", "ONE")
    assert gone["computer"] == "TWO"  # each drive or computer is read on its own
    assert len(every(client, e, event_type="account.created")) == 1
    (nested,) = [i for i in issues(client, run) if i["kind"] == "skipped"]
    assert nested["locator"] == "inner.zip"


def test_an_encrypted_entry_and_a_bomb_are_refused(client, case):
    body = bytearray(packed({
        "C/$Recycle.Bin/S-1-5-21-1-2-3-1001/$IAAAAAA.txt": recycled("D:\\x.txt", NOON, 1),
        "C/$MFT": bytes(130 << 20),
    }))
    e = add(client, case, "a.zip", bytes(body))
    _, run = parse(client, e)
    assert "grow far more" in issues(client, run)[0]["message"]
    for mark, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        body[body.index(mark) + offset] |= 1  # says that the first entry is encrypted
    _, run = parse(client, add(client, case, "b.zip", bytes(body)))
    assert "encrypted with a password" in run["error"] + str(issues(client, run))


def test_cancelling_leaves_nothing_behind(client, case, settings, monkeypatch):
    from relictra.parsers import container

    e = add(client, case, DEMO.name, DEMO.read_bytes())
    waiting = container._learn

    def cancel(*args):
        client.post(f"/api/jobs/{job['id']}/cancel")
        waiting(*args)

    import threading

    ready = threading.Event()

    def held(*args):
        ready.wait(5)
        cancel(*args)

    monkeypatch.setattr(container, "_learn", held)
    job = client.post(f"/api/evidence/{e['id']}/parse", json={}).json()
    ready.set()
    assert wait_job(client, job)["status"] == "cancelled"
    assert events(client, e)["total"] == 0
    assert not list((settings.data_dir / "work").iterdir())
