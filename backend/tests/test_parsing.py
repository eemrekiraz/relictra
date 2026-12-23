"""Event extraction. EVTX files here are published samples, see samples/README.md."""

import json
from pathlib import Path

import pytest
from build import chrome_history
from conftest import SYNTHETIC_EVTX, stored_file, tamper, upload, wait_job

from relictra.formats import CATALOGUE
from relictra.parsers import PARSERS
from relictra.parsers.evtx_rules import RULES, Data

SAMPLES = Path(__file__).parent / "samples"
CSV = (
    "time,event,user,path\n"
    "2026-01-05 12:12:00,login,synthetic-user,\n"
    "2026-01-05 12:21:00,open,synthetic-user,C:\\synthetic\\plan.docx\n"
    "not a time,open,synthetic-user,x\n"
    "2026-01-05 12:21:00,open,synthetic-user,C:\\synthetic\\plan.docx\n"
    "2026-01-05 12:31:00,delete,synthetic-user\n"
)
MAPPING = {"time_column": "time", "time_format": "iso", "type_column": "event",
           "user_column": "user"}


def sample(client, case, name):
    r = upload(client, case["id"], name=name, body=(SAMPLES / name).read_bytes())
    assert r.status_code == 201, r.text
    return r.json()


def parse(client, evidence, **config):
    r = client.post(f"/api/evidence/{evidence['id']}/parse", json=config)
    assert r.status_code == 202, r.text
    job = wait_job(client, r.json())
    return job, client.get(f"/api/evidence/{evidence['id']}/runs").json()[0]


def events(client, evidence, **params):
    r = client.get(f"/api/evidence/{evidence['id']}/events", params=params)
    assert r.status_code == 200, r.text
    return r.json()


def test_catalogue_and_parsers_agree():
    available = {f.id for f in CATALOGUE.values() if f.parsing == "available"}
    assert available == set(PARSERS) == set(CATALOGUE)


# EVTX


def test_evtx_records_become_events_that_point_back_to_the_record(client, case):
    e = sample(client, case, "new-user-security.evtx")
    job, run = parse(client, e)
    assert (job["status"], run["status"], run["event_count"]) == ("succeeded", "succeeded", 4)
    assert run["engine"].startswith("evtx ")
    assert run["input_sha256"] == e["sha256"]
    items = events(client, e)["items"]
    created = next(i for i in items if i["event_code"] == "4720")
    assert created["event_type"] == "account.created"
    assert created["provider"] == "Microsoft-Windows-Security-Auditing"
    assert created["computer"] == "IE8Win7"
    assert created["time_raw"].startswith("2013-10-23T16:22:39")
    assert created["time_raw"].endswith("Z")
    assert created["time_utc"].startswith("2013-10-23T16:22:39")
    assert created["time_basis"] == "utc_in_record"
    assert created["locator"].startswith("record ")
    detail = client.get(f"/api/evidence/{e['id']}/events/{created['seq']}").json()
    system = detail["payload"]["Event"]["System"]
    assert str(system["EventRecordID"]) == created["record_id"]
    assert client.get(f"/api/evidence/{e['id']}").json()["event_count"] == 4


def test_unmapped_evtx_events_are_kept_without_an_invented_meaning(client, case):
    e = sample(client, case, "Security_short_selected.evtx")
    parse(client, e)
    items = events(client, e)["items"]
    assert len(items) == 7
    other = next(i for i in items if i["event_code"] == "4611")
    assert other["event_type"] == "windows.event"
    assert other["summary"] == "Event 4611 from Microsoft-Windows-Security-Auditing"
    failed = next(i for i in items if i["event_code"] == "4625")
    assert failed["event_type"] == "logon.failed"


def test_a_disk_behind_a_usb_adapter_names_the_adapter():
    """The adapter has its own serial number. Without a link it would look like a second drive."""
    def told(**data):
        return RULES["Microsoft-Windows-Partition", "1006"].summary(Data(data))

    disk = {"Manufacturer": "ACME", "Model": "106X", "SerialNumber": "Z4Z7"}
    assert told(**disk, ParentId="USB\\VID_1&PID_2\\0123") == (
        "Disk connected or removed: ACME 106X serial Z4Z7, in the USB device with serial 0123")
    plain = "Disk connected or removed: ACME 106X serial Z4Z7"
    for parent in ("USB\\VID_1&PID_2\\Z4Z7", "USB\\VID_1&PID_2\\6&2a&0&3", "PCI\\VEN_1\\9", None):
        assert told(**disk, ParentId=parent) == plain
    assert told(**{**disk, "Manufacturer": "NULL"}) == plain.replace("ACME ", "")
    assert told(**disk, BusType=17) == f"{plain}, connected by NVMe"
    assert told(**disk, BusType=7) == f"{plain}, connected by USB"
    assert told(**disk, BusType=99) == plain


def test_damaged_evtx_keeps_readable_records_and_reports_the_rest(client, case):
    e = sample(client, case, "truncated-security.evtx")
    job, run = parse(client, e)
    assert (run["status"], run["event_count"], run["skipped_count"]) == ("partial", 283, 1)
    issues = client.get(f"/api/runs/{run['id']}/issues").json()
    assert ["284" in i["message"] for i in issues if i["kind"] == "skipped"] == [True]


def test_file_with_only_the_evtx_signature_fails_clearly(client, case):
    e = upload(client, case["id"], body=SYNTHETIC_EVTX).json()
    job, run = parse(client, e)
    assert (job["status"], run["status"], run["event_count"]) == ("failed", "failed", 0)
    assert run["error"]
    assert client.get(f"/api/evidence/{e['id']}").json()["event_count"] is None


def test_same_input_gives_the_same_output_hash_and_replaces_old_events(client, case):
    e = sample(client, case, "new-user-security.evtx")
    first = parse(client, e)[1]
    keys = [i["event_key"] for i in events(client, e)["items"]]
    second = parse(client, e)[1]
    assert first["id"] != second["id"]
    assert first["output_sha256"] == second["output_sha256"]
    assert [i["event_key"] for i in events(client, e)["items"]] == keys
    assert events(client, e)["total"] == 4
    runs = client.get(f"/api/evidence/{e['id']}/runs").json()
    assert [r["is_current"] for r in runs] == [True, False]


def test_changed_evidence_is_never_parsed(client, case, settings):
    e = sample(client, case, "new-user-security.evtx")
    tamper(stored_file(settings, e), (SAMPLES / "Security_short_selected.evtx").read_bytes())
    job, run = parse(client, e)
    assert (job["status"], run["status"]) == ("failed", "failed")
    assert "hash" in run["error"]
    assert client.get(f"/api/evidence/{e['id']}").json()["integrity_status"] == "mismatch"


def test_a_failed_rerun_keeps_the_earlier_events(client, case, settings):
    e = sample(client, case, "new-user-security.evtx")
    parse(client, e)
    tamper(stored_file(settings, e), b"x")
    parse(client, e)
    assert events(client, e)["total"] == 4


def test_parsing_leaves_the_original_untouched_and_is_logged(client, case, settings):
    e = sample(client, case, "new-user-security.evtx")
    parse(client, e)
    assert stored_file(settings, e).read_bytes() == (
        SAMPLES / "new-user-security.evtx"
    ).read_bytes()
    entry = client.get("/api/audit").json()["items"][0]
    assert entry["action"] == "evidence.parsed"
    assert entry["details"]["event_count"] == 4
    assert entry["details"]["output_sha256"]
    assert client.get("/api/audit/verify").json()["valid"] is True


# CSV


def csv_evidence(client, case, body=CSV, name="synthetic.csv", **metadata):
    body = body if isinstance(body, bytes) else body.encode()
    return upload(client, case["id"], name=name, body=body, synthetic=True, **metadata).json()


def test_csv_without_a_mapping_is_refused(client, case):
    e = csv_evidence(client, case)
    r = client.post(f"/api/evidence/{e['id']}/parse", json={})
    assert (r.status_code, r.json()["code"]) == (422, "mapping_required")


def test_csv_rows_are_kept_even_when_time_or_shape_is_wrong(client, case):
    e = csv_evidence(client, case)
    job, run = parse(client, e, mapping={**MAPPING, "time_zone": "Europe/Istanbul"})
    assert run["event_count"] == 5
    assert run["warning_count"] == 2  # bad time, short row
    items = events(client, e)["items"]
    assert items[0]["time_utc"] == "2026-01-05T09:12:00Z"
    assert items[0]["time_basis"] == "assumed_zone"
    assert items[0]["event_type"] == "imported.record"
    assert items[0]["event_code"] == "login"
    assert items[0]["locator"] == "line 2"
    assert items[2]["time_utc"] is None
    assert items[2]["time_raw"] == "not a time"


def test_identical_rows_are_marked_not_removed(client, case):
    e = csv_evidence(client, case)
    parse(client, e, mapping={**MAPPING, "time_zone": "UTC"})
    items = events(client, e)["items"]
    assert [i["duplicate_of"] for i in items] == [None, None, None, 2, None]


def test_a_second_visit_to_a_page_is_not_a_copy_of_the_first(client, case, tmp_path):
    page = ("https://example.org/", "Example", 1)
    history = chrome_history(tmp_path / "History", [
        (time, *page) for time in ("2026-01-05T09:00:00+00:00", "2026-01-05T10:00:00+00:00")])
    e = upload(client, case["id"], name="History", body=history.read_bytes(), synthetic=True)
    parse(client, e.json())
    items = events(client, e.json())["items"]
    assert [i["duplicate_of"] for i in items] == [None, None]


def test_the_zone_stated_with_the_evidence_is_used_when_the_mapping_has_none(client, case):
    e = csv_evidence(client, case, source_timezone="Europe/Istanbul")
    parse(client, e, mapping=MAPPING)
    assert events(client, e)["items"][0]["time_utc"] == "2026-01-05T09:12:00Z"


def test_without_any_zone_local_times_stay_off_the_timeline(client, case):
    e = csv_evidence(client, case)
    parse(client, e, mapping=MAPPING)
    first = events(client, e)["items"][0]
    assert (first["time_utc"], first["time_basis"]) == (None, "unknown_zone")


def test_unknown_column_in_the_mapping_is_refused(client, case):
    e = csv_evidence(client, case)
    r = client.post(
        f"/api/evidence/{e['id']}/parse", json={"mapping": {**MAPPING, "time_column": "nope"}}
    )
    assert r.status_code == 422
    assert "nope" in r.json()["message"]


def test_multiline_and_quoted_fields_point_to_the_right_line(client, case):
    e = csv_evidence(client, case, 'time,note\n2026-01-05T09:00:00Z,"a\nb, c"\n'
                                   '2026-01-05T09:01:00Z,d\n')
    parse(client, e, mapping={"time_column": "time", "time_format": "iso"})
    items = events(client, e)["items"]
    assert [i["locator"] for i in items] == ["line 2", "line 4"]


def test_turkish_ansi_export_can_be_read_by_naming_its_encoding(client, case):
    body = "zaman;işlem\n05.01.2026 12:12:00;Giriş yapıldı\n".encode("cp1254")
    e = csv_evidence(client, case, body)
    assert e["format"] == "unknown"
    fields = client.get(
        f"/api/evidence/{e['id']}/fields", params={"read_as": "csv", "encoding": "cp1254"}
    ).json()
    assert fields["columns"] == ["zaman", "işlem"]
    assert fields["suggestion"]["time_format"] == "%d.%m.%Y %H:%M:%S"
    parse(client, e, mapping={
        "read_as": "csv", "encoding": "cp1254", "time_column": "zaman",
        "time_format": "%d.%m.%Y %H:%M:%S", "time_zone": "Europe/Istanbul",
        "summary_column": "işlem",
    })
    item = events(client, e)["items"][0]
    assert (item["summary"], item["time_utc"]) == ("Giriş yapıldı", "2026-01-05T09:12:00Z")


def test_utf16_export_is_read(client, case):
    e = csv_evidence(client, case, "time;event\n2026-01-05T09:00:00Z;ı\n".encode("utf-16"))
    parse(client, e, mapping={"time_column": "time", "time_format": "iso"})
    assert events(client, e)["total"] == 1


@pytest.mark.parametrize(
    "value,expected",
    [("2026-01-05T09:00:00Z", "iso"), ("1767616200", "epoch_s"), ("1767616200123", "epoch_ms"),
     ("05.01.2026 12:12:00", "%d.%m.%Y %H:%M:%S"), ("25/01/2026 12:12", "%d/%m/%Y %H:%M"),
     ("01/25/2026 12:12", "%m/%d/%Y %H:%M"), ("05/01/2026 12:12", None)],
)
def test_time_format_is_suggested_only_when_the_values_settle_it(client, case, value, expected):
    e = csv_evidence(client, case, f"time,x\n{value},1\n{value},2\n")
    fields = client.get(f"/api/evidence/{e['id']}/fields").json()
    assert fields["suggestion"]["time_column"] == "time"
    assert fields["suggestion"]["time_format"] == expected


# JSON


def test_jsonl_maps_nested_fields_and_reports_broken_lines(client, case):
    lines = [
        {"ts": 1767616200123, "actor": {"name": "synthetic-user"}, "op": "login"},
        {"ts": 1767616201123, "actor": {"name": "synthetic-user"}, "op": "open"},
    ]
    body = "\n".join([json.dumps(lines[0]), "{broken", "", json.dumps(lines[1]), "[1]"])
    e = csv_evidence(client, case, body, name="synthetic.jsonl")
    job, run = parse(client, e, mapping={
        "read_as": "jsonl", "time_column": "ts", "time_format": "epoch_ms",
        "user_column": "actor.name", "type_column": "op"})
    assert (run["status"], run["event_count"], run["skipped_count"]) == ("partial", 2, 2)
    items = events(client, e)["items"]
    assert [i["locator"] for i in items] == ["line 1", "line 4"]
    assert items[0]["user_name"] == "synthetic-user"
    assert items[0]["time_utc"] == "2026-01-05T12:30:00.123000Z"


def test_json_array_inside_an_object_is_found(client, case):
    body = json.dumps({"exported": "synthetic", "events": [{"t": "2026-01-05T09:00:00Z"}, 5]})
    e = csv_evidence(client, case, body, name="synthetic.json")
    assert client.get(f"/api/evidence/{e['id']}/fields").json()["columns"] == ["t"]
    run = parse(client, e, mapping={"time_column": "t", "time_format": "iso"})[1]
    assert (run["event_count"], run["skipped_count"]) == (1, 1)
    assert events(client, e)["items"][0]["locator"] == "events[0]"


# Listing and guards


def test_events_filter_by_type_text_and_missing_time(client, case):
    e = csv_evidence(client, case)
    parse(client, e, mapping={**MAPPING, "time_zone": "UTC"})
    assert events(client, e, q="PLAN.docx")["total"] == 2
    assert events(client, e, time="missing")["total"] == 1
    assert events(client, e, limit=2, offset=4)["items"][0]["seq"] == 5
    assert events(client, e)["types"] == {"imported.record": 5}
    assert events(client, e, event_type="nope")["total"] == 0


def test_unsupported_formats_cannot_be_parsed(client, case):
    e = upload(client, case["id"], name="photo.jpg", body=b"\xff\xd8\xff" + b"\x01" * 100).json()
    r = client.post(f"/api/evidence/{e['id']}/parse", json={})
    assert (r.status_code, r.json()["code"]) == (409, "no_parser")


def test_closed_investigation_refuses_parsing(client, case):
    e = sample(client, case, "new-user-security.evtx")
    client.patch(f"/api/cases/{case['id']}", json={"status": "closed"})
    assert client.post(f"/api/evidence/{e['id']}/parse", json={}).status_code == 409


def test_interrupted_run_leaves_no_half_extracted_events(settings, client, case):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, text

    from relictra.main import create_app

    e = sample(client, case, "new-user-security.evtx")
    parse(client, e)
    engine = create_engine(settings.resolved_database_url)
    with engine.begin() as conn:  # what a crash in the middle of a second run leaves behind
        conn.execute(text("UPDATE parser_runs SET status='running', is_current=false"))
    engine.dispose()
    with TestClient(create_app(settings)) as again:
        run = again.get(f"/api/evidence/{e['id']}/runs").json()[0]
        assert run["status"] == "interrupted"
    engine = create_engine(settings.resolved_database_url)
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM events")).scalar() == 0
    engine.dispose()


# Losses inside an EVTX file. Each case removes or damages part of a published sample.

HEADER, CHUNK = 4096, 65536


def issues_of(client, run):
    return [i["message"] for i in client.get(f"/api/runs/{run['id']}/issues").json()]


def test_records_missing_from_the_end_are_reported(client, case):
    data = (SAMPLES / "truncated-security.evtx").read_bytes()[: HEADER + 2 * CHUNK]
    e = upload(client, case["id"], body=data).json()
    run = parse(client, e)[1]
    assert run["event_count"] > 0
    assert any("file header expects records up to" in m for m in issues_of(client, run))


def test_a_blanked_block_in_the_middle_is_reported_as_a_gap(client, case):
    data = bytearray((SAMPLES / "truncated-security.evtx").read_bytes())
    data[HEADER + CHUNK : HEADER + 2 * CHUNK] = bytes(CHUNK)
    e = upload(client, case["id"], body=bytes(data)).json()
    run = parse(client, e)[1]
    assert any("are absent" in m for m in issues_of(client, run))


def test_a_log_whose_only_block_is_blank_fails_instead_of_looking_empty(client, case):
    data = (SAMPLES / "new-user-security.evtx").read_bytes()[:HEADER] + bytes(CHUNK)
    e = upload(client, case["id"], body=data).json()
    job, run = parse(client, e)
    assert (job["status"], run["status"]) == ("failed", "failed")


def test_bytes_that_no_longer_match_the_logs_own_checksum_are_reported(client, case):
    data = bytearray((SAMPLES / "new-user-security.evtx").read_bytes())
    at = data.index("IE8Win7".encode("utf-16-le"), HEADER + 512)
    data[at] ^= 1  # IE8Win7 becomes HE8Win7: still readable, but altered
    e = upload(client, case["id"], body=bytes(data)).json()
    run = parse(client, e)[1]
    assert run["event_count"] == 4
    assert any("checksum" in m for m in issues_of(client, run))


def test_an_intact_log_has_no_issues(client, case):
    e = sample(client, case, "new-user-security.evtx")
    assert issues_of(client, parse(client, e)[1]) == []
