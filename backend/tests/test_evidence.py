import hashlib
import os
import stat

import pytest
from conftest import (
    SYNTHETIC_CSV,
    SYNTHETIC_EVTX,
    stored_file,
    tamper,
    upload,
    verify,
    wait_job,
)


def test_upload_records_sha256_size_format_and_provenance(client, case, settings):
    r = upload(
        client,
        case["id"],
        source_description="Synthetic workstation",
        source_timezone="Europe/Istanbul",
        acquired_at="2026-01-05T12:30:00+03:00",
        acquired_by="A. Examiner",
        acquisition_tool="synthetic-tool 1.0",
        synthetic=True,
    )
    assert r.status_code == 201, r.text
    e = r.json()
    assert e["sha256"] == hashlib.sha256(SYNTHETIC_EVTX).hexdigest()
    assert e["size"] == len(SYNTHETIC_EVTX)
    assert e["label"] == "EV-001"
    assert e["format"] == "evtx"
    assert e["ingested_by"] == "Test Analyst"
    assert e["integrity_status"] == "verified"
    assert e["synthetic"] is True
    assert e["parsing_status"] == "available"
    assert e["event_count"] is None
    assert e["ingest_tool"].startswith("relictra ")
    assert stored_file(settings, e).read_bytes() == SYNTHETIC_EVTX


def test_acquisition_time_keeps_the_original_text_next_to_utc(client, case):
    e = upload(client, case["id"], acquired_at="2026-01-05T00:30:00+03:00").json()
    assert e["acquired_at_original"] == "2026-01-05T00:30:00+03:00"
    assert e["acquired_at"] == "2026-01-04T21:30:00Z"


def test_acquisition_time_without_an_offset_is_rejected(client, case):
    r = upload(client, case["id"], acquired_at="2026-01-05T12:30:00")
    assert r.status_code == 422
    assert "offset" in r.text


def test_missing_provenance_stays_unknown_instead_of_guessed(client, case):
    e = upload(client, case["id"]).json()
    assert e["acquired_at"] is None
    assert e["acquired_by"] is None
    assert e["source_timezone"] is None
    assert e["expected_sha256"] is None
    assert e["acquisition_hash_match"] is None


def test_stored_original_is_read_only(client, case, settings):
    e = upload(client, case["id"]).json()
    mode = stat.S_IMODE(os.stat(stored_file(settings, e)).st_mode)
    assert mode & 0o222 == 0


def test_manifest_beside_the_original_matches_the_record(client, case, settings):
    import json

    e = upload(client, case["id"]).json()
    manifest = json.loads(
        (stored_file(settings, e).parent / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["sha256"] == e["sha256"]
    assert manifest["original_filename"] == "Security.evtx"


def test_expected_hash_match_and_mismatch_are_recorded(client, case):
    digest = hashlib.sha256(SYNTHETIC_EVTX).hexdigest()
    good = upload(client, case["id"], expected_sha256=digest.upper()).json()
    assert good["acquisition_hash_match"] is True
    bad = upload(client, case["id"], expected_sha256="0" * 64).json()
    assert bad["acquisition_hash_match"] is False
    # The copy itself is intact: that is a separate question from the acquisition hash.
    assert bad["integrity_status"] == "verified"


def test_malformed_expected_hash_is_rejected(client, case):
    assert upload(client, case["id"], expected_sha256="xyz").status_code == 422


def test_duplicate_content_is_kept_and_linked(client, case):
    first = upload(client, case["id"]).json()
    second = upload(client, case["id"], name="copy.evtx").json()
    assert first["duplicate_of"] is None
    assert second["duplicate_of"] == first["id"]
    assert second["label"] == "EV-002"


@pytest.mark.parametrize("name", ["../../evil.evtx", "..\\..\\evil.evtx", "CON", "a\u202egnp.exe"])
def test_hostile_filenames_never_reach_the_disk(client, case, settings, name):
    e = upload(client, case["id"], name=name)
    assert e.status_code == 201
    assert e.json()["original_filename"] == name
    files = {p.name for p in settings.data_dir.rglob("*") if p.is_file()}
    assert not any("evil" in f or f == "CON" or "gnp" in f for f in files)


def test_empty_file_is_accepted_and_labelled(client, case):
    e = upload(client, case["id"], name="zero.csv", body=b"").json()
    assert e["format"] == "empty"
    assert e["size"] == 0


def test_unsupported_format_is_stored_but_marked_unknown(client, case):
    e = upload(client, case["id"], name="thing.xyz", body=b"\x01\x02\x03\x04" * 9).json()
    assert e["format"] == "unknown"
    assert e["parsing_status"] == "unsupported"


def test_missing_or_broken_metadata_header_is_422(client, case):
    url = f"/api/cases/{case['id']}/evidence"
    assert client.post(url, content=b"x").status_code == 422
    r = client.post(url, content=b"x", headers={"X-Evidence-Metadata": "%7Bnot json"})
    assert r.status_code == 422


def test_declared_size_that_does_not_arrive_is_rejected_and_leaves_nothing(client, case, settings):
    r = upload(client, case["id"], declared_size=999_999)
    assert r.status_code == 400
    assert client.get(f"/api/cases/{case['id']}/evidence").json() == []
    assert not list((settings.data_dir / "incoming").iterdir())
    actions = [a["action"] for a in client.get("/api/audit").json()["items"]]
    assert "evidence.ingest_failed" in actions


def test_closed_case_refuses_evidence(client, case):
    client.patch(f"/api/cases/{case['id']}", json={"status": "closed"})
    r = upload(client, case["id"])
    assert r.status_code == 409
    assert r.json()["code"] == "case_closed"


def test_upload_to_unknown_case_is_404(client):
    assert upload(client, "nope").status_code == 404


# Integrity verification


def test_verifying_untouched_evidence_matches(client, case):
    e = upload(client, case["id"]).json()
    job = verify(client, e["id"])
    assert job["status"] == "succeeded"
    checks = client.get(f"/api/evidence/{e['id']}/checks").json()
    assert [c["kind"] for c in checks] == ["manual", "ingest"]
    assert {c["result"] for c in checks} == {"match"}


def test_changed_bytes_are_detected_and_the_recorded_hash_is_kept(client, case, settings):
    e = upload(client, case["id"]).json()
    changed = bytearray(SYNTHETIC_EVTX)
    changed[50] ^= 1  # one bit, same size
    tamper(stored_file(settings, e), bytes(changed))
    verify(client, e["id"])
    after = client.get(f"/api/evidence/{e['id']}").json()
    assert after["integrity_status"] == "mismatch"
    assert after["sha256"] == e["sha256"]
    check = client.get(f"/api/evidence/{e['id']}/checks").json()[0]
    assert check["actual_sha256"] == hashlib.sha256(changed).hexdigest()


def test_missing_file_is_reported_as_missing(client, case, settings):
    e = upload(client, case["id"]).json()
    path = stored_file(settings, e)
    path.chmod(0o600)
    path.unlink()
    verify(client, e["id"])
    assert client.get(f"/api/evidence/{e['id']}").json()["integrity_status"] == "missing"


def test_a_past_mismatch_stays_in_history_after_a_later_match(client, case, settings):
    e = upload(client, case["id"]).json()
    path = stored_file(settings, e)
    tamper(path, b"changed")
    verify(client, e["id"])
    tamper(path, SYNTHETIC_EVTX)
    verify(client, e["id"])
    results = [c["result"] for c in client.get(f"/api/evidence/{e['id']}/checks").json()]
    assert results == ["match", "mismatch", "match"]


# Import from a path on this computer


def test_path_import_copies_and_leaves_the_source_untouched(client, case, tmp_path):
    source = tmp_path / "synthetic-disk.csv"
    source.write_bytes(SYNTHETIC_CSV)
    before = source.stat()
    r = client.post(
        f"/api/cases/{case['id']}/evidence/import-path", json={"path": str(source)}
    )
    assert r.status_code == 202, r.text
    job = wait_job(client, r.json())
    assert job["status"] == "succeeded", job
    e = client.get(f"/api/evidence/{job['evidence_id']}").json()
    assert e["sha256"] == hashlib.sha256(SYNTHETIC_CSV).hexdigest()
    assert e["source_path"] == str(source)
    assert e["source_modified_at"] is not None
    after = source.stat()
    assert source.read_bytes() == SYNTHETIC_CSV
    assert (before.st_mtime_ns, before.st_mode) == (after.st_mtime_ns, after.st_mode)


def test_path_import_accepts_the_quotes_windows_copy_as_path_adds(client, case, tmp_path):
    source = tmp_path / "a file.csv"
    source.write_bytes(SYNTHETIC_CSV)
    r = client.post(
        f"/api/cases/{case['id']}/evidence/import-path", json={"path": f'"{source}"'}
    )
    assert wait_job(client, r.json())["status"] == "succeeded"


def test_path_import_rejects_folders_missing_files_and_the_store_itself(client, case, settings):
    url = f"/api/cases/{case['id']}/evidence/import-path"
    assert client.post(url, json={"path": str(settings.data_dir.parent)}).status_code == 400
    assert client.post(url, json={"path": "/no/such/file"}).status_code == 400
    assert client.post(url, json={"path": "relative.csv"}).status_code == 400
    e = upload(client, case["id"]).json()
    r = client.post(url, json={"path": str(stored_file(settings, e))})
    assert r.status_code == 400


# Library and preview


def test_library_searches_name_label_and_hash_across_cases(client, case):
    other = client.post("/api/cases", json={"title": "Other"}).json()
    a = upload(client, case["id"]).json()
    b = upload(client, other["id"], name="events.csv", body=SYNTHETIC_CSV).json()
    ids = lambda **q: [e["id"] for e in client.get("/api/evidence", params=q).json()["items"]]  # noqa: E731
    assert set(ids()) == {a["id"], b["id"]}
    assert ids(q="events") == [b["id"]]
    assert ids(q=a["sha256"][:12]) == [a["id"]]
    assert ids(format="csv") == [b["id"]]
    assert ids(integrity="mismatch") == []
    page = client.get("/api/evidence", params={"limit": 1}).json()
    assert (len(page["items"]), page["total"]) == (1, 2)


def test_preview_returns_the_first_stored_bytes(client, case):
    e = upload(client, case["id"]).json()
    p = client.get(f"/api/evidence/{e['id']}/preview").json()
    assert bytes.fromhex(p["hex"]) == SYNTHETIC_EVTX[:256]


def test_cancelled_import_adds_nothing(client, case, settings, tmp_path):
    source = tmp_path / "synthetic-large.bin"
    with source.open("wb") as f:
        f.truncate(3 * 1024**3)  # sparse: large to read, tiny on disk
    r = client.post(f"/api/cases/{case['id']}/evidence/import-path", json={"path": str(source)})
    job = r.json()
    assert client.post(f"/api/jobs/{job['id']}/cancel").status_code == 202
    assert wait_job(client, job)["status"] == "cancelled"
    assert client.get(f"/api/cases/{case['id']}/evidence").json() == []
    assert not list((settings.data_dir / "incoming").iterdir())
