"""Reports: what they contain, what they leave out, and that they cannot change unnoticed."""

import hashlib
import os
import re

import pytest
from conftest import stored_file, tamper, upload, wait_job
from sqlalchemy import create_engine, text
from test_correlation import analyse
from test_inquiry import COLUMNS, ask, copied
from test_inquiry import client as client  # noqa: F401 - with a stand-in for the model
from test_inquiry import model as model  # noqa: F401
from test_inquiry import ready as ready  # noqa: F401
from test_parsing import parse, sample

from relictra import pdf

# ruff: noqa: F811


def events(client, case):
    return client.get(f"/api/cases/{case['id']}/timeline").json()["items"]


def event(client, case, part):
    return next(e for e in events(client, case) if part in e["summary"])


def mark(client, case, part, note=""):
    key = event(client, case, part)["event_key"]
    r = client.put(f"/api/cases/{case['id']}/marks/{key}", json={"note": note})
    assert r.status_code == 200, r.text
    return key


def report(client, case, status="succeeded", **options):
    options = {"title": "Findings", "pdf": False, **options}
    r = client.post(f"/api/cases/{case['id']}/reports", json=options)
    assert r.status_code == 202, r.text
    job = wait_job(client, r.json(), 60)
    assert job["status"] == status, job
    return next(x for x in client.get("/api/reports").json() if x["id"] == job["id"])


def html(client, made):
    r = client.get(f"/api/reports/{made['id']}/html")
    assert r.status_code == 200, r.text
    return r.text


# Marked events


def test_an_event_is_marked_changed_and_unmarked(client, ready):
    key = mark(client, ready, "opened", "Look here")
    mark(client, ready, "opened", "Looked")
    url = f"/api/cases/{ready['id']}/marks"
    (found,) = client.get(url).json()
    assert (found["event_key"], found["note"], found["marked_by"]) == (
        key, "Looked", "Test Analyst"
    )
    assert "opened" in found["event"]["summary"]
    assert client.delete(f"{url}/{key}").status_code == 200
    assert client.get(url).json() == []
    actions = [e["action"] for e in client.get("/api/audit").json()["items"][:3]]
    assert actions == ["event.unmarked", "event.marked", "event.marked"]


def test_only_events_of_this_open_investigation_can_be_marked(client, ready):
    other = client.post("/api/cases", json={"title": "Other"}).json()
    key = event(client, ready, "opened")["event_key"]
    for case, k in ((other, key), (ready, "nonsense")):
        r = client.put(f"/api/cases/{case['id']}/marks/{k}", json={})
        assert r.status_code == 404
    client.patch(f"/api/cases/{ready['id']}", json={"status": "closed"})
    r = client.put(f"/api/cases/{ready['id']}/marks/{key}", json={})
    assert r.json()["code"] == "case_closed"


# Contents


def test_every_finding_leads_to_its_original_record(client, ready):
    mark(client, ready, "copied plan.docx", "This is the copy")
    page = html(client, report(client, ready, summary="First line.\n\nSecond part."))
    assert "This is the copy" in page and "<p>Second part.</p>" in page
    (target,) = re.findall(r'<a href="#(R\d+)">', page)
    record = page.split(f'id="{target}"')[1].split("</section>")[0]
    # The row as it stood in the file, its place there, and the time as written and as understood
    assert "copied plan.docx to E:" in record and "SYN-PC" in record
    assert "EV-001" in record and "line 4" in record
    assert "2026-01-05T09:31:00Z" in record and "2026-01-05 12:31:00 UTC+03:00" in record


def test_only_statements_the_analyst_accepted_are_in_the_report(client, ready, model):
    model.answer = copied
    found = ask(client, ready)
    of = {c["kind"]: c for c in found["claims"]}

    def review(kind, decision, note=""):
        r = client.put(f"/api/inquiries/{found['id']}/claims/{of[kind]['seq']}/review",
                       json={"decision": decision, "note": note})
        assert r.status_code == 200, r.text

    review("observation", "accepted", "I read the row")
    review("hypothesis", "dismissed")
    page = html(client, report(client, ready))
    assert "bob copied plan.docx to E: at 12:31." in page and "I read the row" in page
    assert "bob needed a copy." not in page
    assert "carol deleted it." not in page
    assert "stand-in:latest" in page and "abababab" in page
    assert "1 accepted, 1 dismissed, 1 not decided" in page

    review("hypothesis", "accepted")
    page = html(client, report(client, ready))
    assert "bob needed a copy." in page
    assert "The model offered no other explanation." in page


def test_a_report_without_findings_says_so(client, case):
    page = html(client, report(client, case))
    assert "No event was marked and no statement was accepted" in page
    assert "No evidence has been added" in page


def test_text_from_evidence_can_neither_run_nor_hide(client, case):
    row = ('2026-01-05T09:00:00Z,"<script>alert(1)</script><img src=x onerror=alert(2)> '
           'invoice\u202efdp.exe",bob,PC\n')
    e = upload(client, case["id"], name="<b>x</b>.csv", synthetic=True,
               body=b"time,event,user,pc\n" + row.encode()).json()
    parse(client, e, mapping=COLUMNS)
    mark(client, case, "invoice", "<i>note</i>")
    made = report(client, case, title="<u>T</u>", summary="<s>S</s>")
    page = html(client, made)
    assert not re.search(r"<(script|img)\b|<b>x|<i>note|<u>T|<s>S", page)
    assert "&lt;script&gt;alert(1)" in page
    assert "\u202e" not in page and "[U+202E]" in page
    headers = client.get(f"/api/reports/{made['id']}/html").headers
    assert "default-src 'none'" in headers["content-security-policy"]
    assert "sandbox" in headers["content-security-policy"]
    assert "default-src &#39;none&#39;" in page or "default-src 'none'" in page


def test_doubts_about_the_evidence_come_before_the_findings(client, ready, settings):
    e = client.get("/api/evidence").json()["items"][0]
    tamper(stored_file(settings, e), b"changed")
    mark(client, ready, "opened")
    page = html(client, report(client, ready, verify=True))
    top = page.split("Findings</h2>")[0]
    assert "EV-001" in top and "does not match" in top
    assert "made-up test data" in top  # the rows are synthetic


def test_a_failed_check_is_not_hidden_when_files_are_not_checked_again(client, ready, settings):
    e = client.get("/api/evidence").json()["items"][0]
    page = html(client, report(client, ready, verify=False))
    assert "were not checked again for this report" in page
    tamper(stored_file(settings, e), b"changed")
    assert "does not match" in html(client, report(client, ready))


def test_groups_of_the_rules_show_their_events_and_strength(client, case):
    parse(client, sample(client, case, "new-user-security.evtx"))
    page = html(client, report(client, case))
    assert "Connections have not been looked for" in page
    analyse(client, case)
    rows = client.get(f"/api/cases/{case['id']}/connections").json()["items"]
    page = html(client, report(client, case))
    assert rows and all(r["title"].split(" ")[0] in page for r in rows)
    assert "No records of logons" in page  # what the evidence cannot show
    assert "Same identifier" in page or "Stated in one record" in page
    without = html(client, report(client, case, connections=False))
    assert "left out by the analyst" in without


def test_the_activity_is_listed_only_when_asked_for(client, ready):
    assert "Created RLX-" not in html(client, report(client, ready))
    page = html(client, report(client, ready, activity=True))
    assert "case.created" in page and "evidence.ingested" in page
    head = client.get("/api/audit").json()["items"]
    entry = next(x for x in head if x["action"] == "evidence.parsed")
    assert entry["entry_hash"] in page


def test_a_marked_event_that_is_gone_is_named_not_dropped(client, ready, settings):
    key = mark(client, ready, "opened", "Important")
    engine = create_engine(settings.resolved_database_url)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM events WHERE event_key = :k"), {"k": key})
    engine.dispose()
    page = html(client, report(client, ready))
    assert "Important" in page and "no longer among the extracted events" in page


def test_a_long_record_is_shortened_openly(client, case):
    row = b"2026-01-05T09:00:00Z,long " + b"x" * 9000 + b",bob,PC\n"
    e = upload(client, case["id"], name="l.csv", body=b"time,event,user,pc\n" + row).json()
    parse(client, e, mapping=COLUMNS)
    mark(client, case, "long")
    assert re.search(r"Shortened: the first 6,000 of 9,\d{3} characters",
                     html(client, report(client, case)))


# The files


def test_reports_are_numbered_recorded_and_kept_as_they_were(client, ready, settings):
    first = report(client, ready)
    page = html(client, first)
    assert first["number"] == f"{ready['number']}-R1"
    assert hashlib.sha256(page.encode()).hexdigest() == first["html_sha256"]
    entry = client.get("/api/audit").json()["items"][0]
    assert entry["action"] == "report.created"
    assert entry["details"]["html_sha256"] == first["html_sha256"]

    mark(client, ready, "opened", "Added later")
    assert report(client, ready)["number"] == f"{ready['number']}-R2"
    assert html(client, first) == page

    r = client.get(f"/api/reports/{first['id']}/html?download=true")
    assert r.headers["content-disposition"] == f'attachment; filename="{first["number"]}.html"'
    tamper(settings.data_dir / "reports" / ready["id"] / first["id"] / "report.html", b"changed")
    assert client.get(f"/api/reports/{first['id']}/html").json()["code"] == "report_changed"


def test_a_closed_investigation_can_still_be_reported(client, ready):
    client.patch(f"/api/cases/{ready['id']}", json={"status": "closed"})
    assert report(client, ready)["html_sha256"]


def test_without_a_browser_the_report_is_made_and_says_why_there_is_no_pdf(
    client, ready, monkeypatch
):
    monkeypatch.setattr(pdf, "find_browser", lambda chosen=None: None)
    made = report(client, ready, pdf=True)
    assert made["html_sha256"] and made["pdf_sha256"] is None
    assert "Edge or Chrome" in made["pdf_note"]
    assert client.get(f"/api/reports/{made['id']}/pdf").json()["code"] == "no_pdf"


@pytest.mark.skipif(pdf.find_browser() is None, reason="needs Edge or Chrome")
def test_a_pdf_is_printed_from_the_same_page(client, ready):
    mark(client, ready, "copied plan.docx")
    made = report(client, ready, pdf=True)
    assert made["pdf_note"] == ""
    r = client.get(f"/api/reports/{made['id']}/pdf")
    assert r.content.startswith(b"%PDF-") and r.headers["content-type"] == "application/pdf"
    assert hashlib.sha256(r.content).hexdigest() == made["pdf_sha256"]


@pytest.mark.skipif(os.name == "nt", reason="the stand-in browser is a shell script")
def test_a_browser_that_hands_over_to_another_process_is_waited_for(tmp_path):
    """Edge starts itself again on some computers: the first process ends before the work does."""
    browser = tmp_path / "browser"
    browser.write_text(
        """#!/bin/sh
for a in "$@"; do case "$a" in --print-to-pdf=*) out="${a#--print-to-pdf=}";; esac; done
(sleep 1; { printf '%%PDF-1.4'; head -c 200 /dev/zero; printf '%%%%EOF'; } > "$out") &
"""
    )
    browser.chmod(0o755)
    pdf.print_page(str(browser), tmp_path / "report.html", tmp_path / "report.pdf")
    assert (tmp_path / "report.pdf").read_bytes().startswith(b"%PDF-")


@pytest.mark.skipif(os.name == "nt", reason="the stand-in browser is a shell script")
def test_a_browser_that_writes_nothing_is_not_waited_for_forever(tmp_path, monkeypatch):
    monkeypatch.setattr(pdf, "HANDOVER_SECONDS", 0.3)
    browser = tmp_path / "browser"
    browser.write_text("#!/bin/sh\nexit 0\n")
    browser.chmod(0o755)
    with pytest.raises(pdf.PdfError, match="no complete PDF"):
        pdf.print_page(str(browser), tmp_path / "report.html", tmp_path / "report.pdf")
    assert not (tmp_path / "report.pdf").exists()


def test_a_browser_that_fails_leaves_no_half_pdf(client, ready, monkeypatch, tmp_path):
    def broken(browser, source, target, cancelled):
        target.write_bytes(b"half")
        raise pdf.PdfError("The browser stopped early.")

    monkeypatch.setattr(pdf, "find_browser", lambda chosen=None: "browser")
    monkeypatch.setattr(pdf, "print_page", broken)
    made = report(client, ready, pdf=True)
    assert made["pdf_note"] == "The browser stopped early." and made["pdf_sha256"] is None


def test_unknown_reports_and_kinds_are_not_found(client, ready):
    assert client.get("/api/reports/nope/html").status_code == 404
    made = report(client, ready)
    assert client.get(f"/api/reports/{made['id']}/docx").status_code == 422
