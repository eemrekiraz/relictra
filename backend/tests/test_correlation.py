"""Correlation rules on SYNTHETIC records, then the whole path through the API."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from conftest import upload, wait_job
from test_parsing import MAPPING, csv_evidence, parse, sample

from relictra.correlation import Record, correlate

SEC = "Microsoft-Windows-Security-Auditing"
START = datetime(2026, 1, 5, 9, 0, tzinfo=UTC)
ALICE = "S-1-5-21-1-2-3-1001"
SYSTEM = "S-1-5-18"


def rec(n, event_type, minutes=0.0, computer="PC1", code="1", evidence="EV-001", **data):
    return Record(
        key=f"{evidence}-{n}", evidence=evidence, event_type=event_type, code=code, provider=SEC,
        channel="Security", computer=computer, record_id=str(n),
        time=None if minutes is None else START + timedelta(minutes=minutes),
        user_name=None, user_sid=None, data=data,
    )


def logon(n, minutes, name="alice", sid=ALICE, id_="0xabc", ip="10.0.0.5", computer="PC1", **kw):
    return rec(n, "logon.success", minutes, computer, TargetUserName=name, TargetDomainName="CORP",
               TargetUserSid=sid, TargetLogonId=id_, IpAddress=ip, LogonType=10, **kw)


def failed(n, minutes, name="alice", computer="PC1"):
    return rec(n, "logon.failed", minutes, computer, TargetUserName=name, TargetDomainName="CORP",
               TargetUserSid="S-1-0-0", IpAddress="10.0.0.5", LogonType=3)


def relations(result):
    names = {e.seq: e.name for e in result.entities}
    return {(names[r.source], r.verb, names[r.target]): len(r.events) for r in result.relations}


def found(result, rule):
    return [c for c in result.connections if c.rule == rule]


# Entities


def test_a_logon_links_account_computer_and_address():
    result = correlate([logon(1, 0)])
    assert relations(result) == {
        ("CORP\\alice", "logged on to", "PC1"): 1,
        ("CORP\\alice", "logged on from", "10.0.0.5"): 1,
    }


def test_a_name_joins_a_sid_only_when_the_records_settle_it():
    result = correlate([logon(1, 0), failed(2, 1)])
    accounts = [e for e in result.entities if e.kind == "account"]
    assert [(a.name, a.identifier) for a in accounts] == [("CORP\\alice", ALICE)]
    other = logon(3, 2, sid="S-1-5-21-9-9-9-1001")
    result = correlate([logon(1, 0), failed(2, 1), other])
    accounts = [e for e in result.entities if e.kind == "account"]
    assert len(accounts) == 3  # two SIDs share the name, so the bare name stays on its own


def test_a_renamed_account_stays_one_account_with_both_names():
    result = correlate([logon(1, 0), logon(2, 1, name="mallory", id_="0xdef")])
    (account,) = [e for e in result.entities if e.kind == "account"]
    assert set(account.names) == {"CORP\\alice", "CORP\\mallory"}


def test_built_in_accounts_are_kept_apart_per_computer_and_marked():
    result = correlate([logon(1, 0, "SYSTEM", SYSTEM), logon(1, 0, "SYSTEM", SYSTEM,
                                                             computer="PC2")])
    accounts = [e for e in result.entities if e.kind == "account"]
    assert [(a.name, a.built_in) for a in accounts] == [("SYSTEM (PC1)", True),
                                                        ("SYSTEM (PC2)", True)]


@pytest.mark.parametrize("ip", ["-", "127.0.0.1", "::1", "LOCAL", "not an address", None])
def test_local_and_meaningless_addresses_are_not_entities(ip):
    assert not [e for e in correlate([logon(1, 0, ip=ip)]).entities if e.kind == "address"]


def test_a_mapped_ipv4_address_is_the_same_address():
    result = correlate([logon(1, 0), logon(2, 1, ip="::ffff:10.0.0.5")])
    assert [e.name for e in result.entities if e.kind == "address"] == ["10.0.0.5"]


def test_only_file_objects_become_files():
    def access(n, kind, name):
        return rec(n, "file.access_attempt", n, ObjectType=kind, ObjectName=name,
                   SubjectUserSid=ALICE, SubjectUserName="alice", SubjectDomainName="CORP",
                   ProcessName="C:\\x.exe")

    result = correlate([access(1, "File", "C:\\plan.docx"), access(2, "Key", "\\REGISTRY\\A")])
    assert [e.name for e in result.entities if e.kind == "file"] == ["C:\\plan.docx"]


# Logon sessions


def ended(n, minutes, id_="0xabc", computer="PC1"):
    return rec(n, "logon.ended", minutes, computer, TargetUserName="alice",
               TargetDomainName="CORP", TargetUserSid=ALICE, TargetLogonId=id_)


def test_events_with_one_logon_id_form_a_session():
    work = rec(2, "process.created", 5, SubjectLogonId="0xABC", SubjectUserSid=ALICE,
               SubjectUserName="alice", NewProcessName="C:\\x.exe")
    result = correlate([logon(1, 0), work, ended(3, 10)])
    (session,) = found(result, "logon_session")
    assert [e.key for e in session.events] == ["EV-001-1", "EV-001-2", "EV-001-3"]
    assert session.basis == "matched"


def test_a_logon_id_is_not_carried_across_a_restart_or_to_another_computer():
    boot = rec(2, "windows.event", 5, code="4608")
    assert not found(correlate([logon(1, 0), boot, ended(3, 10)]), "logon_session")
    assert not found(correlate([logon(1, 0), ended(3, 10, computer="PC2")]), "logon_session")


def test_the_shared_system_logon_id_never_forms_a_session():
    result = correlate([logon(1, 0, "SYSTEM", SYSTEM, "0x3e7"), ended(2, 5, "0x3e7")])
    assert not found(result, "logon_session")


# Failed logons before a success


def test_repeated_failures_before_a_success_are_reported_as_timing_only():
    result = correlate([failed(n, n) for n in range(1, 6)] + [logon(9, 7)])
    (hit,) = found(result, "failures_then_logon")
    assert hit.basis == "timing"
    assert len(hit.events) == 6
    assert "does not show" in hit.explanation


def test_few_distant_or_other_accounts_failures_are_not_reported():
    assert not found(correlate([failed(n, n) for n in range(1, 5)] + [logon(9, 7)]),
                     "failures_then_logon")
    assert not found(correlate([failed(n, n) for n in range(1, 6)] + [logon(9, 60)]),
                     "failures_then_logon")
    assert not found(correlate([failed(n, n, "bob") for n in range(1, 6)] + [logon(9, 7)]),
                     "failures_then_logon")


# Deleted objects


def test_a_deletion_gets_its_name_from_the_same_handle_and_process():
    def handle(n, kind, minutes, **more):
        return rec(n, kind, minutes, HandleId="0x10", ProcessId="0x99", ObjectType="File", **more)

    opened = handle(1, "file.handle_requested", 0, ObjectName="C:\\plan.docx")
    gone = rec(2, "file.object_deleted", 1, HandleId="0x10", ProcessId="0x99")
    (hit,) = found(correlate([opened, gone]), "deleted_object_named")
    assert "C:\\plan.docx" in hit.title
    reused = rec(2, "file.object_deleted", 1, HandleId="0x10", ProcessId="0x98")
    assert not found(correlate([opened, reused]), "deleted_object_named")
    late = rec(3, "file.object_deleted", 2, HandleId="0x10", ProcessId="0x99")
    assert len(found(correlate([opened, gone, late]), "deleted_object_named")) == 1


# Accounts


def test_a_new_account_is_followed_by_its_sid():
    created = rec(1, "account.created", 0, TargetSid=ALICE, TargetUserName="alice",
                  TargetDomainName="CORP", SubjectUserSid=SYSTEM)
    member = rec(2, "group.member_added", 1, MemberSid=ALICE, TargetSid="S-1-5-32-544",
                 TargetUserName="Administrators", TargetDomainName="Builtin")
    result = correlate([created, member, logon(3, 2), logon(4, 3, id_="0x2")])
    (hit,) = found(result, "new_account_activity")
    assert [e.key for e in hit.events] == ["EV-001-1", "EV-001-2", "EV-001-3"]
    assert ("CORP\\alice", "was added to", "Builtin\\Administrators (PC1)") in relations(result)


def test_a_reserved_group_sid_is_a_group_even_as_a_member():
    member = rec(1, "group.member_added", 1, MemberSid="S-1-5-21-1-2-3-512",
                 TargetSid="S-1-5-32-544", TargetUserName="Administrators",
                 TargetDomainName="Builtin")
    kinds = {e.identifier: e.kind for e in correlate([member]).entities}
    assert kinds == {"S-1-5-21-1-2-3-512": "group", "S-1-5-32-544": "group"}


# Clock and log


def test_only_a_large_clock_change_is_reported():
    def change(n, old, new):
        return rec(n, "system.time_changed", n, PreviousTime=old, NewTime=new)

    small = change(1, "2026-01-05T09:00:00.1Z", "2026-01-05T09:00:01.9Z")
    large = change(2, "2026-01-05T09:00:00.123456700Z", "2026-01-05T07:00:00.0000000Z")
    odd = change(3, "yesterday", "2026-01-05T07:00:00Z")
    (hit,) = found(correlate([small, large, odd]), "clock_changed")
    assert "back 2:00:00" in hit.title


def test_waking_from_sleep_is_not_a_change_of_the_clock():
    """A laptop writes a pair of these each time its lid is closed and opened."""
    def change(n, reason, minutes=60.0, **more):
        return rec(n, "system.time_changed", minutes, OldTime="2026-01-05T09:00:00Z",
                   NewTime="2026-01-05T10:00:00Z", Reason=reason, **more)

    def resumed(minutes):
        r = rec(9, "windows.event", minutes, code="107")
        return replace(r, provider="Microsoft-Windows-Kernel-Power", channel="System")

    assert found(correlate([change(1, 2), resumed(0)]), "clock_changed") == []
    assert len(found(correlate([change(1, 2)]), "clock_changed")) == 1
    assert len(found(correlate([change(1, 2), resumed(90)]), "clock_changed")) == 1
    assert len(found(correlate([change(1, 1), resumed(0)]), "clock_changed")) == 1


def test_a_clock_change_in_two_logs_is_one_change():
    times = {"NewTime": "2026-01-05T07:00:00.5Z"}
    system = rec(1, "system.time_changed", 0, OldTime="2026-01-05T09:00:00Z", **times)
    security = rec(2, "system.time_changed", 0, PreviousTime="2026-01-05T09:00:00Z", **times)
    (hit,) = found(correlate([system, security]), "clock_changed")
    assert [e.key for e in hit.events] == ["EV-001-1", "EV-001-2"]


def test_a_cleared_log_is_reported():
    result = correlate([rec(1, "log.cleared", 0, SubjectUserSid=ALICE, SubjectUserName="alice")])
    assert len(found(result, "log_cleared")) == 1


# The same record in two files


def test_copies_are_counted_once_and_conflicts_are_shown():
    copy = logon(1, 0, evidence="EV-002")
    result = correlate([logon(1, 0), copy])
    assert set(relations(result).values()) == {1}
    (same,) = found(result, "same_records")
    assert "EV-001" in same.title and "EV-002" in same.title

    altered = logon(1, 0, ip="10.9.9.9", evidence="EV-002")
    result = correlate([logon(1, 0), altered])
    (conflict,) = found(result, "conflicting_records")
    assert conflict.basis == "conflict"
    assert not found(result, "same_records")


def test_equal_record_numbers_at_other_times_are_different_records():
    result = correlate([logon(1, 0), logon(1, 9, id_="0x9", evidence="EV-002")])
    assert not found(result, "same_records") + found(result, "conflicting_records")


# No time, no order


def test_records_without_a_time_make_relations_but_no_sequences():
    result = correlate([logon(1, None), ended(2, None)])
    assert relations(result)
    assert result.connections == []


def test_order_of_input_does_not_change_the_result():
    records = [logon(1, 0), failed(2, 1), ended(3, 10), logon(4, 11, id_="0x7")]
    assert correlate(records).digest() == correlate(records[::-1]).digest()


# Through the API


def analyse(client, case):
    r = client.post(f"/api/cases/{case['id']}/analysis")
    assert r.status_code == 202, r.text
    return wait_job(client, r.json())


def state(client, case):
    return client.get(f"/api/cases/{case['id']}/analysis").json()


def test_nothing_to_analyse_is_refused(client, case):
    assert state(client, case) == {"current": None, "latest": None, "stale": False,
                                   "event_count": 0}
    r = client.post(f"/api/cases/{case['id']}/analysis")
    assert (r.status_code, r.json()["code"]) == (409, "no_events")


def test_sample_log_gives_cited_relations_and_connections(client, case):
    e = sample(client, case, "new-user-security.evtx")
    parse(client, e)
    assert analyse(client, case)["status"] == "succeeded"
    current = state(client, case)["current"]
    assert (current["status"], current["event_count"]) == ("succeeded", 4)
    assert current["inputs"][0]["evidence_id"] == e["id"]

    base = f"/api/cases/{case['id']}"
    graph = client.get(f"{base}/graph", params={"built_in": True}).json()
    names = {n["seq"]: n["name"] for n in graph["nodes"]}
    added = next(r for r in graph["relations"]
                 if r["verb"] == "was added to" and "Users" in names[r["target"]])
    assert names[added["source"]] == "IE8Win7\\IEUser"
    cited = client.get(f"{base}/citations/relation/{added['seq']}").json()
    assert (cited["total"], cited["items"][0]["event_code"]) == (1, "4732")
    assert cited["items"][0]["evidence_id"] == e["id"]
    assert cited["evidence"][e["id"]]["label"] == "EV-001"

    (hit,) = client.get(f"{base}/connections", params={"rule": "new_account_activity"}).json()[
        "items"]
    cited = client.get(f"{base}/citations/connection/{hit['seq']}").json()
    # Windows logged the first group a moment before the account itself, so it did not follow it
    assert [(i["event_code"], i["role"]) for i in cited["items"]] == [
        ("4720", "Created"), ("4732", "Added to a group"), ("4732", "Added to a group")]

    entry = client.get("/api/audit").json()["items"][0]
    assert entry["action"] == "case.analysed"
    assert entry["details"]["output_sha256"] == current["output_sha256"]
    assert client.get("/api/audit/verify").json()["valid"] is True


def test_built_in_accounts_are_hidden_but_counted(client, case):
    parse(client, sample(client, case, "new-user-security.evtx"))
    analyse(client, case)
    graph = client.get(f"/api/cases/{case['id']}/graph").json()
    assert not any(n["built_in"] for n in graph["nodes"])
    assert graph["hidden_built_in"] > 0


def test_graph_limit_says_what_it_left_out_and_focus_shows_neighbours(client, case):
    parse(client, sample(client, case, "truncated-security.evtx"))
    analyse(client, case)
    url = f"/api/cases/{case['id']}/graph"
    everything = client.get(url).json()
    small = client.get(url, params={"limit": 3}).json()
    assert len(small["nodes"]) == 3
    assert small["total"] == everything["total"] == len(everything["nodes"])
    shown = {n["seq"] for n in small["nodes"]}
    assert all({r["source"], r["target"]} <= shown for r in small["relations"])
    focus = small["nodes"][0]["seq"]
    near = client.get(url, params={"focus": focus}).json()
    assert all(focus in (r["source"], r["target"]) for r in near["relations"])
    assert client.get(url, params={"focus": 99999}).status_code == 404


def test_new_or_reread_evidence_makes_the_analysis_stale(client, case):
    e = sample(client, case, "new-user-security.evtx")
    parse(client, e)
    analyse(client, case)
    first = state(client, case)
    assert first["stale"] is False
    c = csv_evidence(client, case)
    assert state(client, case)["stale"] is False  # stored, but no events yet
    parse(client, c, mapping={**MAPPING, "time_zone": "UTC"})
    assert state(client, case)["stale"] is True
    analyse(client, case)
    second = state(client, case)
    assert (second["stale"], second["current"]["event_count"]) == (False, 9)


def test_same_events_give_the_same_result_and_replace_the_old_one(client, case):
    parse(client, sample(client, case, "truncated-security.evtx"))
    analyse(client, case)
    first = state(client, case)["current"]
    analyse(client, case)
    second = state(client, case)["current"]
    assert first["id"] != second["id"]
    assert first["output_sha256"] == second["output_sha256"]


def test_closed_investigation_refuses_analysis(client, case):
    parse(client, sample(client, case, "new-user-security.evtx"))
    client.patch(f"/api/cases/{case['id']}", json={"status": "closed"})
    assert client.post(f"/api/cases/{case['id']}/analysis").status_code == 409


def test_a_run_cut_off_by_a_crash_is_cleaned_up(settings, client, case):
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine, text

    from relictra.main import create_app

    parse(client, sample(client, case, "new-user-security.evtx"))
    analyse(client, case)
    engine = create_engine(settings.resolved_database_url)
    with engine.begin() as conn:
        conn.execute(text("UPDATE analyses SET status='running', is_current=false"))
    with TestClient(create_app(settings)) as again:
        now = again.get(f"/api/cases/{case['id']}/analysis").json()
        assert (now["current"], now["latest"]["status"]) == (None, "interrupted")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM citations")).scalar() == 0
    engine.dispose()


# Timeline and search


def timeline(client, case, **params):
    r = client.get(f"/api/cases/{case['id']}/timeline", params=params)
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture
def mixed(client, case):
    log = sample(client, case, "new-user-security.evtx")
    parse(client, log)
    table = csv_evidence(client, case)
    parse(client, table, mapping={**MAPPING, "time_zone": "Europe/Istanbul"})
    return log, table


def test_timeline_merges_evidence_in_time_order_and_counts_unplaced(client, case, mixed):
    log, table = mixed
    page = timeline(client, case)
    times = [i["time_utc"] for i in page["items"]]
    assert times == sorted(times)
    assert (page["total"], page["unplaced"]) == (8, 1)
    assert {i["evidence_id"] for i in page["items"]} == {log["id"], table["id"]}
    assert page["evidence"][table["id"]]["synthetic"] is True


def test_timeline_filters(client, case, mixed):
    log, table = mixed
    assert timeline(client, case, evidence_id=log["id"])["total"] == 4
    assert timeline(client, case, event_type=["account.created", "imported.record"])["total"] == 5
    assert timeline(client, case, computer="ie8win7")["total"] == 4
    assert timeline(client, case, q="plan.docx")["total"] == 2  # only in the original record
    assert timeline(client, case, start="2026-01-05T12:21:00+03:00")["total"] == 3
    assert timeline(client, case, start="2026-01-05T12:21:00+03:00",
                    end="2026-01-05T12:31:00+03:00")["total"] == 2  # the end is not included
    r = client.get(f"/api/cases/{case['id']}/timeline", params={"start": "2026-01-05T12:21:00"})
    assert r.status_code == 422


def test_timeline_filters_by_entity(client, case, mixed):
    analyse(client, case)
    nodes = client.get(f"/api/cases/{case['id']}/graph").json()["nodes"]
    account = next(n for n in nodes if n["name"].endswith("IEUser"))
    assert timeline(client, case, entity=account["seq"])["total"] == 4


def test_histogram_counts_every_placed_event(client, case, mixed):
    r = client.get(f"/api/cases/{case['id']}/histogram", params={"buckets": 50}).json()
    assert sum(b["count"] for b in r["buckets"]) == 8
    assert r["buckets"][0]["start"] <= "2013-10-23T16:22:39Z"
    assert len(r["buckets"]) <= 51
    one = client.get(f"/api/cases/{case['id']}/histogram",
                     params={"q": "4720", "buckets": 50}).json()
    assert [b["count"] for b in one["buckets"]] == [1]
    none = client.get(f"/api/cases/{case['id']}/histogram", params={"q": "zzz"}).json()
    assert none["buckets"] == []


def test_a_rerun_in_progress_never_doubles_the_timeline(settings, client, case):
    from sqlalchemy import create_engine, text

    parse(client, sample(client, case, "new-user-security.evtx"))
    engine = create_engine(settings.resolved_database_url)
    with engine.begin() as conn:  # a second run that has saved events but is not finished
        columns = [c for c in conn.execute(text("SELECT * FROM parser_runs")).keys()]
        rest = ", ".join(c for c in columns if c not in ("id", "is_current", "status"))
        conn.execute(text(
            f"INSERT INTO parser_runs (id, is_current, status, {rest}) "
            f"SELECT 'second', false, 'running', {rest} FROM parser_runs"))
        columns = [c for c in conn.execute(text("SELECT * FROM events")).keys()]
        rest = ", ".join(c for c in columns if c != "run_id")
        conn.execute(text(f"INSERT INTO events (run_id, {rest}) SELECT 'second', {rest} "
                          "FROM events"))
    engine.dispose()
    assert timeline(client, case)["total"] == 4


def test_search_covers_cases_evidence_and_original_records(client, case, mixed):
    def search(q, **params):
        r = client.get("/api/search", params={"q": q, **params})
        assert r.status_code == 200, r.text
        return r.json()

    assert [c["id"] for c in search("synthetic case")["cases"]] == [case["id"]]
    assert [e["label"] for e in search("new-user")["evidence"]] == ["EV-001"]
    hit = search("plan.docx")
    assert hit["events"]["total"] == 2
    assert hit["events"]["items"][0]["case_id"] == case["id"]
    assert search("C:\\synthetic\\plan")["events"]["total"] == 2  # backslashes are literal
    assert search("100%")["events"]["total"] == 0
    other = client.post("/api/cases", json={"title": "Other"}).json()
    assert search("plan.docx", case_id=other["id"])["events"]["total"] == 0
    assert client.get("/api/search", params={"q": " "}).status_code == 422


def test_search_finds_turkish_text_in_original_records(client, case):
    e = csv_evidence(client, case, "time,kind,note\n2026-01-05T09:00:00Z,x,Giriş C:\\yapıldı\n")
    # Mapped so that the note stands only in the original record, not in the summary
    parse(client, e, mapping={"time_column": "time", "time_format": "iso",
                              "summary_column": "kind"})
    for text in ("Giriş", "C:\\yapıldı"):
        r = client.get("/api/search", params={"q": text}).json()
        assert (r["events"]["total"], r["events"]["items"][0]["summary"]) == (1, "x")


def test_imported_rows_link_the_mapped_user_and_computer(client, case):
    e = upload(client, case["id"], name="a.csv", synthetic=True,
               body=b"time,who,pc\n2026-01-05T09:00:00Z,synthetic-user,SYN-PC\n").json()
    parse(client, e, mapping={"time_column": "time", "time_format": "iso", "user_column": "who",
                              "computer_column": "pc"})
    analyse(client, case)
    graph = client.get(f"/api/cases/{case['id']}/graph").json()
    assert [r["verb"] for r in graph["relations"]] == ["appears in records from"]
