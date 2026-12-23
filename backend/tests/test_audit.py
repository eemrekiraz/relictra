import pytest
from conftest import stored_file, tamper, upload, verify
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError


def entries(client, **params):
    return client.get("/api/audit", params=params).json()["items"]


def test_every_action_is_recorded_newest_first(client, case):
    e = upload(client, case["id"]).json()
    client.patch(f"/api/cases/{case['id']}", json={"priority": "low"})
    verify(client, e["id"])
    got = entries(client, case_id=case["id"])
    assert [a["action"] for a in got] == [
        "evidence.verified",
        "case.updated",
        "evidence.ingested",
        "case.created",
    ]
    assert {a["actor"] for a in got} == {"Test Analyst"}
    assert got[1]["details"]["changes"] == {"priority": {"from": "medium", "to": "low"}}
    assert got[2]["details"]["sha256"] == e["sha256"]


def test_an_update_that_changes_nothing_is_not_logged(client, case):
    client.patch(f"/api/cases/{case['id']}", json={"title": case["title"]})
    assert [a["action"] for a in entries(client, case_id=case["id"])] == ["case.created"]


def test_untouched_chain_verifies(client, case):
    upload(client, case["id"])
    r = client.get("/api/audit/verify").json()
    assert r["valid"] is True
    assert r["entries"] == 3  # settings, case, evidence
    assert len(r["head"]) == 64


def test_database_refuses_edits_and_deletes(client, case, settings):
    engine = create_engine(settings.resolved_database_url)
    for sql in ("UPDATE audit_entries SET actor='x'", "DELETE FROM audit_entries",
                "UPDATE integrity_checks SET result='match'", "DELETE FROM integrity_checks"):
        upload(client, case["id"])
        with pytest.raises(DBAPIError), engine.begin() as conn:
            conn.execute(text(sql))
    engine.dispose()


def drop_guard(engine):
    on = " ON audit_entries" if engine.dialect.name == "postgresql" else ""
    with engine.begin() as conn:
        conn.execute(text(f"DROP TRIGGER audit_entries_no_update{on}"))
        conn.execute(text(f"DROP TRIGGER audit_entries_no_delete{on}"))


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE audit_entries SET actor='Someone Else' WHERE seq=2",
        "UPDATE audit_entries SET at='2020-01-01 00:00:00.000000' WHERE seq=2",
        "DELETE FROM audit_entries WHERE seq=2",
    ],
)
def test_edits_that_bypass_the_guard_break_the_chain(client, case, settings, sql):
    upload(client, case["id"])
    engine = create_engine(settings.resolved_database_url)
    drop_guard(engine)
    with engine.begin() as conn:
        conn.execute(text(sql))
    engine.dispose()
    r = client.get("/api/audit/verify").json()
    assert r["valid"] is False
    assert r["first_bad_seq"] in (2, 3)


def test_failed_integrity_check_is_logged_as_a_mismatch(client, case, settings):
    e = upload(client, case["id"]).json()
    tamper(stored_file(settings, e), b"x")
    verify(client, e["id"])
    assert entries(client)[0]["details"]["result"] == "mismatch"
