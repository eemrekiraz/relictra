"""Two investigations side by side. All rows are SYNTHETIC."""

from conftest import upload
from test_correlation import analyse
from test_inquiry import COLUMNS
from test_parsing import SAMPLES, parse, sample

from relictra.compare import Known, shared


def known(seq, kind, name, identifier=None, names=None):
    return Known(seq, kind, name, identifier, names or [name], 1, None, None)


def pairs(a, b):
    return [(s["basis"], s["kind"], s["a"].name, s["b"].name) for s in shared(a, b)]


SID = "S-1-5-21-1-2-3-1001"


def test_a_shared_identifier_counts_more_than_a_shared_name():
    a = [known(1, "account", "PC1\\alice", SID), known(2, "file", "C:\\a.exe")]
    b = [known(5, "file", "c:\\A.EXE"), known(6, "account", "PC1\\renamed", SID)]
    assert pairs(a, b) == [
        ("identifier", "account", "PC1\\alice", "PC1\\renamed"),
        ("name", "file", "C:\\a.exe", "c:\\A.EXE"),
    ]


def test_one_name_with_two_identifiers_is_not_one_account():
    a, b = [known(1, "account", "PC1\\bob", SID)], [known(1, "account", "PC1\\bob", SID + "9")]
    assert pairs(a, b) == [("different", "account", "PC1\\bob", "PC1\\bob")]
    b = [known(1, "account", "PC1\\bob")]
    assert pairs(a, b) == [("name", "account", "PC1\\bob", "PC1\\bob")]


def test_identifiers_every_windows_has_and_other_kinds_link_nothing():
    a = [known(1, "group", "Builtin\\Users", "S-1-5-32-545"), known(2, "file", "x")]
    b = [known(1, "group", "Builtin\\Users", "S-1-5-32-545"), known(2, "program", "x")]
    assert pairs(a, b) == []


def test_private_addresses_are_weaker_than_public_ones():
    a = [known(1, "address", "192.168.1.5"), known(2, "address", "8.8.8.8")]
    assert [p[0] for p in pairs(a, a)] == ["address", "private_address"]


def test_an_earlier_name_is_compared_too():
    a = [known(1, "account", "new", names=["new", "old"])]
    assert pairs(a, [known(1, "account", "OLD")]) == [("name", "account", "new", "OLD")]


def case_with(client, title, rows):
    case = client.post("/api/cases", json={"title": title}).json()
    e = upload(client, case["id"], name=f"{title}.csv", synthetic=True,
               body=b"time,event,user,pc\n" + rows).json()
    parse(client, e, mapping=COLUMNS)
    analyse(client, case)
    return case


def compare(client, a, b):
    r = client.get("/api/compare", params={"a": a["id"], "b": b["id"]})
    assert r.status_code == 200, r.text
    return r.json()


def test_investigations_are_compared_from_their_events(client):
    a = case_with(client, "A", b"2026-01-05T09:00:00Z,logon,CORP\\bob,PC1\n"
                               b"2026-01-07T09:00:00Z,logon,CORP\\bob,PC1\n")
    b = case_with(client, "B", b"2026-01-06T09:00:00Z,logon,CORP\\bob,PC2\n"
                               b"2026-01-09T09:00:00Z,logon,CORP\\eve,PC2\n")
    found = compare(client, a, b)
    assert [(s["kind"], s["a"]["name"]) for s in found["shared"]] == [("account", "CORP\\bob")]
    assert found["shared"][0]["a"]["event_count"] == 2
    assert found["shared_total"] == 1
    assert (found["a"]["event_count"], found["b"]["event_count"]) == (2, 2)
    assert (found["overlap_start"], found["overlap_end"]) == (
        "2026-01-06T09:00:00Z", "2026-01-07T09:00:00Z",
    )
    assert found["same_files"] == [] and found["same_records"]["total"] == 0


def test_the_same_file_and_the_same_records_are_told_apart(client):
    cases = [client.post("/api/cases", json={"title": t}).json() for t in ("A", "B", "C")]
    for case in cases[:2]:
        parse(client, sample(client, case, "new-user-security.evtx"))
    found = compare(client, *cases[:2])
    assert [(f["a"], f["b"]) for f in found["same_files"]] == [("EV-001", "EV-001")]
    assert found["same_records"]["total"] == 0  # those of the same file say nothing more
    assert found["a"]["analysis"] == "none" and found["shared"] == []

    # The same log collected again: other bytes, same records
    body = (SAMPLES / "new-user-security.evtx").read_bytes() + b"\x00" * 4096
    e = upload(client, cases[2]["id"], name="again.evtx", body=body).json()
    parse(client, e)
    found = compare(client, cases[0], cases[2])
    assert found["same_files"] == []
    assert found["same_records"]["total"] == 4
    assert found["same_records"]["items"][0]["a"]["summary"]


def test_only_two_different_known_investigations(client, case):
    r = client.get("/api/compare", params={"a": case["id"], "b": case["id"]})
    assert r.json()["code"] == "same_case"
    r = client.get("/api/compare", params={"a": case["id"], "b": "x"})
    assert r.status_code == 404
