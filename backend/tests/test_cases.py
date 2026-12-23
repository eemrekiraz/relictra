def test_mutations_need_an_analyst_name_so_every_action_has_an_actor(anonymous):
    r = anonymous.post("/api/cases", json={"title": "x"})
    assert r.status_code == 409
    assert r.json()["code"] == "analyst_required"


def test_created_case_gets_a_number_and_is_open(client):
    r = client.post(
        "/api/cases",
        json={
            "title": "Unauthorized file access",
            "evidence_source": "Windows workstation",
            "operating_system": "Windows 11",
            "priority": "high",
            "timezone": "Europe/Istanbul",
        },
    )
    assert r.status_code == 201
    body = r.json()
    assert body["number"].startswith("RLX-") and body["number"].endswith("-0001")
    assert body["status"] == "open"
    assert body["created_by"] == "Test Analyst"
    assert body["timezone"] == "Europe/Istanbul"
    assert client.get(f"/api/cases/{body['id']}").json() == body


def test_case_numbers_increase(client):
    numbers = [client.post("/api/cases", json={"title": t}).json()["number"] for t in "abc"]
    assert [n[-4:] for n in numbers] == ["0001", "0002", "0003"]


def test_blank_title_and_unknown_timezone_are_rejected(client):
    assert client.post("/api/cases", json={"title": "   "}).status_code == 422
    r = client.post("/api/cases", json={"title": "x", "timezone": "Mars/Olympus"})
    assert r.status_code == 422
    # Path-like zone names must give a validation error, not a crash.
    r = client.post("/api/cases", json={"title": "x", "timezone": "../etc/passwd"})
    assert r.status_code == 422


def test_update_changes_only_the_given_fields(client, case):
    r = client.patch(f"/api/cases/{case['id']}", json={"priority": "critical"})
    assert r.status_code == 200
    assert r.json()["priority"] == "critical"
    assert r.json()["title"] == case["title"]


def test_null_for_a_required_field_is_rejected(client, case):
    assert client.patch(f"/api/cases/{case['id']}", json={"title": None}).status_code == 422
    assert client.patch(f"/api/cases/{case['id']}", json={"status": None}).status_code == 422


def test_list_filters_by_status_and_text(client, case):
    other = client.post("/api/cases", json={"title": "Phishing 100%"}).json()
    client.patch(f"/api/cases/{other['id']}", json={"status": "closed"})
    listed = client.get("/api/cases", params={"status": "open"}).json()
    assert [c["id"] for c in listed] == [case["id"]]
    listed = client.get("/api/cases", params={"q": "phish"}).json()
    assert [c["id"] for c in listed] == [other["id"]]
    # % is a literal character for the user, not a wildcard
    assert [c["id"] for c in client.get("/api/cases", params={"q": "%"}).json()] == [other["id"]]


def test_unknown_case_is_404(client):
    assert client.get("/api/cases/nope").status_code == 404
