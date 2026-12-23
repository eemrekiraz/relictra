import threading

import pytest
from conftest import upload
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from relictra.main import create_app


def test_foreign_origin_cannot_write(client):
    r = client.post("/api/cases", json={"title": "x"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_same_origin_can_write(client):
    r = client.post("/api/cases", json={"title": "x"}, headers={"Origin": "http://testserver"})
    assert r.status_code == 201


def test_unknown_host_header_is_refused(client):
    # Stops DNS rebinding: a web page cannot point its own name at this local server.
    assert client.get("/api/health", headers={"Host": "evil.example"}).status_code == 400


def test_data_survives_a_restart(settings):
    with TestClient(create_app(settings)) as c:
        c.put("/api/settings", json={"analyst_name": "A"})
        case = c.post("/api/cases", json={"title": "kept"}).json()
        upload(c, case["id"])
    with TestClient(create_app(settings)) as c:
        assert c.get("/api/cases").json()[0]["title"] == "kept"
        assert c.get("/api/audit/verify").json()["valid"] is True


def test_work_interrupted_by_a_crash_is_reported_and_cleaned_up(settings):
    with TestClient(create_app(settings)) as c:
        c.put("/api/settings", json={"analyst_name": "A"})
        case = c.post("/api/cases", json={"title": "x"}).json()
    leftover = settings.data_dir / "incoming" / "half.part"
    leftover.write_bytes(b"half")
    engine = create_engine(settings.resolved_database_url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO jobs (id, kind, status, case_id, bytes_total, bytes_done, params,"
                " created_by, created_at) VALUES ('j1','import_path','running',:c,10,5,'{}','A',"
                "'2026-01-01 00:00:00.000000')"
            ),
            {"c": case["id"]},
        )
    engine.dispose()
    with TestClient(create_app(settings)) as c:
        assert c.get("/api/jobs/j1").json()["status"] == "interrupted"
        assert c.get("/api/audit").json()["items"][0]["action"] == "job.interrupted"
    assert not leftover.exists()


def test_parallel_uploads_get_unique_labels_and_a_valid_chain(client, case):
    results = []

    def work(i):
        results.append(upload(client, case["id"], name=f"{i}.csv", body=b"a,b\n%d,1\n" % i))

    threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert {r.status_code for r in results} == {201}
    assert len({r.json()["label"] for r in results}) == 8
    assert client.get("/api/audit/verify").json()["valid"] is True


def test_dashboard_counts_come_from_the_database(client, case):
    empty = client.get("/api/dashboard").json()
    assert (empty["cases_by_status"], empty["evidence_count"]) == ({"open": 1}, 0)
    e = upload(client, case["id"]).json()
    full = client.get("/api/dashboard").json()
    assert (full["evidence_count"], full["evidence_bytes"]) == (1, e["size"])
    assert full["integrity"] == {"verified": 1}


def test_system_reports_tools_without_inventing_them(client):
    s = client.get("/api/system").json()
    assert all(t["available"] in (True, False) for t in s["tools"])
    assert [t["id"] for t in s["tools"]] == ["ollama", "browser"]
    engines = {f["id"]: f["engine"] for f in s["formats"]}
    assert "Sleuth Kit" in engines["ewf"] and "libewf" in engines["ewf"]
    assert all(engines.values())


def test_unknown_api_path_is_json_404(client):
    r = client.get("/api/nope")
    assert r.status_code == 404
    assert r.headers["content-type"].startswith("application/json")


def test_models_and_migrations_describe_the_same_schema(settings):
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext

    from relictra.models import Base

    with TestClient(create_app(settings)):
        pass
    engine = create_engine(settings.resolved_database_url)
    with engine.connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []
    engine.dispose()


def test_api_description_builds(client):
    paths = client.get("/api/openapi.json").json()["paths"]
    assert "/api/cases/{case_id}/evidence" in paths


def test_interface_files_are_served_without_leaving_their_folder(settings, tmp_path):
    settings.frontend_dist = tmp_path / "dist"
    settings.frontend_dist.mkdir()
    (settings.frontend_dist / "index.html").write_text("<title>RELICTRA</title>")
    (tmp_path / "secret.txt").write_text("secret")
    with TestClient(create_app(settings)) as c:
        assert "RELICTRA" in c.get("/investigations/abc").text
        assert "secret" not in c.get("/%2e%2e/secret.txt").text


@pytest.mark.parametrize("revision", ["0001", "0002", "0003", "0004", "0005", "0006"])
def test_an_earlier_database_is_upgraded_without_losing_records(settings, revision):
    from alembic import command
    from alembic.config import Config

    if settings.database_url is None:
        settings.data_dir.mkdir(parents=True)
    engine = create_engine(settings.resolved_database_url)
    config = Config()
    config.set_main_option("script_location", "relictra:migrations")
    with engine.begin() as conn:
        config.attributes["connection"] = conn
        command.upgrade(config, revision)
        conn.execute(text("INSERT INTO app_settings VALUES ('analyst_name', 'Earlier Analyst')"))
        conn.execute(text(
            "INSERT INTO cases (id, number, title, description, investigation_type, "
            "evidence_source, operating_system, priority, status, timezone, created_by, "
            "created_at, updated_at) VALUES ('c1', 'RLX-2025-0001', 'before', '', '', '', '', "
            "'low', 'open', 'UTC', 'Earlier Analyst', '2025-01-01 00:00:00', "
            "'2025-01-01 00:00:00')"
        ))
    engine.dispose()
    with TestClient(create_app(settings)) as c:
        assert c.get("/api/settings").json()["analyst_name"] == "Earlier Analyst"
        assert c.post("/api/cases", json={"title": "after"}).status_code == 201
        assert {x["title"] for x in c.get("/api/cases").json()} == {"before", "after"}
        assert c.get("/api/cases/c1/analysis").json()["current"] is None
    if settings.database_url is None:
        copy = create_engine(f"sqlite:///{settings.data_dir / 'relictra-before-0007.db'}")
        with copy.connect() as conn:
            assert conn.execute(text("SELECT value FROM app_settings")).scalar() == (
                "Earlier Analyst"
            )
            assert conn.execute(text("SELECT version_num FROM alembic_version")).scalar() == (
                revision
            )
        copy.dispose()
