"""Shared fixtures.

Every file built here is SYNTHETIC: bytes made up for the tests, never data from a real
investigation. Set RELICTRA_TEST_DATABASE_URL to run the same suite against PostgreSQL.
"""

import json
import os
import time
from urllib.parse import quote

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

from relictra.config import Settings
from relictra.main import create_app

PG_URL = os.environ.get("RELICTRA_TEST_DATABASE_URL")

SYNTHETIC_EVTX = b"ElfFile\x00" + b"SYNTHETIC RELICTRA TEST DATA" + b"\x00" * 4096
SYNTHETIC_CSV = b"time,event,user\n2026-01-05T09:12:00Z,login,synthetic-user\n"


def reset_postgres():
    engine = create_engine(PG_URL)
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))
    engine.dispose()


@pytest.fixture
def settings(tmp_path):
    if PG_URL:
        reset_postgres()
    return Settings(
        data_dir=tmp_path / "data",
        database_url=PG_URL,
        frontend_dist=tmp_path / "no-frontend",
        allowed_hosts=["testserver"],
        _env_file=None,
    )


@pytest.fixture
def anonymous(settings):
    """A client on a fresh install, before an analyst name is set."""
    with TestClient(create_app(settings)) as client:
        yield client


@pytest.fixture
def client(anonymous):
    r = anonymous.put("/api/settings", json={"analyst_name": "Test Analyst"})
    assert r.status_code == 200, r.text
    return anonymous


@pytest.fixture
def case(client):
    r = client.post("/api/cases", json={"title": "Synthetic case"})
    assert r.status_code == 201, r.text
    return r.json()


def upload(client, case_id, name="Security.evtx", body=SYNTHETIC_EVTX, **metadata):
    metadata = {"filename": name, **metadata}
    return client.post(
        f"/api/cases/{case_id}/evidence",
        content=body,
        headers={
            "Content-Type": "application/octet-stream",
            "X-Evidence-Metadata": quote(json.dumps(metadata)),
        },
    )


def wait_job(client, job, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = client.get(f"/api/jobs/{job['id']}").json()
        if job["status"] not in ("queued", "running"):
            return job
        time.sleep(0.02)
    raise AssertionError(f"job did not finish: {job}")


def verify(client, evidence_id):
    r = client.post(f"/api/evidence/{evidence_id}/verify")
    assert r.status_code == 202, r.text
    return wait_job(client, r.json())


def stored_file(settings, evidence):
    return settings.data_dir / "evidence" / evidence["case_id"] / evidence["id"] / "original.bin"


def tamper(path, data):
    path.chmod(0o600)
    path.write_bytes(data)
