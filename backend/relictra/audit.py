"""Tamper-evident audit log.

Each entry stores the SHA-256 of its own content plus the previous entry's hash. Changing or
removing an entry breaks every hash after it. Limits: someone who can rewrite the whole
database can also rebuild the whole chain, and cutting entries off the end leaves a shorter
valid chain. Noting the head hash somewhere outside this computer covers both cases.
"""

import getpass
import hashlib
import json
import socket
from datetime import UTC, datetime
from functools import cache

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import __version__
from .models import AuditEntry, utcnow

GENESIS = "0" * 64


@cache
def os_account() -> str:
    try:
        user = getpass.getuser()
    except (OSError, KeyError, ImportError):
        user = "unknown"
    return f"{user}@{socket.gethostname()}"[:200]


def compute_hash(e: AuditEntry) -> str:
    content = {
        "seq": e.seq,
        "at": e.at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "actor": e.actor,
        "os_account": e.os_account,
        "action": e.action,
        "case_id": e.case_id,
        "evidence_id": e.evidence_id,
        "details": e.details,
        "app_version": e.app_version,
        "prev_hash": e.prev_hash,
    }
    encoded = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode()).hexdigest()


def record(
    session: Session,
    actor: str,
    action: str,
    *,
    case_id: str | None = None,
    evidence_id: str | None = None,
    at: datetime | None = None,
    **details,
) -> AuditEntry:
    """Append an entry. Call only inside Database.write(), which allows one writer at a time."""
    last = session.scalar(select(AuditEntry).order_by(AuditEntry.seq.desc()).limit(1))
    entry = AuditEntry(
        seq=last.seq + 1 if last else 1,
        at=at or utcnow(),
        actor=actor,
        os_account=os_account(),
        action=action,
        case_id=case_id,
        evidence_id=evidence_id,
        details=details,
        app_version=__version__,
        prev_hash=last.entry_hash if last else GENESIS,
    )
    entry.entry_hash = compute_hash(entry)
    session.add(entry)
    session.flush()
    return entry


def verify_chain(session: Session) -> dict:
    previous, count = GENESIS, 0
    for entry in session.scalars(
        select(AuditEntry).order_by(AuditEntry.seq).execution_options(yield_per=500)
    ):
        count += 1
        if (
            entry.seq != count
            or entry.prev_hash != previous
            or entry.entry_hash != compute_hash(entry)
        ):
            return {"valid": False, "entries": count, "head": None, "first_bad_seq": entry.seq}
        previous = entry.entry_hash
    return {
        "valid": True,
        "entries": count,
        "head": previous if count else None,
        "first_bad_seq": None,
    }
