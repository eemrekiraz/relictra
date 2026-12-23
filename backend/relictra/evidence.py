"""Evidence ingestion and integrity verification."""

import logging
import os
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import __version__, audit
from .db import Database
from .errors import AppError, not_found
from .formats import detect
from .models import Case, Evidence, IntegrityCheck, new_id, utcnow
from .schemas import EvidenceOut, Provenance
from .storage import CHUNK, Cancelled, EvidenceStore, Incoming, hash_file

log = logging.getLogger(__name__)
TOOL = f"relictra {__version__}"


def open_case(session: Session, case_id: str, purpose: str = "add evidence") -> Case:
    case = session.get(Case, case_id)
    if case is None:
        raise not_found("The investigation")
    if case.status in ("closed", "archived"):
        raise AppError(
            409, "case_closed",
            f"{case.number} is {case.status}. Reopen it before you {purpose}.",
        )
    return case


def _parse(value: str | None) -> datetime | None:
    return None if value is None else datetime.fromisoformat(value).astimezone(UTC)


class EvidenceService:
    def __init__(self, db: Database, store: EvidenceStore):
        self.db, self.store = db, store

    def add(
        self,
        incoming: Incoming,
        *,
        case_id: str,
        actor: str,
        filename: str,
        provenance: Provenance,
        method: str,
        source_path: str | None = None,
        source_modified_at: datetime | None = None,
        progress: Callable[[int], None] = lambda n: None,
    ) -> Evidence:
        """Verify the received bytes, store them read-only, and record them."""
        sha256 = incoming.finish(progress)
        found = detect(filename, incoming.head, incoming.size)
        now = utcnow()
        with self.db.write() as s:
            open_case(s, case_id)  # it may have been closed while the bytes arrived
            count = s.scalar(
                select(func.count()).select_from(Evidence).where(Evidence.case_id == case_id)
            )
            first_copy = s.scalar(
                select(Evidence.id)
                .where(Evidence.case_id == case_id, Evidence.sha256 == sha256)
                .order_by(Evidence.ingested_at)
                .limit(1)
            )
            evidence = Evidence(
                id=new_id(),
                case_id=case_id,
                label=f"EV-{count + 1:03d}",
                synthetic=provenance.synthetic,
                original_filename=filename,
                size=incoming.size,
                sha256=sha256,
                duplicate_of=first_copy,
                format=found.format,
                format_confidence=found.confidence,
                format_note=found.note,
                source_description=provenance.source_description or None,
                source_timezone=provenance.source_timezone,
                acquired_at=_parse(provenance.acquired_at),
                acquired_at_original=provenance.acquired_at,
                acquired_by=provenance.acquired_by or None,
                acquisition_tool=provenance.acquisition_tool or None,
                expected_sha256=provenance.expected_sha256,
                notes=provenance.notes or None,
                source_path=source_path,
                source_modified_at=source_modified_at,
                ingest_method=method,
                ingest_tool=TOOL,
                ingested_by=actor,
                ingested_at=now,
                integrity_status="verified",
                last_verified_at=now,
            )
            s.add(evidence)
            s.flush()
            s.add(
                IntegrityCheck(
                    evidence_id=evidence.id, kind="ingest", result="match",
                    expected_sha256=sha256, actual_sha256=sha256, actual_size=incoming.size,
                    tool=TOOL, performed_by=actor, performed_at=now,
                )
            )
            audit.record(
                s, actor, "evidence.ingested", case_id=case_id, evidence_id=evidence.id, at=now,
                label=evidence.label, filename=filename, sha256=sha256, size=incoming.size,
                method=method, synthetic=evidence.synthetic,
                acquisition_hash_match=evidence.acquisition_hash_match,
            )
            manifest = EvidenceOut.model_validate(evidence).model_dump(
                mode="json", exclude={
                    "integrity_status", "last_verified_at", "parsing_status", "event_count"
                }
            )
            try:
                self.store.commit(incoming, case_id, evidence.id, manifest)
                s.commit()
            except BaseException:
                self.store.rollback(case_id, evidence.id)
                raise
        return evidence

    def record_failure(self, case_id: str, actor: str, filename: str, reason: str) -> None:
        with self.db.write() as s:
            audit.record(
                s, actor, "evidence.ingest_failed", case_id=case_id,
                filename=filename, reason=reason,
            )

    # Import from a path on this computer

    def check_source(self, raw: str) -> Path:
        path = Path(raw.strip().strip('"'))  # Windows "Copy as path" adds quotes
        if not path.is_absolute():
            raise AppError(400, "bad_path", "Give the full path, starting with the drive.")
        try:
            path = path.resolve(strict=True)
        except OSError as error:
            raise AppError(400, "bad_path", f"No file can be opened at {path}.") from error
        if not path.is_file():
            raise AppError(400, "bad_path", "This is not a file. Choose one file, not a folder.")
        if path.is_relative_to(self.store.root.parent.resolve()):
            raise AppError(400, "bad_path", "This file is inside RELICTRA's own data folder.")
        self.store.require_space(path.stat().st_size)
        return path

    def import_path(
        self,
        path: Path,
        *,
        case_id: str,
        actor: str,
        provenance: Provenance,
        progress: Callable[[int], None],
        cancelled: Callable[[], bool],
    ) -> Evidence:
        incoming = self.store.receive()
        try:
            with path.open("rb") as source:  # the source is only ever opened for reading
                before = os.fstat(source.fileno())
                while chunk := source.read(CHUNK):
                    if cancelled():
                        raise Cancelled
                    incoming.write(chunk)
                    progress(len(chunk))
                after = os.fstat(source.fileno())
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise AppError(
                    409, "source_changed",
                    "The source file changed while it was being copied. Nothing was added.",
                )
            return self.add(
                incoming, case_id=case_id, actor=actor, filename=path.name,
                provenance=provenance, method="path", source_path=str(path),
                source_modified_at=datetime.fromtimestamp(before.st_mtime, UTC),
                progress=progress,
            )
        finally:
            incoming.abort()

    # Verification

    def verify(
        self,
        evidence_id: str,
        actor: str,
        progress: Callable[[int], None],
        kind: str = "manual",
    ) -> str:
        with self.db.read() as s:
            evidence = s.get(Evidence, evidence_id)
        path = self.store.original(evidence.case_id, evidence.id)
        actual = error = None
        try:
            actual = hash_file(path, progress)
            result = "match" if actual.sha256 == evidence.sha256 else "mismatch"
        except FileNotFoundError:
            result, error = "missing", "The stored original is no longer on disk."
        except OSError as failure:
            result, error = "error", f"The stored original could not be read: {failure.strerror}"
        now = utcnow()
        with self.db.write() as s:
            current = s.get(Evidence, evidence_id)
            current.integrity_status = "verified" if result == "match" else result
            current.last_verified_at = now
            s.add(
                IntegrityCheck(
                    evidence_id=evidence_id, kind=kind, result=result,
                    expected_sha256=evidence.sha256,
                    actual_sha256=actual and actual.sha256, actual_size=actual and actual.size,
                    error=error, tool=TOOL, performed_by=actor, performed_at=now,
                )
            )
            audit.record(
                s, actor, "evidence.verified", case_id=evidence.case_id, evidence_id=evidence_id,
                at=now, label=evidence.label, kind=kind, result=result,
                expected_sha256=evidence.sha256, actual_sha256=actual and actual.sha256,
            )
        return result
