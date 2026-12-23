"""Background work with progress. One process, two threads: enough for a local workstation."""

import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import select

from . import audit
from .db import Database
from .errors import AppError, not_found
from .models import Job, utcnow
from .storage import Cancelled

log = logging.getLogger(__name__)
ACTIVE = ("queued", "running")
CANCELLABLE = ("import_path", "parse", "correlate", "ask", "report")


class JobContext:
    def __init__(self):
        self.done = 0
        self._cancel = threading.Event()

    def progress(self, count: int) -> None:
        self.done += count

    def cancel(self) -> None:
        self._cancel.set()

    def cancelled(self) -> bool:
        return self._cancel.is_set()


class JobRunner:
    def __init__(self, db: Database):
        self.db = db
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="relictra-job")
        self._live: dict[str, JobContext] = {}

    def recover(self) -> None:
        """Jobs still marked active belong to a process that ended before they did."""
        with self.db.write() as s:
            for job in s.scalars(select(Job).where(Job.status.in_(ACTIVE))):
                job.status, job.finished_at = "interrupted", utcnow()
                job.error = "RELICTRA stopped before this finished. Start it again."
                audit.record(
                    s, job.created_by, "job.interrupted", case_id=job.case_id,
                    evidence_id=job.evidence_id, job_id=job.id, kind=job.kind,
                )

    def submit(self, job: Job, work: Callable[[JobContext], str | None]) -> Job:
        """`work` returns the id of the evidence it produced or examined."""
        job.status, job.bytes_done = "queued", 0
        with self.db.write() as s:
            s.add(job)
        self._live[job.id] = JobContext()
        self._pool.submit(self._run, job.id, work)
        return job

    def _run(self, job_id: str, work: Callable[[JobContext], str | None]) -> None:
        context = self._live[job_id]
        try:
            self._update(job_id, status="running")
            evidence_id = work(context)
            self._update(
                job_id, status="succeeded", evidence_id=evidence_id,
                bytes_done=context.done, finished_at=utcnow(),
            )
        except Cancelled:
            self._finish_failed(job_id, "cancelled", "Cancelled. Nothing was added.")
        except AppError as error:
            self._finish_failed(job_id, "failed", error.message)
        except Exception as error:
            log.exception("job %s failed", job_id)
            self._finish_failed(job_id, "failed", f"{type(error).__name__}: {error}")
        finally:
            self._live.pop(job_id, None)

    def _update(self, job_id: str, **values) -> None:
        with self.db.write() as s:
            job = s.get(Job, job_id)
            for key, value in values.items():
                setattr(job, key, value)

    def _finish_failed(self, job_id: str, status: str, message: str) -> None:
        with self.db.write() as s:
            job = s.get(Job, job_id)
            job.status, job.error, job.finished_at = status, message, utcnow()
            job.bytes_done = self._live[job_id].done
            audit.record(
                s, job.created_by, f"job.{status}", case_id=job.case_id,
                evidence_id=job.evidence_id, job_id=job_id, kind=job.kind, reason=message,
                params=job.params,
            )

    def get(self, job_id: str) -> Job:
        live = self._live.get(job_id)
        with self.db.read() as s:
            job = s.get(Job, job_id)
        if job is None:
            raise not_found("The job")
        if live and job.status in ACTIVE:
            job.bytes_done = live.done
        return job

    def cancel(self, job_id: str) -> Job:
        job = self.get(job_id)
        if job.kind not in CANCELLABLE or job.status not in ACTIVE:
            raise AppError(409, "not_cancellable", "This work can no longer be cancelled.")
        if live := self._live.get(job_id):
            live.cancel()
        return job

    def shutdown(self) -> None:
        for context in list(self._live.values()):
            context.cancel()
        self._pool.shutdown(wait=True)
