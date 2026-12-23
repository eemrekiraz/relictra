import json
import platform
from datetime import UTC, datetime
from typing import Annotated, Literal
from urllib.parse import unquote

from anyio import to_thread
from fastapi import APIRouter, Depends, Query, Request
from pydantic import ValidationError
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, defer
from starlette.requests import ClientDisconnect

from . import __version__, audit, tools
from .analysis import AnalysisService
from .config import Settings
from .db import Database
from .errors import AppError, not_found
from .evidence import EvidenceService, open_case
from .extraction import ExtractionService
from .formats import CATALOGUE
from .inquiry import InquiryService
from .jobs import JobRunner
from .models import (
    AppSetting,
    AuditEntry,
    Case,
    Event,
    Evidence,
    IntegrityCheck,
    Job,
    ParseIssueRow,
    ParserRun,
    SourceFileRow,
    utcnow,
)
from .ollama import Ollama
from .parsers import ENCODINGS, PARSERS
from .query import contains
from .report import ReportService
from .schemas import (
    AuditPage,
    CaseIn,
    CaseOut,
    CasePatch,
    CaseStatus,
    CheckOut,
    EventDetail,
    EventPage,
    EvidenceOut,
    EvidencePage,
    IssueOut,
    JobOut,
    ParseIn,
    PathImport,
    RunOut,
    SettingsIn,
    SourceFileOut,
    UploadMetadata,
)
from .storage import CHUNK, EvidenceStore

PREVIEW_BYTES = 256


class Services:
    def __init__(self, settings: Settings):
        self.settings = settings
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        self.db = Database(settings.resolved_database_url)
        self.store = EvidenceStore(settings.data_dir)
        self.evidence = EvidenceService(self.db, self.store)
        self.extraction = ExtractionService(self.db, self.evidence)
        self.analysis = AnalysisService(self.db)
        self.ollama = Ollama(settings.ollama_url)
        self.inquiries = InquiryService(
            self.db, self.analysis, self.ollama, settings.ai_context
        )
        self.reports = ReportService(
            self.db, self.analysis, self.evidence, settings.data_dir / "reports",
            settings.pdf_browser,
        )
        self.jobs = JobRunner(self.db)

    def start(self) -> None:
        self.db.migrate()
        self.store.clear_incoming()
        self.extraction.recover()
        self.analysis.recover()
        self.inquiries.recover()
        self.reports.recover()
        self.jobs.recover()

    def stop(self) -> None:
        self.jobs.shutdown()
        self.db.dispose()


def services(request: Request) -> Services:
    return request.app.state.services


Svc = Annotated[Services, Depends(services)]


def _analyst(session: Session) -> str | None:
    row = session.get(AppSetting, "analyst_name")
    return row.value if row else None


def actor(svc: Svc) -> str:
    with svc.db.read() as s:
        name = _analyst(s)
    if not name:
        raise AppError(
            409, "analyst_required",
            "Set the analyst name first. Every action is recorded under a name.",
        )
    return name


Actor = Annotated[str, Depends(actor)]
router = APIRouter(prefix="/api")


def case_out(session: Session, case: Case) -> CaseOut:
    count = session.scalar(
        select(func.count()).select_from(Evidence).where(Evidence.case_id == case.id)
    )
    return CaseOut.model_validate(case).model_copy(update={"evidence_count": count})


def get_evidence_or_404(session: Session, evidence_id: str) -> Evidence:
    evidence = session.get(Evidence, evidence_id)
    if evidence is None:
        raise not_found("The evidence")
    return evidence


# Application


@router.get("/health")
def health():
    return {"status": "ok", "version": __version__}


@router.get("/settings")
def get_settings(svc: Svc):
    with svc.db.read() as s:
        return {"analyst_name": _analyst(s)}


@router.put("/settings")
def put_settings(body: SettingsIn, svc: Svc):
    with svc.db.write() as s:
        row = s.get(AppSetting, "analyst_name")
        previous = row.value if row else None
        if previous != body.analyst_name:
            s.merge(AppSetting(key="analyst_name", value=body.analyst_name))
            audit.record(
                s, previous or body.analyst_name, "settings.analyst_changed",
                **{"from": previous, "to": body.analyst_name},
            )
    return {"analyst_name": body.analyst_name}


@router.get("/system")
def system(svc: Svc):
    return {
        "version": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "database": svc.db.engine.dialect.name,
        "data_dir": str(svc.settings.data_dir),
        "tools": tools.inspect(svc.ollama, svc.settings.pdf_browser),
        "formats": [
            {
                "id": f.id, "label": f.label, "parsing": f.parsing,
                "engine": PARSERS[f.id].engine if f.id in PARSERS else "",
            }
            for f in CATALOGUE.values()
        ],
    }


@router.get("/dashboard")
def dashboard(svc: Svc):
    with svc.db.read() as s:
        def counts(column):
            return {k: n for k, n in s.execute(select(column, func.count()).group_by(column))}

        total, size = s.execute(
            select(func.count(), func.coalesce(func.sum(Evidence.size), 0)).select_from(Evidence)
        ).one()
        return {
            "cases_by_status": counts(Case.status),
            "evidence_count": total,
            "evidence_bytes": int(size),
            "integrity": counts(Evidence.integrity_status),
            "acquisition_hash_mismatches": s.scalar(
                select(func.count()).select_from(Evidence)
                .where(Evidence.expected_sha256 != Evidence.sha256)
            ),
        }


# Investigations


@router.post("/cases", status_code=201, response_model=CaseOut)
def create_case(body: CaseIn, svc: Svc, who: Actor):
    with svc.db.write() as s:
        prefix = f"RLX-{datetime.now(UTC).year}-"
        numbers = s.scalars(select(Case.number).where(Case.number.startswith(prefix)))
        latest = max((int(n.removeprefix(prefix)) for n in numbers), default=0)
        case = Case(
            **body.model_dump(), number=f"{prefix}{latest + 1:04d}", status="open", created_by=who
        )
        s.add(case)
        s.flush()
        audit.record(
            s, who, "case.created", case_id=case.id, number=case.number, **body.model_dump()
        )
        return case_out(s, case)


@router.get("/cases", response_model=list[CaseOut])
def list_cases(svc: Svc, status: CaseStatus | None = None, q: str = ""):
    counts = (
        select(Evidence.case_id, func.count().label("n")).group_by(Evidence.case_id).subquery()
    )
    query = (
        select(Case, func.coalesce(counts.c.n, 0))
        .outerjoin(counts, counts.c.case_id == Case.id)
        .order_by(Case.updated_at.desc(), Case.number.desc())
    )
    if status:
        query = query.where(Case.status == status)
    if q.strip():
        query = query.where(or_(contains(Case.title, q.strip()), contains(Case.number, q.strip())))
    with svc.db.read() as s:
        return [
            CaseOut.model_validate(case).model_copy(update={"evidence_count": n})
            for case, n in s.execute(query)
        ]


@router.get("/cases/{case_id}", response_model=CaseOut)
def get_case(case_id: str, svc: Svc):
    with svc.db.read() as s:
        case = s.get(Case, case_id)
        if case is None:
            raise not_found("The investigation")
        return case_out(s, case)


@router.patch("/cases/{case_id}", response_model=CaseOut)
def update_case(case_id: str, body: CasePatch, svc: Svc, who: Actor):
    with svc.db.write() as s:
        case = s.get(Case, case_id)
        if case is None:
            raise not_found("The investigation")
        changes = {}
        for field, value in body.model_dump(exclude_unset=True).items():
            old = getattr(case, field)
            if old != value:
                changes[field] = {"from": old, "to": value}
                setattr(case, field, value)
        if changes:
            case.updated_at = utcnow()
            audit.record(s, who, "case.updated", case_id=case.id, changes=changes)
        s.flush()
        return case_out(s, case)


# Evidence


def parse_metadata(request: Request) -> UploadMetadata:
    raw = request.headers.get("X-Evidence-Metadata")
    if raw is None:
        raise AppError(422, "invalid", "The X-Evidence-Metadata header is missing.")
    try:
        return UploadMetadata.model_validate(json.loads(unquote(raw)))
    except ValidationError as error:
        raise AppError(422, "invalid", describe(error.errors())) from error
    except ValueError as error:
        raise AppError(422, "invalid", "The evidence metadata is not valid JSON.") from error


def describe(errors) -> str:
    parts = []
    for e in errors:
        field = ".".join(str(p) for p in e["loc"] if p not in ("body", "query", "path"))
        message = e["msg"].removeprefix("Value error, ")
        parts.append(f"{field}: {message}" if field else message)
    return "; ".join(parts)


@router.post("/cases/{case_id}/evidence", status_code=201, response_model=EvidenceOut)
async def upload_evidence(case_id: str, request: Request, svc: Svc, who: Actor):
    """The raw file is the request body; its description is in X-Evidence-Metadata.

    The custom header makes browsers ask permission before a foreign page can send this, and a
    raw body avoids the extra temporary copy a multipart form would make.
    """
    meta = parse_metadata(request)

    def check():
        with svc.db.read() as s:
            open_case(s, case_id)
        svc.store.require_space(meta.declared_size or 0)
        return svc.store.receive()

    incoming = await to_thread.run_sync(check)
    try:
        buffer = bytearray()
        async for chunk in request.stream():
            buffer += chunk
            if len(buffer) >= CHUNK:
                await to_thread.run_sync(incoming.write, bytes(buffer))
                buffer.clear()
        await to_thread.run_sync(incoming.write, bytes(buffer))
        if meta.declared_size is not None and meta.declared_size != incoming.size:
            raise AppError(
                400, "incomplete_upload",
                f"Expected {meta.declared_size:,} bytes but received {incoming.size:,}. "
                "Nothing was added.",
            )
        modified = meta.source_modified_at
        return await to_thread.run_sync(
            lambda: svc.evidence.add(
                incoming, case_id=case_id, actor=who, filename=meta.filename, provenance=meta,
                method="upload",
                source_modified_at=datetime.fromisoformat(modified) if modified else None,
            )
        )
    except (ClientDisconnect, AppError, OSError) as error:
        disconnected = isinstance(error, ClientDisconnect)
        reason = "The upload was interrupted." if disconnected else str(error)
        await to_thread.run_sync(
            svc.evidence.record_failure, case_id, who, meta.filename, reason
        )
        if disconnected:  # nobody is left to answer, but the log should stay readable
            raise AppError(400, "incomplete_upload", reason) from error
        if isinstance(error, OSError):
            raise AppError(
                500, "write_failed", f"The evidence could not be saved: {error}"
            ) from error
        raise
    finally:
        incoming.abort()


@router.post("/cases/{case_id}/evidence/import-path", status_code=202, response_model=JobOut)
def import_path(case_id: str, body: PathImport, svc: Svc, who: Actor):
    with svc.db.read() as s:
        open_case(s, case_id)
    path = svc.evidence.check_source(body.path)
    job = Job(
        kind="import_path", case_id=case_id, created_by=who, params={"path": str(path)},
        bytes_total=path.stat().st_size * 2,  # copied once, then read back once
    )
    return svc.jobs.submit(
        job,
        lambda ctx: svc.evidence.import_path(
            path, case_id=case_id, actor=who, provenance=body,
            progress=ctx.progress, cancelled=ctx.cancelled,
        ).id,
    )


@router.get("/cases/{case_id}/evidence", response_model=list[EvidenceOut])
def case_evidence(case_id: str, svc: Svc):
    with svc.db.read() as s:
        if s.get(Case, case_id) is None:
            raise not_found("The investigation")
        return list(
            s.scalars(
                select(Evidence).where(Evidence.case_id == case_id).order_by(Evidence.ingested_at)
            )
        )


@router.get("/evidence", response_model=EvidencePage)
def library(
    svc: Svc,
    q: str = "",
    format: str | None = None,
    integrity: str | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    query = select(Evidence)
    if text := q.strip():
        query = query.where(
            or_(
                contains(Evidence.original_filename, text),
                contains(Evidence.label, text),
                Evidence.sha256.startswith(text.lower(), autoescape=True),
            )
        )
    if format:
        query = query.where(Evidence.format == format)
    if integrity:
        query = query.where(Evidence.integrity_status == integrity)
    with svc.db.read() as s:
        return EvidencePage(
            total=s.scalar(select(func.count()).select_from(query.subquery())),
            items=list(
                s.scalars(
                    query.order_by(Evidence.ingested_at.desc(), Evidence.id)
                    .limit(limit).offset(offset)
                )
            ),
        )


@router.get("/evidence/{evidence_id}", response_model=EvidenceOut)
def get_evidence(evidence_id: str, svc: Svc):
    with svc.db.read() as s:
        return get_evidence_or_404(s, evidence_id)


@router.get("/evidence/{evidence_id}/checks", response_model=list[CheckOut])
def evidence_checks(evidence_id: str, svc: Svc):
    with svc.db.read() as s:
        get_evidence_or_404(s, evidence_id)
        return list(
            s.scalars(
                select(IntegrityCheck)
                .where(IntegrityCheck.evidence_id == evidence_id)
                .order_by(IntegrityCheck.performed_at.desc())
            )
        )


@router.get("/evidence/{evidence_id}/preview")
def evidence_preview(evidence_id: str, svc: Svc):
    with svc.db.read() as s:
        evidence = get_evidence_or_404(s, evidence_id)
    try:
        with svc.store.original(evidence.case_id, evidence.id).open("rb") as f:
            return {"hex": f.read(PREVIEW_BYTES).hex()}
    except OSError as error:
        raise AppError(409, "unreadable", "The stored original cannot be read.") from error


@router.post("/evidence/{evidence_id}/verify", status_code=202, response_model=JobOut)
def verify_evidence(evidence_id: str, svc: Svc, who: Actor):
    with svc.db.read() as s:
        evidence = get_evidence_or_404(s, evidence_id)

    def work(ctx):
        svc.evidence.verify(evidence_id, who, ctx.progress)
        return evidence_id

    job = Job(
        kind="verify", case_id=evidence.case_id, evidence_id=evidence_id, created_by=who,
        params={"label": evidence.label}, bytes_total=evidence.size,
    )
    return svc.jobs.submit(job, work)


# Event extraction


@router.get("/evidence/{evidence_id}/fields")
def evidence_fields(
    evidence_id: str,
    svc: Svc,
    read_as: Literal["csv", "json", "jsonl"] | None = None,
    encoding: Literal[ENCODINGS] = "auto",
):
    with svc.db.read() as s:
        evidence = get_evidence_or_404(s, evidence_id)
    return svc.extraction.fields(evidence, read_as, encoding)


@router.post("/evidence/{evidence_id}/parse", status_code=202, response_model=JobOut)
def parse_evidence(evidence_id: str, body: ParseIn, svc: Svc, who: Actor):
    run = svc.extraction.prepare(
        evidence_id, body.mapping and body.mapping.model_dump(), who, body.files
    )
    with svc.db.read() as s:
        evidence = get_evidence_or_404(s, evidence_id)
    job = Job(
        kind="parse", case_id=evidence.case_id, evidence_id=evidence_id, created_by=who,
        params={"label": evidence.label, "run_id": run.id},
        bytes_total=evidence.size + sum(p["size"] for p in run.config.get("segments", ())),
    )
    return svc.jobs.submit(
        job, lambda ctx: svc.extraction.execute(run, ctx.progress, ctx.cancelled)
    )


@router.get("/evidence/{evidence_id}/runs", response_model=list[RunOut])
def evidence_runs(evidence_id: str, svc: Svc):
    with svc.db.read() as s:
        get_evidence_or_404(s, evidence_id)
        return list(
            s.scalars(
                select(ParserRun)
                .where(ParserRun.evidence_id == evidence_id)
                .order_by(ParserRun.started_at.desc())
            )
        )


@router.get("/runs/{run_id}/issues", response_model=list[IssueOut])
def run_issues(run_id: str, svc: Svc):
    with svc.db.read() as s:
        if s.get(ParserRun, run_id) is None:
            raise not_found("The run")
        return list(
            s.scalars(
                select(ParseIssueRow)
                .where(ParseIssueRow.run_id == run_id).order_by(ParseIssueRow.seq)
            )
        )


@router.get("/runs/{run_id}/files", response_model=list[SourceFileOut])
def run_files(run_id: str, svc: Svc):
    with svc.db.read() as s:
        if s.get(ParserRun, run_id) is None:
            raise not_found("The run")
        return list(
            s.scalars(
                select(SourceFileRow)
                .where(SourceFileRow.run_id == run_id).order_by(SourceFileRow.seq)
            )
        )


def current_events(evidence_id: str):
    run = select(ParserRun.id).where(
        ParserRun.evidence_id == evidence_id, ParserRun.is_current.is_(True)
    )
    return select(Event).where(Event.run_id == run.scalar_subquery())


def with_file(session: Session, event: Event) -> EventDetail:
    detail = EventDetail.model_validate(event)
    if event.file_seq is not None:
        file = session.get(SourceFileRow, (event.run_id, event.file_seq))
        detail.file = SourceFileOut.model_validate(file)
    return detail


@router.get("/evidence/{evidence_id}/events", response_model=EventPage)
def evidence_events(
    evidence_id: str,
    svc: Svc,
    q: str = "",
    event_type: str | None = None,
    time: Literal["any", "known", "missing"] = "any",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    everything = current_events(evidence_id)
    query = everything
    if text := q.strip():
        columns = (Event.summary, Event.user_name, Event.event_code, Event.provider)
        query = query.where(or_(*(contains(c, text) for c in columns)))
    if event_type:
        query = query.where(Event.event_type == event_type)
    if time != "any":
        missing = Event.time_utc.is_(None)
        query = query.where(missing if time == "missing" else ~missing)
    with svc.db.read() as s:
        get_evidence_or_404(s, evidence_id)
        source = everything.with_only_columns(Event.event_type)
        return EventPage(
            total=s.scalar(query.with_only_columns(func.count())),
            types={
                name: n for name, n in s.execute(
                    source.add_columns(func.count()).group_by(Event.event_type)
                )
            },
            items=list(
                s.scalars(
                    query.options(defer(Event.payload)).order_by(Event.seq)
                    .limit(limit).offset(offset)
                )
            ),
        )


@router.get("/evidence/{evidence_id}/events/{seq}", response_model=EventDetail)
def evidence_event(evidence_id: str, seq: int, svc: Svc):
    with svc.db.read() as s:
        event = s.scalar(current_events(evidence_id).where(Event.seq == seq))
        if event is None:
            raise not_found("The event")
        return with_file(s, event)


# Jobs


@router.get("/jobs/{job_id}", response_model=JobOut)
def get_job(job_id: str, svc: Svc):
    return svc.jobs.get(job_id)


@router.post("/jobs/{job_id}/cancel", status_code=202, response_model=JobOut)
def cancel_job(job_id: str, svc: Svc, who: Actor):
    return svc.jobs.cancel(job_id)


# Audit log


@router.get("/audit", response_model=AuditPage)
def list_audit(
    svc: Svc,
    case_id: str | None = None,
    evidence_id: str | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    query = select(AuditEntry)
    if case_id:
        query = query.where(AuditEntry.case_id == case_id)
    if evidence_id:
        query = query.where(AuditEntry.evidence_id == evidence_id)
    with svc.db.read() as s:
        return AuditPage(
            total=s.scalar(select(func.count()).select_from(query.subquery())),
            items=list(
                s.scalars(query.order_by(AuditEntry.seq.desc()).limit(limit).offset(offset))
            ),
        )


@router.get("/audit/verify")
def verify_audit(svc: Svc):
    with svc.db.read() as s:
        return audit.verify_chain(s)
