"""Marking events for the report, and making and reading reports."""

from typing import Annotated, Literal

from fastapi import APIRouter, Query
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import defer

from . import audit
from .api import Actor, Svc
from .errors import not_found
from .evidence import open_case
from .investigate import require_case
from .models import Event, EventMark, Job, Report, utcnow
from .query import current_events
from .schemas import JobOut, MarkIn, MarkOut, PlacedEvent, ReportIn, ReportOut

router = APIRouter(prefix="/api")
# A report holds text from evidence. Opened from here, it may load and run nothing.
PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; sandbox; frame-ancestors 'none'"


@router.get("/cases/{case_id}/marks", response_model=list[MarkOut])
def marks(case_id: str, svc: Svc):
    with svc.db.read() as s:
        require_case(s, case_id)
        rows = list(s.scalars(select(EventMark).where(EventMark.case_id == case_id)))
        events = {
            e.event_key: PlacedEvent.model_validate(e) for e in s.scalars(
                current_events().options(defer(Event.payload)).where(
                    Event.case_id == case_id, Event.event_key.in_([m.event_key for m in rows])
                )
            )
        }
    found = [
        MarkOut.model_validate(m).model_copy(update={"event": events.get(m.event_key)})
        for m in rows
    ]
    # In time order. Those without a place in time come last.
    return sorted(found, key=lambda m: (
        not (m.event and m.event.time_utc),
        m.event.time_utc if m.event and m.event.time_utc else m.marked_at, m.event_key,
    ))


@router.put("/cases/{case_id}/marks/{event_key}", response_model=MarkOut)
def mark(case_id: str, event_key: str, body: MarkIn, svc: Svc, who: Actor):
    with svc.db.write() as s:
        open_case(s, case_id, "mark events")
        event = s.scalar(
            current_events().where(Event.case_id == case_id, Event.event_key == event_key)
            .options(defer(Event.payload)).limit(1)
        )
        if event is None:
            raise not_found("The event")
        now = utcnow()
        row = s.merge(EventMark(
            case_id=case_id, event_key=event_key, summary=event.summary, note=body.note,
            marked_by=who, marked_at=now,
        ))
        audit.record(
            s, who, "event.marked", case_id=case_id, evidence_id=event.evidence_id, at=now,
            event_key=event_key, summary=event.summary[:500], note=body.note,
        )
        return MarkOut.model_validate(row).model_copy(
            update={"event": PlacedEvent.model_validate(event)}
        )


@router.delete("/cases/{case_id}/marks/{event_key}")
def unmark(case_id: str, event_key: str, svc: Svc, who: Actor):
    with svc.db.write() as s:
        open_case(s, case_id, "change marks")
        row = s.get(EventMark, (case_id, event_key))
        if row is None:
            raise not_found("The mark")
        audit.record(
            s, who, "event.unmarked", case_id=case_id, event_key=event_key,
            summary=row.summary[:500], note=row.note,
        )
        s.delete(row)
    return {"event_key": event_key}


@router.get("/reports", response_model=list[ReportOut])
def reports(svc: Svc, case_id: str | None = None):
    query = select(Report).order_by(Report.created_at.desc())
    if case_id:
        query = query.where(Report.case_id == case_id)
    with svc.db.read() as s:
        return list(s.scalars(query))


@router.post("/cases/{case_id}/reports", status_code=202, response_model=JobOut)
def make_report(case_id: str, body: ReportIn, svc: Svc, who: Actor):
    report, size = svc.reports.prepare(case_id, body, who)
    job = Job(
        id=report.id, kind="report", case_id=case_id, created_by=who, bytes_total=size,
        params={"report_id": report.id},
    )
    return svc.jobs.submit(
        job, lambda ctx: svc.reports.execute(report, ctx.progress, ctx.cancelled)
    )


@router.get("/reports/{report_id}/{kind}")
def report_file(
    report_id: str, kind: Literal["html", "pdf"], svc: Svc,
    download: Annotated[bool, Query()] = False,
):
    report, content = svc.reports.read(report_id, kind)
    headers = {
        "Content-Disposition":
            f'{"attachment" if download else "inline"}; filename="{report.number}.{kind}"',
        "Cache-Control": "no-store",
    }
    if kind == "html":
        headers["Content-Security-Policy"] = PAGE_CSP
    media = "text/html; charset=utf-8" if kind == "html" else "application/pdf"
    return Response(content, media_type=media, headers=headers)
