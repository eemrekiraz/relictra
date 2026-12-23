"""Questions to a local model, and what the evidence cannot show."""

from fastapi import APIRouter
from sqlalchemy import select
from sqlalchemy.orm import defer

from .api import Actor, Svc
from .errors import not_found
from .gaps import find_gaps
from .investigate import require_case
from .models import ClaimEvidence, ClaimRow, Event, Inquiry, InquiryEvent, Job
from .query import current_events, evidence_refs
from .schemas import (
    AiState,
    ClaimOut,
    ClaimRecord,
    Gap,
    GivenOut,
    InquiryOut,
    InquirySummary,
    JobOut,
    ModelIn,
    PlacedEvent,
    QuestionIn,
    ReviewIn,
)

router = APIRouter(prefix="/api")


@router.get("/ai", response_model=AiState)
def ai_state(svc: Svc):
    return AiState.model_validate(svc.inquiries.state(), from_attributes=True)


@router.put("/ai", response_model=AiState)
def choose_model(body: ModelIn, svc: Svc, who: Actor):
    svc.inquiries.select(body.model, who)
    return ai_state(svc)


@router.get("/cases/{case_id}/gaps", response_model=list[Gap])
def gaps(case_id: str, svc: Svc):
    with svc.db.read() as s:
        require_case(s, case_id)
        return find_gaps(s, case_id)


@router.get("/cases/{case_id}/inquiries", response_model=list[InquirySummary])
def inquiries(case_id: str, svc: Svc):
    with svc.db.read() as s:
        require_case(s, case_id)
        return list(
            s.scalars(
                select(Inquiry).where(Inquiry.case_id == case_id)
                .options(defer(Inquiry.prompt), defer(Inquiry.output))
                .order_by(Inquiry.started_at.desc())
            )
        )


@router.post("/cases/{case_id}/inquiries", status_code=202, response_model=JobOut)
def ask(case_id: str, body: QuestionIn, svc: Svc, who: Actor):
    inquiry, model = svc.inquiries.prepare(case_id, body.question, who)
    job = Job(
        id=inquiry.id,  # so that a page opened later can still cancel it
        kind="ask", case_id=case_id, created_by=who, params={"inquiry_id": inquiry.id},
        bytes_total=0,  # nobody knows how long the answer will be
    )
    return svc.jobs.submit(
        job, lambda ctx: svc.inquiries.execute(inquiry, model, ctx.progress, ctx.cancelled)
    )


@router.get("/inquiries/{inquiry_id}", response_model=InquiryOut)
def inquiry_detail(inquiry_id: str, svc: Svc):
    with svc.db.read() as s:
        inquiry = s.get(Inquiry, inquiry_id)
        if inquiry is None:
            raise not_found("The question")
        records: dict[int, list[ClaimEvidence]] = {}
        for r in s.scalars(
            select(ClaimEvidence).where(ClaimEvidence.inquiry_id == inquiry_id)
            .order_by(ClaimEvidence.claim_seq, ClaimEvidence.position)
        ):
            records.setdefault(r.claim_seq, []).append(r)
        claims = s.scalars(
            select(ClaimRow).where(ClaimRow.inquiry_id == inquiry_id).order_by(ClaimRow.seq)
        )
        given = s.scalars(
            select(InquiryEvent).where(InquiryEvent.inquiry_id == inquiry_id)
            .order_by(InquiryEvent.position)
        ).all()
        events = s.scalars(
            current_events().options(defer(Event.payload)).where(
                Event.case_id == inquiry.case_id,
                Event.event_key.in_({
                    *(g.event_key for g in given),
                    *(i["key"] for c in inquiry.counted for i in c["items"]),
                }),
            )
        ).all()
        return InquiryOut.model_validate(inquiry).model_copy(
            update={
                "claims": [
                    ClaimOut.model_validate(c).model_copy(update={"records": [
                        ClaimRecord.model_validate(r) for r in records.get(c.seq, [])
                    ]}) for c in claims
                ],
                "given": [GivenOut.model_validate(g) for g in given],
                "events": {e.event_key: PlacedEvent.model_validate(e) for e in events},
                "evidence": evidence_refs(s, (e.evidence_id for e in events)),
            }
        )


@router.put("/inquiries/{inquiry_id}/claims/{seq}/review", response_model=ClaimOut)
def review(inquiry_id: str, seq: int, body: ReviewIn, svc: Svc, who: Actor):
    return svc.inquiries.review(inquiry_id, seq, body.decision, body.note, who)
