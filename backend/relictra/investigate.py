"""Reading across a whole investigation: timeline, relations, connections and search."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import BigInteger, cast, extract, func, or_, select
from sqlalchemy.orm import Session, defer

from .api import Actor, Svc, case_out
from .errors import AppError, not_found
from .models import (
    Analysis,
    Case,
    Citation,
    ConnectionRow,
    EntityRow,
    Event,
    Evidence,
    Job,
    RelationRow,
)
from .query import contains, current_events, evidence_refs, matches
from .schemas import (
    AnalysisState,
    CitationPage,
    CitedEvent,
    ConnectionPage,
    Facets,
    Graph,
    Histogram,
    JobOut,
    OffsetTimestamp,
    PlacedEvent,
    SearchOut,
    TimelinePage,
)
from .unusual import UNUSUAL

router = APIRouter(prefix="/api")
Limit = Annotated[int, Query(ge=1, le=500)]
Offset = Annotated[int, Query(ge=0)]
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)  # Windows cannot convert earlier timestamps itself


def require_case(session: Session, case_id: str) -> None:
    if session.get(Case, case_id) is None:
        raise not_found("The investigation")


def require_analysis(session: Session, case_id: str) -> Analysis:
    require_case(session, case_id)
    analysis = session.scalar(
        select(Analysis).where(Analysis.case_id == case_id, Analysis.is_current.is_(True))
    )
    if analysis is None:
        raise AppError(409, "no_analysis", "Look for connections in this investigation first.")
    return analysis


# Timeline


class TimelineFilters:
    def __init__(
        self,
        case_id: str,
        q: Annotated[str, Query(max_length=500)] = "",
        event_type: Annotated[list[str] | None, Query()] = None,
        evidence_id: str | None = None,
        computer: str | None = None,
        entity: int | None = None,
        start: OffsetTimestamp | None = None,
        end: OffsetTimestamp | None = None,
    ):
        self.case_id = case_id
        self.q, self.event_type, self.evidence_id = q.strip(), event_type, evidence_id
        self.computer, self.entity = computer, entity
        self.start = start and datetime.fromisoformat(start)
        self.end = end and datetime.fromisoformat(end)

    def query(self, session: Session):
        """Everything that matches, except for the time range."""
        require_case(session, self.case_id)
        query = current_events().where(Event.case_id == self.case_id)
        if self.q:
            query = query.where(matches(self.q))
        if self.event_type:
            query = query.where(Event.event_type.in_(self.event_type))
        if self.evidence_id:
            query = query.where(Event.evidence_id == self.evidence_id)
        if self.computer:
            query = query.where(func.lower(Event.computer) == self.computer.lower())
        if self.entity is not None:
            analysis = require_analysis(session, self.case_id)
            query = query.where(
                Event.event_key.in_(
                    select(Citation.event_key).where(
                        Citation.analysis_id == analysis.id, Citation.owner == "entity",
                        Citation.owner_seq == self.entity,
                    )
                )
            )
        return query

    def placed(self, query):
        query = query.where(Event.time_utc.is_not(None))
        if self.start:
            query = query.where(Event.time_utc >= self.start)
        if self.end:
            query = query.where(Event.time_utc < self.end)
        return query


Filters = Annotated[TimelineFilters, Depends()]


@router.get("/cases/{case_id}/timeline", response_model=TimelinePage)
def timeline(svc: Svc, filters: Filters, limit: Limit = 100, offset: Offset = 0):
    with svc.db.read() as s:
        query = filters.query(s)
        placed = filters.placed(query)
        items = list(
            s.scalars(
                placed.options(defer(Event.payload))
                .order_by(Event.time_utc, Event.evidence_id, Event.seq)
                .limit(limit).offset(offset)
            )
        )
        return TimelinePage(
            items=items,
            total=s.scalar(placed.with_only_columns(func.count())),
            unplaced=s.scalar(
                query.where(Event.time_utc.is_(None)).with_only_columns(func.count())
            ),
            evidence=evidence_refs(s, (i.evidence_id for i in items)),
        )


@router.get("/cases/{case_id}/histogram", response_model=Histogram)
def histogram(svc: Svc, filters: Filters, buckets: Annotated[int, Query(ge=1, le=400)] = 120):
    with svc.db.read() as s:
        placed = filters.placed(filters.query(s))
        first, last = s.execute(
            placed.with_only_columns(func.min(Event.time_utc), func.max(Event.time_utc))
        ).one()
        if first is None:
            return Histogram(seconds=0, buckets=[])
        start = int(first.timestamp() // 1)
        width = max(1, -(-(int(last.timestamp() // 1) - start + 1) // buckets))
        second = extract("epoch", Event.time_utc)
        if not svc.db.is_sqlite:
            second = func.floor(second)  # SQLite already gives whole seconds
        number = ((cast(second, BigInteger) - start) // width).label("number")
        rows = s.execute(
            placed.with_only_columns(number, func.count()).group_by(number).order_by(number)
        )
        return Histogram(
            seconds=width,
            buckets=[
                {"start": EPOCH + timedelta(seconds=start + n * width), "count": count}
                for n, count in rows
            ],
        )


@router.get("/cases/{case_id}/facets", response_model=Facets)
def facets(case_id: str, svc: Svc):
    """What the timeline can be filtered by."""
    with svc.db.read() as s:
        require_case(s, case_id)
        mine = current_events().where(Event.case_id == case_id)

        def counts(column):
            return {
                k: n for k, n in s.execute(
                    mine.with_only_columns(column, func.count()).group_by(column).order_by(column)
                ) if k is not None
            }

        return {
            "types": counts(Event.event_type),
            "computers": counts(Event.computer),
            "evidence": counts(Event.evidence_id),
        }


# Correlation


@router.get("/cases/{case_id}/analysis", response_model=AnalysisState)
def analysis_state(case_id: str, svc: Svc):
    with svc.db.read() as s:
        require_case(s, case_id)
        return AnalysisState.model_validate(svc.analysis.state(s, case_id), from_attributes=True)


@router.post("/cases/{case_id}/analysis", status_code=202, response_model=JobOut)
def analyse(case_id: str, svc: Svc, who: Actor):
    analysis = svc.analysis.prepare(case_id, who)
    with svc.db.read() as s:
        total = svc.analysis.state(s, case_id)["event_count"]
    job = Job(
        kind="correlate", case_id=case_id, created_by=who, params={"analysis_id": analysis.id},
        bytes_total=total,  # counted in events
    )
    return svc.jobs.submit(
        job, lambda ctx: svc.analysis.execute(analysis, ctx.progress, ctx.cancelled)
    )


def ranked(entities: dict[int, EntityRow], relations: list[RelationRow], focus: int | None):
    """Entities with the most relations among those shown come first, the chosen one before all."""
    degree = dict.fromkeys(entities, 0)
    for r in relations:
        if r.source in entities and r.target in entities:
            degree[r.source] += 1
            degree[r.target] += 1
    return sorted(
        entities, key=lambda k: (k != focus, -degree[k], -entities[k].event_count, k)
    )


@router.get("/cases/{case_id}/graph", response_model=Graph)
def graph(
    case_id: str,
    svc: Svc,
    focus: int | None = None,
    kind: Annotated[list[str] | None, Query()] = None,
    built_in: bool = False,
    q: Annotated[str, Query(max_length=500)] = "",
    limit: Annotated[int, Query(ge=1, le=300)] = 60,
):
    """The most connected entities, or one entity with its neighbours."""
    with svc.db.read() as s:
        id_ = require_analysis(s, case_id).id
        entities = {
            e.seq: e for e in s.scalars(select(EntityRow).where(EntityRow.analysis_id == id_))
        }
        relations = list(
            s.scalars(
                select(RelationRow).where(RelationRow.analysis_id == id_).order_by(RelationRow.seq)
            )
        )
    if focus is not None:
        if focus not in entities:
            raise not_found("The entity")
        relations = [r for r in relations if focus in (r.source, r.target)]
        near = {focus, *(n for r in relations for n in (r.source, r.target))}
        entities = {k: e for k, e in entities.items() if k in near}

    text = q.strip().casefold()

    def wanted(e: EntityRow) -> bool:
        names = (*e.names, e.identifier or "")
        return (not kind or e.kind in kind) and (
            not text or any(text in n.casefold() for n in names)
        )

    found = {k: e for k, e in entities.items() if k == focus or wanted(e)}
    shown = {k: e for k, e in found.items() if built_in or not e.built_in or k == focus}
    kept = ranked(shown, relations, focus)[:limit]
    return Graph(
        nodes=[shown[k] for k in kept],
        relations=[r for r in relations if {r.source, r.target} <= set(kept)],
        total=len(shown),
        hidden_built_in=len(found) - len(shown),
    )


@router.get("/cases/{case_id}/connections", response_model=ConnectionPage)
def connections(
    case_id: str, svc: Svc, rule: str | None = None, unusual: bool = False, limit: Limit = 100,
    offset: Offset = 0,
):
    with svc.db.read() as s:
        analysis = require_analysis(s, case_id)
        everything = select(ConnectionRow).where(ConnectionRow.analysis_id == analysis.id)
        if unusual:
            everything = everything.where(ConnectionRow.rule.in_(UNUSUAL))
        query = everything.where(ConnectionRow.rule == rule) if rule else everything
        return ConnectionPage(
            total=s.scalar(query.with_only_columns(func.count())),
            rules={
                k: n for k, n in s.execute(
                    everything.with_only_columns(ConnectionRow.rule, func.count())
                    .group_by(ConnectionRow.rule)
                )
            },
            items=list(
                s.scalars(query.order_by(ConnectionRow.seq).limit(limit).offset(offset))
            ),
        )


@router.get("/cases/{case_id}/citations/{owner}/{seq}", response_model=CitationPage)
def citations(
    case_id: str,
    owner: Literal["entity", "relation", "connection"],
    seq: int,
    svc: Svc,
    limit: Limit = 100,
    offset: Offset = 0,
):
    """The events a result rests on, in the order the rule lists them."""
    with svc.db.read() as s:
        analysis = require_analysis(s, case_id)
        query = (
            current_events()
            .join(Citation, Citation.event_key == Event.event_key)
            .where(
                Event.case_id == case_id, Citation.analysis_id == analysis.id,
                Citation.owner == owner, Citation.owner_seq == seq,
            )
        )
        total = s.scalar(query.with_only_columns(func.count()))
        if total == 0:
            raise not_found("The result")
        rows = s.execute(
            query.add_columns(Citation.role).options(defer(Event.payload))
            .order_by(Citation.position).limit(limit).offset(offset)
        ).all()
        items = [
            CitedEvent(**PlacedEvent.model_validate(event).model_dump(), role=role)
            for event, role in rows
        ]
        return CitationPage(
            items=items, total=total, evidence=evidence_refs(s, (i.evidence_id for i in items))
        )


# Search


@router.get("/search", response_model=SearchOut)
def search(
    svc: Svc,
    q: Annotated[str, Query(max_length=500)],
    case_id: str | None = None,
    limit: Limit = 50,
    offset: Offset = 0,
):
    text = q.strip()
    if not text:
        raise AppError(422, "invalid", "Type something to look for.")
    with svc.db.read() as s:
        cases = select(Case).where(
            or_(*(contains(c, text) for c in (Case.number, Case.title, Case.description)))
        )
        evidence = select(Evidence).where(
            or_(
                contains(Evidence.original_filename, text), contains(Evidence.notes, text),
                contains(Evidence.source_description, text),
                Evidence.sha256.startswith(text.lower(), autoescape=True),
            )
        )
        events = current_events().where(matches(text))
        if case_id:
            require_case(s, case_id)
            cases = cases.where(Case.id == case_id)
            evidence = evidence.where(Evidence.case_id == case_id)
            events = events.where(Event.case_id == case_id)
        items = list(
            s.scalars(
                events.options(defer(Event.payload))
                .order_by(Event.time_utc.is_(None), Event.time_utc, Event.evidence_id, Event.seq)
                .limit(limit).offset(offset)
            )
        )
        return SearchOut(
            cases=[case_out(s, c) for c in s.scalars(cases.order_by(Case.number).limit(20))],
            evidence=list(s.scalars(evidence.order_by(Evidence.ingested_at).limit(20))),
            events={
                "items": items,
                "total": s.scalar(events.with_only_columns(func.count())),
                "evidence": evidence_refs(s, (i.evidence_id for i in items)),
            },
        )
