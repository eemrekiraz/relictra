"""What two investigations have in common. Fixed rules, no model.

Sharing something is not the same as being connected. Every result says on what it rests: a
security identifier that Windows made unique, or only a name that many computers can have.
"""

import ipaddress
from dataclasses import dataclass
from datetime import datetime

from fastapi import APIRouter
from sqlalchemy import func, select
from sqlalchemy.orm import Session, aliased, defer

from .analysis import current_runs
from .api import Svc
from .errors import AppError, not_found
from .models import Case, EntityRow, Event, Evidence
from .query import current_events
from .schemas import ComparedCase, Comparison, PlacedEvent

router = APIRouter(prefix="/api")
MOST = 200
EXAMPLES = 10
ORDER = ("identifier", "address", "different", "name", "private_address")


@dataclass(frozen=True)
class Known:
    seq: int
    kind: str
    name: str
    identifier: str | None
    names: list[str]
    event_count: int
    first_at: datetime | None
    last_at: datetime | None


def _unique(identifier: str | None, kind: str = "account") -> bool:
    """Made for one computer, domain or device. S-1-5-32-545 and the like are the same
    everywhere."""
    return bool(identifier) and (kind == "device" or identifier.startswith("S-1-5-21-"))


def _by_name(a: Known, b: Known) -> str:
    if a.kind == "address":
        try:
            return "address" if ipaddress.ip_address(a.name).is_global else "private_address"
        except ValueError:
            return "name"
    unique = _unique(a.identifier, a.kind) and _unique(b.identifier, b.kind)
    if unique and a.identifier != b.identifier:
        return "different"
    return "name"


def shared(a: list[Known], b: list[Known]) -> list[dict]:
    """Entities of both, the strongest link first."""
    sids = {(e.kind, e.identifier): e for e in b if _unique(e.identifier, e.kind)}
    names: dict[tuple[str, str], Known] = {}
    for e in b:
        for name in e.names:
            names.setdefault((e.kind, name.casefold()), e)
    found = []
    for e in a:
        if _unique(e.identifier, e.kind) and (other := sids.get((e.kind, e.identifier))):
            found.append({"kind": e.kind, "basis": "identifier", "a": e, "b": other})
            continue
        if e.identifier and not _unique(e.identifier, e.kind):
            continue
        other = next(
            (o for n in e.names if (o := names.get((e.kind, n.casefold())))), None
        )
        if other and not (other.identifier and not _unique(other.identifier, other.kind)):
            found.append({"kind": e.kind, "basis": _by_name(e, other), "a": e, "b": other})
    found.sort(key=lambda s: (
        ORDER.index(s["basis"]), s["kind"] == "website",  # everybody visits the same ones
        -min(s["a"].event_count, s["b"].event_count), s["a"].seq
    ))
    return found


def _entities(session: Session, analysis) -> list[Known]:
    if analysis is None:
        return []
    rows = session.scalars(
        select(EntityRow).where(
            EntityRow.analysis_id == analysis.id, EntityRow.built_in.is_(False)
        ).order_by(EntityRow.seq)
    )
    return [
        Known(e.seq, e.kind, e.name, e.identifier, e.names or [e.name], e.event_count,
              e.first_at, e.last_at)
        for e in rows
    ]


def _side(session: Session, case: Case, state: dict) -> ComparedCase:
    mine = current_events().where(Event.case_id == case.id)
    first, last = session.execute(
        mine.with_only_columns(func.min(Event.time_utc), func.max(Event.time_utc))
    ).one()
    types = session.execute(
        mine.with_only_columns(Event.event_type, func.count()).group_by(Event.event_type)
        .order_by(func.count().desc(), Event.event_type)
    )
    return ComparedCase(
        id=case.id, number=case.number, title=case.title, timezone=case.timezone,
        analysis="none" if state["current"] is None else "stale" if state["stale"] else "current",
        event_count=state["event_count"], first_at=first, last_at=last,
        types={t: n for t, n in types},
    )


def _same_records(session: Session, a: str, b: str) -> dict:
    """Records with the same number, log, computer and time, in files that are not the same."""
    x, y = aliased(Event), aliased(Event)
    file_x, file_y = aliased(Evidence), aliased(Evidence)
    query = (
        select(x, y)
        .join(y, (y.time_utc == x.time_utc) & (y.record_id == x.record_id)
              & (y.channel == x.channel) & (y.computer == x.computer))
        .join(file_x, file_x.id == x.evidence_id).join(file_y, file_y.id == y.evidence_id)
        .where(
            x.case_id == a, y.case_id == b, file_x.sha256 != file_y.sha256,
            x.run_id.in_(current_runs(a)), y.run_id.in_(current_runs(b)),
        )
    )
    rows = session.execute(
        query.options(defer(x.payload), defer(y.payload))
        .order_by(x.time_utc, x.evidence_id, x.seq, y.evidence_id, y.seq).limit(EXAMPLES)
    )
    return {
        "items": [
            {"a": PlacedEvent.model_validate(p), "b": PlacedEvent.model_validate(q)}
            for p, q in rows
        ],
        "total": session.scalar(query.with_only_columns(func.count())),
    }


def _same_files(session: Session, a: str, b: str) -> list[dict]:
    x, y = aliased(Evidence), aliased(Evidence)
    rows = session.execute(
        select(x.sha256, x.original_filename, x.label, y.label)
        .join(y, y.sha256 == x.sha256).where(x.case_id == a, y.case_id == b)
        .order_by(x.label, y.label)
    )
    return [{"sha256": h, "filename": name, "a": p, "b": q} for h, name, p, q in rows]


@router.get("/compare", response_model=Comparison)
def compare(a: str, b: str, svc: Svc):
    if a == b:
        raise AppError(422, "same_case", "Choose two different investigations.")
    with svc.db.read() as s:
        cases = [s.get(Case, id_) for id_ in (a, b)]
        if None in cases:
            raise not_found("The investigation")
        states = [svc.analysis.state(s, c.id) for c in cases]
        sides = [_side(s, c, state) for c, state in zip(cases, states, strict=True)]
        found = shared(*(_entities(s, state["current"]) for state in states))
        start = end = None
        if all(side.first_at for side in sides):
            start = max(side.first_at for side in sides)
            end = min(side.last_at for side in sides)
            if start > end:
                start = end = None
        return Comparison.model_validate(
            {
                "a": sides[0], "b": sides[1], "overlap_start": start, "overlap_end": end,
                "same_files": _same_files(s, a, b), "same_records": _same_records(s, a, b),
                "shared": found[:MOST], "shared_total": len(found),
            },
            from_attributes=True,
        )
