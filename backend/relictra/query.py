"""Parts of database queries that several modules share."""

import json
from collections.abc import Iterable

from sqlalchemy import Text, cast, or_, select
from sqlalchemy.orm import Session

from .models import Event, Evidence, ParserRun
from .schemas import EvidenceRef


def contains(column, text: str):
    return column.icontains(text, autoescape=True)


def current_events():
    """Events of finished, current runs. A run in progress stores rows that do not count yet."""
    return select(Event).join(ParserRun, ParserRun.id == Event.run_id).where(
        ParserRun.is_current.is_(True)
    )


def matches(text: str):
    """Looks in the shared fields and in the whole original record."""
    # The record is stored as JSON text, where quotes, backslashes and non-English letters are
    # escaped. The searched text has to be written the same way to be found.
    escaped = json.dumps(text)[1:-1]
    columns = (
        Event.summary, Event.user_name, Event.event_code, Event.provider, Event.computer,
        Event.time_raw,
    )
    return or_(*(contains(c, text) for c in columns), contains(cast(Event.payload, Text), escaped))


def evidence_refs(session: Session, ids: Iterable[str]) -> dict[str, EvidenceRef]:
    rows = session.scalars(select(Evidence).where(Evidence.id.in_(set(ids))))
    return {e.id: EvidenceRef.model_validate(e) for e in rows}
