"""Runs the correlation rules over an investigation and stores what they find.

Like event extraction, an analysis becomes current as a whole or not at all. Its rows are derived
data: they can always be made again from the same events, and `output_sha256` shows whether they
came out the same.
"""

import hashlib
from collections.abc import Callable, Iterator

from sqlalchemy import delete, func, insert, select, update

from . import audit
from .correlation import VERSION, Record, Result, correlate
from .db import Database
from .errors import AppError
from .evidence import TOOL, open_case
from .extraction import ACTIVE, canonical, clean
from .models import (
    Analysis,
    Citation,
    ConnectionRow,
    EntityRow,
    Event,
    Evidence,
    ParserRun,
    RelationRow,
    utcnow,
)
from .parsers import READERS
from .parsers.evtx import event_data
from .storage import Cancelled

BATCH = 5000
DERIVED = (Citation, ConnectionRow, RelationRow, EntityRow)


def _data(payload: dict) -> dict:
    """The fields the rules read. Fields that an analyst's own table holds never drive a rule."""
    if isinstance(event := payload.get("Event"), dict):
        return event_data(event)
    data = {}
    for key, value in payload.items():
        if isinstance(value, dict):
            data.update({f"{key}.{k}": v for k, v in value.items()})
        elif isinstance(value, list):
            if len(value) <= 20 and all(isinstance(v, str) for v in value):
                data[key] = ", ".join(value)
        else:
            data[key] = value
    return data


def current_runs(case_id: str):
    return (
        select(ParserRun.id)
        .join(Evidence, Evidence.id == ParserRun.evidence_id)
        .where(Evidence.case_id == case_id, ParserRun.is_current.is_(True))
    )


def _inputs(session, case_id: str) -> list[dict]:
    rows = session.execute(
        select(
            Evidence.id, Evidence.label, ParserRun.id, ParserRun.parser, ParserRun.output_sha256
        )
        .join(ParserRun, ParserRun.evidence_id == Evidence.id)
        .where(ParserRun.id.in_(current_runs(case_id)), ParserRun.event_count > 0)
        .order_by(Evidence.label)
    )
    return [
        {"evidence_id": e, "label": label, "run_id": run, "parser": parser, "output_sha256": sha}
        for e, label, run, parser, sha in rows
    ]


def _content(inputs: list[dict]) -> set[tuple]:
    """Reading a file again without a different outcome does not make an analysis outdated."""
    return {(i["evidence_id"], i["output_sha256"]) for i in inputs}


def _rows(id_: str, result: Result) -> Iterator[tuple[type, dict]]:
    """The result as table rows, one table after the other."""

    def common(x) -> dict:
        return {
            "analysis_id": id_, "seq": x.seq, "event_count": len(x.events),
            "first_at": x.first, "last_at": x.last,
        }

    for e in result.entities:
        yield EntityRow, {
            **common(e), "kind": e.kind, "name": e.name, "identifier": e.identifier,
            "built_in": e.built_in, "names": e.names,
        }
    for r in result.relations:
        yield RelationRow, {**common(r), "source": r.source, "verb": r.verb, "target": r.target}
    for c in result.connections:
        yield ConnectionRow, {
            **common(c), "rule": c.rule, "basis": c.basis, "title": c.title,
            "explanation": c.explanation,
        }
    for owner, items in (
        ("entity", result.entities), ("relation", result.relations),
        ("connection", result.connections),
    ):
        for x in items:
            for position, cited in enumerate(x.events):
                yield Citation, {
                    "analysis_id": id_, "owner": owner, "owner_seq": x.seq, "position": position,
                    "event_key": cited.key, "role": cited.role,
                }


class AnalysisService:
    def __init__(self, db: Database):
        self.db = db

    def state(self, session, case_id: str) -> dict:
        mine = select(Analysis).where(Analysis.case_id == case_id)
        current = session.scalar(mine.where(Analysis.is_current.is_(True)))
        latest = session.scalar(mine.order_by(Analysis.started_at.desc()).limit(1))
        inputs = _inputs(session, case_id)
        return {
            "current": current,
            "latest": latest,
            "stale": current is not None and (
                _content(current.inputs) != _content(inputs) or current.rules_version != VERSION
            ),
            "event_count": session.scalar(
                select(func.coalesce(func.sum(ParserRun.event_count), 0))
                .where(ParserRun.id.in_(current_runs(case_id)))
            ),
        }

    def prepare(self, case_id: str, actor: str) -> Analysis:
        with self.db.write() as s:
            open_case(s, case_id, "look for connections")
            if s.scalar(
                select(Analysis.id).where(
                    Analysis.case_id == case_id, Analysis.status.in_(ACTIVE)
                )
            ):
                raise AppError(409, "already_running", "Connections are already being looked for.")
            inputs = _inputs(s, case_id)
            if not inputs:
                raise AppError(
                    409, "no_events", "Extract events from the evidence first."
                )
            analysis = Analysis(
                case_id=case_id, rules_version=VERSION, tool=TOOL, status="queued", inputs=inputs,
                started_by=actor,
            )
            s.add(analysis)
        return analysis

    def execute(
        self, analysis: Analysis, progress: Callable[[int], None], cancelled: Callable[[], bool]
    ) -> None:
        def check():
            if cancelled():
                raise Cancelled

        try:
            with self.db.write() as s:
                s.get(Analysis, analysis.id).status = "running"
            result, count = self._correlate(analysis, progress, check)
            self._store(analysis, result, count, check)
        except Cancelled:
            self._abandon(analysis.id, "cancelled", "Cancelled by the analyst.")
            raise
        except Exception as error:
            self._abandon(analysis.id, "failed", f"{type(error).__name__}: {error}")
            raise

    def _correlate(self, analysis: Analysis, progress, check) -> tuple[Result, int]:
        labels = {i["evidence_id"]: i["label"] for i in analysis.inputs}
        own = {i["evidence_id"] for i in analysis.inputs if i["parser"] in READERS}
        records = []
        with self.db.read() as s:
            # Naming the runs, so that evidence read again meanwhile cannot mix in
            rows = s.execute(
                select(
                    Event.event_key, Event.evidence_id, Event.event_type, Event.event_code,
                    Event.provider, Event.channel, Event.computer, Event.record_id,
                    Event.time_utc, Event.user_name, Event.user_sid, Event.payload,
                )
                .where(Event.run_id.in_([i["run_id"] for i in analysis.inputs]))
                .execution_options(yield_per=BATCH)
            )
            for part in rows.partitions():
                check()
                for key, evidence, *fields, payload in part:
                    records.append(
                        Record(
                            key, labels[evidence], *fields,
                            data={} if evidence in own else _data(payload),
                            content=hashlib.sha256(canonical(payload)).hexdigest(),
                        )
                    )
                progress(len(part))
        with self.db.read() as s:
            if _content(_inputs(s, analysis.case_id)) != _content(analysis.inputs):
                raise AppError(
                    409, "events_changed",
                    "Events changed while connections were being looked for. Start again.",
                )
        return correlate(records, check), len(records)

    def _store(self, analysis: Analysis, result: Result, count: int, check) -> None:
        batch: list[dict] = []
        table = None

        def flush():
            check()
            if batch:
                with self.db.write() as s:
                    s.execute(insert(table), batch)
                batch.clear()

        for model, row in _rows(analysis.id, result):
            if model is not table or len(batch) >= BATCH:
                flush()
                table = model
            batch.append(clean(row))
        flush()
        self._publish(analysis, result, count)

    def _publish(self, analysis: Analysis, result: Result, count: int) -> None:
        now = utcnow()
        with self.db.write() as s:
            older = select(Analysis.id).where(
                Analysis.case_id == analysis.case_id, Analysis.id != analysis.id
            )
            for model in DERIVED:
                s.execute(delete(model).where(model.analysis_id.in_(older)))
            s.execute(update(Analysis).where(Analysis.id.in_(older)).values(is_current=False))
            done = s.get(Analysis, analysis.id)
            done.status, done.is_current, done.finished_at = "succeeded", True, now
            done.output_sha256 = result.digest()
            done.event_count = count
            done.entity_count = len(result.entities)
            done.relation_count = len(result.relations)
            done.connection_count = len(result.connections)
            audit.record(
                s, analysis.started_by, "case.analysed", case_id=analysis.case_id, at=now,
                analysis_id=analysis.id, rules_version=VERSION, inputs=analysis.inputs,
                event_count=count, entity_count=done.entity_count,
                relation_count=done.relation_count, connection_count=done.connection_count,
                output_sha256=done.output_sha256,
            )

    def _abandon(self, id_: str, status: str, reason: str) -> None:
        with self.db.write() as s:
            for model in DERIVED:
                s.execute(delete(model).where(model.analysis_id == id_))
            analysis = s.get(Analysis, id_)
            analysis.status, analysis.error, analysis.finished_at = status, reason, utcnow()

    def recover(self) -> None:
        with self.db.read() as s:
            left = list(s.scalars(select(Analysis.id).where(Analysis.status.in_(ACTIVE))))
        for id_ in left:
            self._abandon(id_, "interrupted", "RELICTRA stopped before this finished.")
