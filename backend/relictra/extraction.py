"""Runs a parser over stored evidence and saves its events.

A run either becomes current as a whole or leaves nothing but its own record: events of an
unfinished run are removed, and the events of the previous run stay until a new one succeeds.
"""

import hashlib
import json
import re
from collections.abc import Callable

from sqlalchemy import delete, insert, select, update
from sqlalchemy.orm import Session

from . import audit
from .db import Database
from .errors import AppError, not_found
from .evidence import TOOL, EvidenceService, open_case
from .models import Event, Evidence, ParseIssueRow, ParserRun, SourceFileRow, utcnow
from .parsers import PARSERS, About, ParseFailure, ParseIssue, SourceFile, TabularParser
from .storage import Cancelled

BATCH = 2000
MAX_STORED_ISSUES = 1000
WITH_SCOPE = ("raw_disk", "ewf", "zip", "mft", "usn_journal")  # can read every file, or fewer
LOCAL_TIMES = ("raw_disk", "ewf", "zip", "setupapi")  # may hold times without a zone
ACTIVE = ("queued", "running")


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def clean(value):
    """PostgreSQL text cannot hold NUL, and UTF-8 cannot hold half of a surrogate pair, which
    Windows file names can. Show them instead of dropping them."""
    if isinstance(value, str):
        if "\x00" in value:
            value = value.replace("\x00", "\\x00")
        return value if value.isascii() else value.encode("utf-8", "backslashreplace").decode()
    if isinstance(value, dict):
        return {clean(k): clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v) for v in value]
    return value


class ExtractionService:
    def __init__(self, db: Database, evidence: EvidenceService):
        self.db, self.evidence = db, evidence

    def parser_for(self, evidence: Evidence, read_as: str | None):
        id_ = evidence.format
        if read_as and evidence.format in ("unknown", "csv", "json", "jsonl"):
            id_ = read_as
        if id_ not in PARSERS:
            raise AppError(
                409, "no_parser", "RELICTRA cannot extract events from this format yet."
            )
        return PARSERS[id_]

    def fields(self, evidence: Evidence, read_as: str | None, encoding: str):
        parser = self.parser_for(evidence, read_as)
        if not isinstance(parser, TabularParser):
            raise AppError(409, "no_mapping", "This format needs no field mapping.")
        try:
            return parser.fields(
                self.evidence.store.original(evidence.case_id, evidence.id), encoding
            )
        except ParseFailure as error:
            raise AppError(422, "unreadable", str(error)) from error
        except OSError as error:
            raise AppError(409, "unreadable", "The stored original cannot be read.") from error

    def segments(self, session: Session, first: Evidence) -> list[Evidence]:
        """The later parts of a split image: same name, next endings, same investigation."""
        stem, _, ending = first.original_filename.casefold().rpartition(".")
        if first.format == "ewf" and re.fullmatch(r"(e|ex|s|l)01", ending):
            wanted = rf"{ending[:-2]}\d\d|[{ending[0]}-z][a-z][a-z]"
        elif first.format == "raw_disk" and re.fullmatch(r"0*[01]", ending) and len(ending) > 1:
            wanted = rf"\d{{{len(ending)}}}"
        else:
            return []
        parts = {}
        for e in session.scalars(
            select(Evidence).where(Evidence.case_id == first.case_id, Evidence.id != first.id)
            .order_by(Evidence.ingested_at)
        ):
            name, _, end = e.original_filename.casefold().rpartition(".")
            if name == stem and end > ending and re.fullmatch(wanted, end):
                parts.setdefault(end, e)  # digits sort before letters, as the endings do
        return [parts[end] for end in sorted(parts)]

    def prepare(
        self, evidence_id: str, mapping: dict | None, actor: str, files: str = "selected"
    ) -> ParserRun:
        with self.db.read() as s:
            evidence = s.get(Evidence, evidence_id)
            if evidence is None:
                raise not_found("The evidence")
            segments = self.segments(s, evidence)
        if evidence.format == "ewf" and evidence.format_note.startswith("This is segment"):
            raise AppError(
                409, "later_segment",
                "This is a later part of a split image. Extract events from its first part, which "
                "reads this one too.",
            )
        parser = self.parser_for(evidence, mapping and mapping.get("read_as"))
        config: dict = {}
        if isinstance(parser, TabularParser):
            if mapping is None:
                raise AppError(
                    422, "mapping_required", "Say which fields hold the time and the event first."
                )
            columns = self.fields(evidence, parser.id, mapping["encoding"]).columns
            named = [v for k, v in mapping.items() if k.endswith("_column") and v]
            if unknown := [c for c in named if c not in columns]:
                raise AppError(422, "invalid", f"There is no field named {', '.join(unknown)}.")
            config = {k: v for k, v in mapping.items() if v is not None}
            if evidence.source_timezone:
                config.setdefault("time_zone", evidence.source_timezone)
        elif parser.id in WITH_SCOPE:
            config["files"] = files
        if evidence.source_timezone and parser.id in LOCAL_TIMES:
            config["time_zone"] = evidence.source_timezone
        if segments:
            config["segments"] = [
                {"evidence_id": e.id, "label": e.label, "sha256": e.sha256, "size": e.size}
                for e in segments
            ]
        with self.db.write() as s:
            open_case(s, evidence.case_id, "extract events")
            if s.scalar(
                select(ParserRun.id).where(
                    ParserRun.evidence_id == evidence_id, ParserRun.status.in_(ACTIVE)
                )
            ):
                raise AppError(409, "already_running", "Events are already being extracted.")
            run = ParserRun(
                evidence_id=evidence_id, parser=parser.id, parser_version=parser.version,
                engine=parser.engine, tool=TOOL, config=config, status="queued",
                input_sha256=evidence.sha256, started_by=actor,
            )
            s.add(run)
        return run

    def execute(
        self, run: ParserRun, progress: Callable[[int], None], cancelled: Callable[[], bool]
    ) -> str:
        try:
            self._execute(run, progress, cancelled)
        except Cancelled:
            self._abandon(run.id, "cancelled", "Cancelled by the analyst.")
            raise
        except (ParseFailure, AppError) as error:
            self._abandon(run.id, "failed", str(error))
            raise AppError(422, "parse_failed", str(error)) from error
        except BaseException as error:  # a Rust panic arrives as a BaseException
            self._abandon(run.id, "failed", f"{type(error).__name__}: {error}")
            if isinstance(error, Exception):
                raise
            raise RuntimeError(f"The parser crashed: {error}") from error
        return run.evidence_id

    def _execute(self, run: ParserRun, progress, cancelled) -> None:
        with self.db.write() as s:
            s.get(ParserRun, run.id).status = "running"
        segments = [p["evidence_id"] for p in run.config.get("segments", ())]
        for id_ in (run.evidence_id, *segments):
            result = self.evidence.verify(id_, run.started_by, progress, "before_parsing")
            if result != "match":
                raise ParseFailure(
                    "The stored file no longer has its recorded hash, so events were not extracted."
                )
        with self.db.read() as s:
            evidence = s.get(Evidence, run.evidence_id)
        store = self.evidence.store
        path = store.original(evidence.case_id, evidence.id)
        about = About(
            filename=evidence.original_filename, work=store.work_dir, cancelled=cancelled,
            segments=[store.original(evidence.case_id, id_) for id_ in segments],
            zone=evidence.source_timezone,
        )

        output = hashlib.sha256()
        first_seen: dict[bytes, int] = {}
        counts = {"event": 0, "skipped": 0, "warning": 0, "note": 0}
        first_problem = ""
        events: list[dict] = []
        issues: list[dict] = []
        files: list[dict] = []  # one row for each file read inside an image or archive

        def flush():
            if cancelled():
                raise Cancelled
            with self.db.write() as s:
                if events:
                    s.execute(insert(Event), events)
                if issues:
                    s.execute(insert(ParseIssueRow), issues)
                s.execute(
                    update(ParserRun).where(ParserRun.id == run.id).values(
                        event_count=counts["event"], skipped_count=counts["skipped"],
                        warning_count=counts["warning"], file_count=len(files),
                    )
                )
            events.clear()
            issues.clear()

        for item in PARSERS[run.parser].parse(path, run.config, about):
            if isinstance(item, SourceFile):
                row = clean(vars(item))
                files.append({**row, "run_id": run.id, "seq": len(files) + 1, "event_count": 0})
                output.update(canonical(["file", *row.values()]))
            elif isinstance(item, ParseIssue):
                counts[item.kind] += 1
                if item.kind != "note":
                    first_problem = first_problem or item.message
                number = counts["skipped"] + counts["warning"] + counts["note"]
                if number <= MAX_STORED_ISSUES:
                    issues.append(
                        {"run_id": run.id, "seq": number, "kind": item.kind,
                         "locator": clean(item.locator), "message": clean(item.message)}
                    )
                output.update(canonical([item.kind, clean(item.locator), clean(item.message)]))
            else:
                counts["event"] += 1
                seq = counts["event"]
                time = item.time
                row = clean(
                    {
                        "locator": item.locator, "record_id": item.record_id,
                        "event_type": item.event_type, "event_code": item.event_code,
                        "provider": item.provider, "channel": item.channel,
                        "computer": item.computer, "user_name": item.user_name,
                        "user_sid": item.user_sid, "summary": item.summary,
                        "time_raw": item.time_raw, "time_precision": time and time.precision,
                        "time_basis": time and time.basis, "time_meaning": item.time_meaning,
                        "time_note": time.note if time else "", "payload": item.payload,
                    }
                )
                utc = time and time.utc
                output.update(canonical([row, utc and utc.isoformat()]))
                # Several events can come from one row, and two visits to a page differ only in
                # their time. Neither is a copy.
                content = hashlib.sha256(canonical([
                    item.event_type, item.time_raw, item.user_name, item.summary, item.payload,
                ])).digest()[:16]
                earlier = first_seen.setdefault(content, seq)
                key = canonical([evidence.id, run.parser, row["locator"]])
                if files:
                    files[-1]["event_count"] += 1
                events.append(
                    {
                        **row, "time_utc": utc, "run_id": run.id, "seq": seq,
                        "evidence_id": evidence.id, "case_id": evidence.case_id,
                        "file_seq": len(files) or None,
                        "event_key": hashlib.sha256(key).hexdigest()[:32],
                        "duplicate_of": None if earlier == seq else earlier,
                    }
                )
            if len(events) + len(issues) >= BATCH:
                flush()
        flush()
        if cancelled():  # a reader that looks for this itself ends early
            raise Cancelled
        if files:
            with self.db.write() as s:
                s.execute(insert(SourceFileRow), files)

        if counts["event"] == 0 and first_problem:
            raise ParseFailure(f"No events could be read. {first_problem}")
        self._publish(run, evidence, counts, output.hexdigest())

    def _publish(self, run, evidence, counts, output_sha256) -> None:
        now = utcnow()
        with self.db.write() as s:
            older = select(ParserRun.id).where(
                ParserRun.evidence_id == evidence.id, ParserRun.id != run.id
            )
            s.execute(delete(Event).where(Event.run_id.in_(older)))
            s.execute(delete(SourceFileRow).where(SourceFileRow.run_id.in_(older)))
            s.execute(
                update(ParserRun).where(ParserRun.id.in_(older)).values(is_current=False)
            )
            current = s.get(ParserRun, run.id)
            current.status = "partial" if counts["skipped"] else "succeeded"
            current.is_current, current.finished_at = True, now
            current.output_sha256 = output_sha256
            s.get(Evidence, evidence.id).event_count = counts["event"]
            audit.record(
                s, run.started_by, "evidence.parsed", case_id=evidence.case_id,
                evidence_id=evidence.id, at=now, label=evidence.label, run_id=run.id,
                parser=f"{run.parser} {run.parser_version}", engine=run.engine, config=run.config,
                event_count=counts["event"], skipped_count=counts["skipped"],
                warning_count=counts["warning"], file_count=current.file_count,
                input_sha256=run.input_sha256, output_sha256=output_sha256,
            )

    def _abandon(self, run_id: str, status: str, reason: str) -> None:
        with self.db.write() as s:
            s.execute(delete(Event).where(Event.run_id == run_id))
            s.execute(delete(SourceFileRow).where(SourceFileRow.run_id == run_id))
            run = s.get(ParserRun, run_id)
            run.status, run.error, run.finished_at = status, reason, utcnow()
            run.event_count = 0

    def recover(self) -> None:
        with self.db.read() as s:
            left = list(s.scalars(select(ParserRun.id).where(ParserRun.status.in_(ACTIVE))))
        for run_id in left:
            self._abandon(run_id, "interrupted", "RELICTRA stopped before this finished.")
