"""Makes reports: a page that stands on its own, and a PDF printed from it.

A report is a copy of what was known when it was made. Its files are never written again, and
their SHA-256 values are kept in the database and in the activity log. It holds what the analyst
chose: marked events, accepted statements of the model and, if wanted, the results of the fixed
rules. Each of them leads to the original records it rests on, which are part of the report.
"""

import hashlib
import json
import re
import shutil
from collections import Counter, defaultdict
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from jinja2 import Environment, FileSystemLoader, StrictUndefined
from markupsafe import Markup
from sqlalchemy import func, select

from . import __version__, audit, pdf
from .analysis import AnalysisService
from .db import Database
from .errors import AppError, not_found
from .evidence import TOOL, EvidenceService
from .extraction import ACTIVE, clean
from .formats import CATALOGUE
from .gaps import find_gaps
from .models import (
    AuditEntry,
    Case,
    Citation,
    ClaimEvidence,
    ClaimRow,
    ConnectionRow,
    Event,
    EventMark,
    Evidence,
    Inquiry,
    InquiryEvent,
    ParserRun,
    Report,
    SourceFileRow,
    utcnow,
)
from .query import current_events
from .schemas import ReportIn
from .storage import Cancelled, hash_file

MAX_GROUPS = 60
EVENTS_PER_GROUP = 8
RECORD_CHARACTERS = 6000

KINDS = (
    ("answer", "Answers"),
    ("observation", "What records state"),
    ("interpretation", "What they may mean"),
    ("hypothesis", "Possible explanations"),
)
BASIS = {
    "recorded": "Stated in one record", "matched": "Same identifier or path",
    "timing": "Timing only", "conflict": "Conflict",
}
TIME_BASIS = {
    "utc_in_record": "The record states this time in UTC.",
    "offset_in_record": "The record states its own UTC offset.",
    "epoch_utc": "The record counts time from 1970 in UTC.",
    "assumed_zone": "The record has no zone. The zone the analyst chose was applied.",
    "unknown_zone": "The record has no zone and none was chosen, so its place in time is unknown.",
}
INTEGRITY = {
    "verified": "matches", "mismatch": "does not match", "missing": "is missing",
    "error": "could not be read",
}

# Characters that are not seen but change what is seen, such as the one that makes
# "invoice[U+202E]fdp.exe" look like a PDF
_HIDDEN = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]"
)


def visible(value):
    if isinstance(value, str) and not isinstance(value, Markup):
        return _HIDDEN.sub(lambda m: f"[U+{ord(m.group()):04X}]", value)
    return value


def _paragraphs(text: str) -> list[str]:
    return [p for p in re.split(r"\n\s*\n", text.replace("\r\n", "\n").strip()) if p]


def _short_json(value, most: int = 600) -> str:
    text = json.dumps(value, ensure_ascii=False)
    return text if len(text) <= most else f"{text[:most]} (shortened)"


def _size(size: int) -> str:
    value, unit = float(size), "bytes"
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            break
        value /= 1024
    return f"{size:,} bytes" if unit == "bytes" else f"{value:,.1f} {unit} ({size:,} bytes)"


_pages = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates"), autoescape=True,
    finalize=visible, undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True,
)
_pages.filters.update(paragraphs=_paragraphs, size=_size)


class _Clock:
    def __init__(self, zone: str):
        self.name, self.zone = zone, ZoneInfo(zone)

    def __call__(self, moment: datetime | None) -> str:
        if moment is None:
            return "Time not known"
        local = moment.astimezone(self.zone)
        offset = local.strftime("%z")
        return f"{local:%Y-%m-%d %H:%M:%S} UTC{offset[:3]}:{offset[3:5]}"


class ReportService:
    def __init__(
        self, db: Database, analysis: AnalysisService, evidence: EvidenceService, root: Path,
        browser: Path | None = None,
    ):
        self.db, self.analysis, self.evidence = db, analysis, evidence
        self.root, self.browser = root, browser

    def prepare(self, case_id: str, wanted: ReportIn, actor: str) -> tuple[Report, int]:
        """The numbered report, and how many bytes will be read for it."""
        with self.db.write() as s:
            case = s.get(Case, case_id)
            if case is None:
                raise not_found("The investigation")
            if s.scalar(
                select(Report.id).where(Report.case_id == case_id, Report.status.in_(ACTIVE))
            ):
                raise AppError(409, "already_running", "Another report is being made.")
            count = s.scalar(
                select(func.count()).select_from(Report).where(Report.case_id == case_id)
            )
            size = s.scalar(
                select(func.coalesce(func.sum(Evidence.size), 0))
                .where(Evidence.case_id == case_id)
            )
            report = Report(
                case_id=case_id, number=f"{case.number}-R{count + 1}", title=clean(wanted.title),
                options=clean(wanted.model_dump()), status="queued", tool=TOOL, created_by=actor,
            )
            s.add(report)
        return report, int(size) if wanted.verify else 0

    def execute(
        self, report: Report, progress: Callable[[int], None], cancelled: Callable[[], bool]
    ) -> None:
        try:
            self._update(report.id, status="running")
            self._make(report, progress, cancelled)
        except Cancelled:
            self._close(report, "cancelled", "Cancelled by the analyst.")
            raise
        except AppError as error:
            self._close(report, "failed", error.message)
            raise
        except Exception as error:
            self._close(report, "failed", f"{type(error).__name__}: {error}")
            raise

    def _make(self, report: Report, progress, cancelled) -> None:
        if report.options["verify"]:
            with self.db.read() as s:
                ids = list(
                    s.scalars(
                        select(Evidence.id).where(Evidence.case_id == report.case_id)
                        .order_by(Evidence.label)
                    )
                )
            for id_ in ids:
                if cancelled():
                    raise Cancelled
                self.evidence.verify(id_, report.created_by, progress, "before_report")
        with self.db.read() as s:
            content = Content(s, report, self.analysis).build()
        page = _pages.get_template("report.html").render(content)
        folder = self.root / report.case_id / report.id
        folder.mkdir(parents=True)
        source, target = folder / "report.html", folder / "report.pdf"
        source.write_text(page, encoding="utf-8", newline="\n")
        note = self._print(source, target, cancelled) if report.options["pdf"] else ""
        if cancelled():
            raise Cancelled
        files = {"html": hash_file(source)}
        if target.exists():
            files["pdf"] = hash_file(target)
        for path in folder.iterdir():
            path.chmod(0o444)
        now = utcnow()
        with self.db.write() as s:
            row = s.get(Report, report.id)
            row.status, row.finished_at, row.pdf_note = "succeeded", now, note
            row.finding_count = content["finding_count"]
            for kind, file in files.items():
                setattr(row, f"{kind}_sha256", file.sha256)
                setattr(row, f"{kind}_size", file.size)
            audit.record(
                s, report.created_by, "report.created", case_id=report.case_id, at=now,
                report_id=report.id, number=report.number, title=report.title,
                finding_count=row.finding_count, html_sha256=row.html_sha256,
                pdf_sha256=row.pdf_sha256,
            )

    def _print(self, source: Path, target: Path, cancelled) -> str:
        """Why there is no PDF. Empty when there is one: the page itself is the report."""
        browser = pdf.find_browser(self.browser)
        if browser is None:
            return "No Edge or Chrome was found to print the PDF. Open the HTML file and print it."
        try:
            pdf.print_page(browser, source, target, cancelled)
        except pdf.PdfError as error:
            target.unlink(missing_ok=True)
            return str(error)
        return ""

    def read(self, id_: str, kind: str) -> tuple[Report, bytes]:
        with self.db.read() as s:
            report = s.get(Report, id_)
        if report is None or report.html_sha256 is None:
            raise not_found("The report")
        expected = getattr(report, f"{kind}_sha256")
        if expected is None:
            raise AppError(404, "no_pdf", report.pdf_note or "This report was made without a PDF.")
        try:
            content = (self.root / report.case_id / id_ / f"report.{kind}").read_bytes()
        except OSError as error:
            raise AppError(
                410, "report_missing", "The file of this report is no longer on disk."
            ) from error
        if hashlib.sha256(content).hexdigest() != expected:
            raise AppError(
                409, "report_changed",
                "The file on disk is no longer the one RELICTRA wrote, so it is not shown.",
            )
        return report, content

    def _update(self, id_: str, **values) -> None:
        with self.db.write() as s:
            row = s.get(Report, id_)
            for key, value in values.items():
                setattr(row, key, value)

    def _close(self, report: Report, status: str, reason: str) -> None:
        shutil.rmtree(self.root / report.case_id / report.id, ignore_errors=True)
        self._update(report.id, status=status, error=clean(reason), finished_at=utcnow())

    def recover(self) -> None:
        with self.db.read() as s:
            left = list(s.scalars(select(Report).where(Report.status.in_(ACTIVE))))
        for report in left:
            self._close(report, "interrupted", "RELICTRA stopped before this finished.")


class Content:
    """Everything the page shows, read from one state of the database."""

    def __init__(self, session, report: Report, analysis: AnalysisService):
        self.s, self.report, self.analysis = session, report, analysis
        self.case = session.get(Case, report.case_id)
        self.when = _Clock(self.case.timezone)
        self.keys: dict[str, None] = {}  # events that the report cites

    def build(self) -> dict:
        state = self.analysis.state(self.s, self.case.id)
        evidence = self._evidence()
        marks = list(
            self.s.scalars(select(EventMark).where(EventMark.case_id == self.case.id))
        )
        claims, inquiries = self._claims()
        groups, group_count = self._groups(state)
        for mark in marks:
            self.keys[mark.event_key] = None
        records = self._records({e["row"].id: e["row"] for e in evidence})
        far = datetime.max.replace(tzinfo=UTC)

        def place(mark):
            event = records.get(mark.event_key)
            return (event and event["event"].time_utc) or far, mark.event_key

        chain = audit.verify_chain(self.s)
        activity = list(
            self.s.scalars(
                select(AuditEntry).where(AuditEntry.case_id == self.case.id)
                .order_by(AuditEntry.seq)
            )
        ) if self.report.options["activity"] else []
        return {
            "version": __version__, "report": self.report, "case": self.case, "when": self.when,
            "options": self.report.options, "made_at": utcnow(), "evidence": evidence,
            "warnings": self._warnings(evidence, state, chain),
            "marks": sorted(marks, key=place), "kinds": KINDS, "claims": claims,
            "claim_count": sum(map(len, claims.values())), "inquiries": inquiries,
            "groups": groups, "group_count": group_count, "basis": BASIS, "state": state,
            "events_per_group": EVENTS_PER_GROUP,
            "gaps": find_gaps(self.s, self.case.id), "records": records,
            "time_basis": TIME_BASIS, "integrity": INTEGRITY, "chain": chain,
            "activity": activity, "json": _short_json,
            "finding_count": len(marks) + sum(map(len, claims.values())),
        }

    def _evidence(self) -> list[dict]:
        rows = self.s.execute(
            select(Evidence, ParserRun)
            .outerjoin(
                ParserRun, (ParserRun.evidence_id == Evidence.id) & ParserRun.is_current.is_(True)
            )
            .where(Evidence.case_id == self.case.id).order_by(Evidence.label)
        ).all()
        return [
            {"row": e, "run": run,
             "format": CATALOGUE[e.format].label if e.format in CATALOGUE else e.format}
            for e, run in rows
        ]

    def _warnings(self, evidence: list[dict], state: dict, chain: dict) -> list[str]:
        """What a reader must know before the findings."""
        found = []
        rows = [e["row"] for e in evidence]
        for e in rows:
            if e.integrity_status == "mismatch":
                found.append(f"The stored copy of {e.label}, {e.original_filename}, does not match "
                             "the SHA-256 value taken when it was added. It has been changed.")
            elif e.integrity_status != "verified":
                found.append(f"The stored copy of {e.label}, {e.original_filename}, "
                             f"{INTEGRITY.get(e.integrity_status, 'was not checked')}.")
            if e.acquisition_hash_match is False:
                found.append(f"{e.label}, {e.original_filename}, does not match the SHA-256 value "
                             "stated for it when it was collected.")
        if made_up := [e.label for e in rows if e.synthetic]:
            found.append(f"{', '.join(made_up)}: made-up test data, not evidence.")
        if rows and not self.report.options["verify"]:
            found.append("The stored files were not checked again for this report.")
        if state["stale"]:
            found.append("Events have changed since connections were last looked for, so groups "
                         "of linked events and answers of the model can be out of date.")
        if not chain["valid"]:
            found.append(f"The activity log has been altered at entry {chain['first_bad_seq']}. "
                         "What it says about this investigation cannot be relied on.")
        return found

    def _claims(self) -> tuple[dict[str, list[dict]], dict]:
        """Accepted statements by kind, and what became of the others."""
        asked = {
            i.id: i for i in self.s.scalars(
                select(Inquiry).where(
                    Inquiry.case_id == self.case.id, Inquiry.status == "succeeded"
                ).order_by(Inquiry.started_at)
            )
        }
        rows = list(
            self.s.scalars(
                select(ClaimRow).where(
                    ClaimRow.inquiry_id.in_(list(asked)), ClaimRow.kind.in_([k for k, _ in KINDS])
                )
            )
        )
        order = {id_: n for n, id_ in enumerate(asked)}
        rows.sort(key=lambda c: (order[c.inquiry_id], c.seq))
        cited, given = defaultdict(list), {}
        for r in self.s.scalars(
            select(ClaimEvidence).where(ClaimEvidence.inquiry_id.in_(list(asked)))
            .order_by(ClaimEvidence.claim_seq, ClaimEvidence.position)
        ):
            cited[r.inquiry_id, r.claim_seq].append(r)
        for g in self.s.scalars(
            select(InquiryEvent).where(InquiryEvent.inquiry_id.in_(list(asked)))
        ):
            given[g.inquiry_id, g.event_key] = g.text
        kept = defaultdict(list)
        for c in rows:
            if c.review != "accepted":
                continue
            records = cited[c.inquiry_id, c.seq]
            self.keys.update(dict.fromkeys(r.event_key for r in records))
            others = Counter(
                o.review or "not decided" for o in rows
                if c.kind == o.kind == "hypothesis" and o.inquiry_id == c.inquiry_id and o is not c
            )
            kept[c.kind].append({
                "row": c, "question": asked[c.inquiry_id].question, "others": others,
                "model": asked[c.inquiry_id].model,
                "supports": [r for r in records if r.stance == "supports"],
                "against": [r for r in records if r.stance == "against"],
                "as_given": {r.event_key: given.get((c.inquiry_id, r.event_key), "")
                             for r in records},
            })
        reviews = Counter(c.review or "not decided" for c in rows)
        models = dict.fromkeys(
            (i.model, i.model_digest, i.engine, i.prompt_version) for i in asked.values()
        )
        return kept, {"count": len(asked), "reviews": reviews, "models": list(models)}

    def _groups(self, state: dict) -> tuple[list[dict], int]:
        analysis = state["current"]
        if analysis is None or not self.report.options["connections"]:
            return [], 0
        rows = list(
            self.s.scalars(
                select(ConnectionRow).where(ConnectionRow.analysis_id == analysis.id)
                .order_by(ConnectionRow.seq).limit(MAX_GROUPS)
            )
        )
        cited = defaultdict(list)
        for c in self.s.scalars(
            select(Citation).where(
                Citation.analysis_id == analysis.id, Citation.owner == "connection",
                Citation.owner_seq.in_([r.seq for r in rows]),
                Citation.position < EVENTS_PER_GROUP,
            ).order_by(Citation.owner_seq, Citation.position)
        ):
            cited[c.owner_seq].append(c)
            self.keys[c.event_key] = None
        return [{"row": r, "events": cited[r.seq]} for r in rows], analysis.connection_count

    def _records(self, evidence: dict[str, Evidence]) -> dict[str, dict]:
        """The cited events with their original records, numbered R1, R2, ... in time order."""
        far = datetime.max.replace(tzinfo=UTC)
        rows = {
            e.event_key: e for e in self.s.scalars(
                current_events().where(
                    Event.case_id == self.case.id, Event.event_key.in_(list(self.keys))
                )
            )
        }
        inner = {
            (f.run_id, f.seq): f for f in self.s.scalars(
                select(SourceFileRow).where(
                    SourceFileRow.run_id.in_({e.run_id for e in rows.values()})
                )
            )
        }
        ordered = sorted(
            rows.values(), key=lambda e: (e.time_utc or far, evidence[e.evidence_id].label, e.seq)
        )
        found = {}
        for n, e in enumerate(ordered, 1):
            text = json.dumps(e.payload, indent=2, ensure_ascii=False)
            found[e.event_key] = {
                "ref": f"R{n}", "event": e, "evidence": evidence[e.evidence_id],
                "file": inner.get((e.run_id, e.file_seq)),
                "text": text[:RECORD_CHARACTERS],
                "length": len(text) if len(text) > RECORD_CHARACTERS else None,
                "shown": RECORD_CHARACTERS,
            }
        return found
