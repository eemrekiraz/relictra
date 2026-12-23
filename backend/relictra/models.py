from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import JSON, BigInteger, DateTime, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator


def new_id() -> str:
    return str(uuid4())


def utcnow() -> datetime:
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator):
    """Stores UTC and always returns an aware datetime. Refuses naive values."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("naive datetime: the UTC offset must be known")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value, dialect):
        return None if value is None else value.replace(tzinfo=UTC)


class Base(DeclarativeBase):
    type_annotation_map = {datetime: UTCDateTime}


class AppSetting(Base):
    __tablename__ = "app_settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


class Case(Base):
    __tablename__ = "cases"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    number: Mapped[str] = mapped_column(String(32), unique=True)
    title: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    investigation_type: Mapped[str] = mapped_column(String(100), default="")
    evidence_source: Mapped[str] = mapped_column(String(200), default="")
    operating_system: Mapped[str] = mapped_column(String(100), default="")
    priority: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), index=True)
    timezone: Mapped[str] = mapped_column(String(64))
    created_by: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class Evidence(Base):
    __tablename__ = "evidence"
    __table_args__ = (
        Index("ix_evidence_case_sha256", "case_id", "sha256"),
        UniqueConstraint("case_id", "label", name="uq_evidence_case_label"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id"))
    label: Mapped[str] = mapped_column(String(16))
    synthetic: Mapped[bool] = mapped_column(default=False)

    # What was received
    original_filename: Mapped[str] = mapped_column(Text)
    size: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    duplicate_of: Mapped[str | None] = mapped_column(ForeignKey("evidence.id"))

    # What the content looks like
    format: Mapped[str] = mapped_column(String(32), index=True)
    format_confidence: Mapped[str] = mapped_column(String(16))
    format_note: Mapped[str] = mapped_column(Text, default="")

    # Provenance as stated by the analyst. NULL means "not stated", never a guess.
    source_description: Mapped[str | None] = mapped_column(Text)
    source_timezone: Mapped[str | None] = mapped_column(String(64))
    acquired_at: Mapped[datetime | None]
    acquired_at_original: Mapped[str | None] = mapped_column(String(64))
    acquired_by: Mapped[str | None] = mapped_column(String(100))
    acquisition_tool: Mapped[str | None] = mapped_column(String(200))
    expected_sha256: Mapped[str | None] = mapped_column(String(64))
    notes: Mapped[str | None] = mapped_column(Text)

    # Provenance as observed by RELICTRA
    source_path: Mapped[str | None] = mapped_column(Text)
    source_modified_at: Mapped[datetime | None]
    ingest_method: Mapped[str] = mapped_column(String(16))
    ingest_tool: Mapped[str] = mapped_column(String(64))
    ingested_by: Mapped[str] = mapped_column(String(100))
    ingested_at: Mapped[datetime] = mapped_column(default=utcnow)

    integrity_status: Mapped[str] = mapped_column(String(16), index=True)
    last_verified_at: Mapped[datetime]
    event_count: Mapped[int | None]  # NULL until events have been extracted

    @property
    def acquisition_hash_match(self) -> bool | None:
        return None if self.expected_sha256 is None else self.expected_sha256 == self.sha256

    @property
    def parsing_status(self) -> str:
        from .formats import CATALOGUE

        entry = CATALOGUE.get(self.format)
        return entry.parsing if entry else "unsupported"


class IntegrityCheck(Base):
    """Append-only: database triggers refuse UPDATE and DELETE."""

    __tablename__ = "integrity_checks"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    result: Mapped[str] = mapped_column(String(16))
    expected_sha256: Mapped[str] = mapped_column(String(64))
    actual_sha256: Mapped[str | None] = mapped_column(String(64))
    actual_size: Mapped[int | None] = mapped_column(BigInteger)
    error: Mapped[str | None] = mapped_column(Text)
    tool: Mapped[str] = mapped_column(String(64))
    performed_by: Mapped[str] = mapped_column(String(100))
    performed_at: Mapped[datetime] = mapped_column(default=utcnow)


class AuditEntry(Base):
    """Append-only and hash-chained. See audit.py."""

    __tablename__ = "audit_entries"
    seq: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    at: Mapped[datetime]
    actor: Mapped[str] = mapped_column(String(100))
    os_account: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(64), index=True)
    case_id: Mapped[str | None] = mapped_column(String(36), index=True)
    evidence_id: Mapped[str | None] = mapped_column(String(36), index=True)
    details: Mapped[dict] = mapped_column(JSON)
    app_version: Mapped[str] = mapped_column(String(32))
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64))


class Job(Base):
    """Long work that must outlive one HTTP request, such as hashing a disk image."""

    __tablename__ = "jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    kind: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), index=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id"), index=True)
    evidence_id: Mapped[str | None] = mapped_column(ForeignKey("evidence.id"))
    bytes_total: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_done: Mapped[int] = mapped_column(BigInteger, default=0)
    params: Mapped[dict] = mapped_column(JSON)
    error: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]


class ParserRun(Base):
    """One attempt to extract events. Enough is recorded to repeat it and compare the output."""

    __tablename__ = "parser_runs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"), index=True)
    parser: Mapped[str] = mapped_column(String(32))
    parser_version: Mapped[str] = mapped_column(String(32))
    engine: Mapped[str] = mapped_column(String(64))
    tool: Mapped[str] = mapped_column(String(64))
    config: Mapped[dict] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), index=True)
    is_current: Mapped[bool] = mapped_column(default=False)
    input_sha256: Mapped[str] = mapped_column(String(64))
    output_sha256: Mapped[str | None] = mapped_column(String(64))
    event_count: Mapped[int] = mapped_column(default=0)
    skipped_count: Mapped[int] = mapped_column(default=0)
    warning_count: Mapped[int] = mapped_column(default=0)
    file_count: Mapped[int] = mapped_column(default=0, server_default="0")
    error: Mapped[str | None] = mapped_column(Text)
    started_by: Mapped[str] = mapped_column(String(100))
    started_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]


class ParseIssueRow(Base):
    __tablename__ = "parse_issues"
    run_id: Mapped[str] = mapped_column(ForeignKey("parser_runs.id"), primary_key=True)
    seq: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    kind: Mapped[str] = mapped_column(String(16))
    locator: Mapped[str] = mapped_column(Text)
    message: Mapped[str] = mapped_column(Text)


class SourceFileRow(Base):
    """A file that was read from inside an image or archive."""

    __tablename__ = "source_files"
    run_id: Mapped[str] = mapped_column(ForeignKey("parser_runs.id"), primary_key=True)
    seq: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    path: Mapped[str] = mapped_column(Text)
    size: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64))
    parser: Mapped[str] = mapped_column(String(64))
    modified: Mapped[str | None] = mapped_column(Text)
    note: Mapped[str] = mapped_column(Text)
    event_count: Mapped[int] = mapped_column(default=0)


class Event(Base):
    """A record read from evidence, in the shared shape. `event_key` stays the same when the
    same record is extracted again, so later findings can cite it."""

    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_case_time", "case_id", "time_utc"),
        Index("ix_events_evidence", "evidence_id"),
    )
    run_id: Mapped[str] = mapped_column(ForeignKey("parser_runs.id"), primary_key=True)
    seq: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    event_key: Mapped[str] = mapped_column(String(32), index=True)
    evidence_id: Mapped[str] = mapped_column(ForeignKey("evidence.id"))
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id"))
    locator: Mapped[str] = mapped_column(Text)
    record_id: Mapped[str | None] = mapped_column(String(64))
    duplicate_of: Mapped[int | None]
    file_seq: Mapped[int | None]  # which file of the image or archive it came from
    event_type: Mapped[str] = mapped_column(String(64))
    event_code: Mapped[str | None] = mapped_column(Text)
    provider: Mapped[str | None] = mapped_column(Text)
    channel: Mapped[str | None] = mapped_column(Text)
    computer: Mapped[str | None] = mapped_column(Text)
    user_name: Mapped[str | None] = mapped_column(Text)
    user_sid: Mapped[str | None] = mapped_column(Text)
    summary: Mapped[str] = mapped_column(Text)
    time_raw: Mapped[str | None] = mapped_column(Text)
    time_utc: Mapped[datetime | None]
    time_precision: Mapped[str | None] = mapped_column(String(8))
    time_basis: Mapped[str | None] = mapped_column(String(24))
    time_meaning: Mapped[str] = mapped_column(Text)
    time_note: Mapped[str] = mapped_column(Text)
    payload: Mapped[dict] = mapped_column(JSON)


class Analysis(Base):
    """One pass of the correlation rules over all events of an investigation."""

    __tablename__ = "analyses"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id"), index=True)
    rules_version: Mapped[str] = mapped_column(String(16))
    tool: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), index=True)
    is_current: Mapped[bool] = mapped_column(default=False)
    inputs: Mapped[list] = mapped_column(JSON)  # which parser runs were read
    output_sha256: Mapped[str | None] = mapped_column(String(64))
    event_count: Mapped[int] = mapped_column(default=0)
    entity_count: Mapped[int] = mapped_column(default=0)
    relation_count: Mapped[int] = mapped_column(default=0)
    connection_count: Mapped[int] = mapped_column(default=0)
    error: Mapped[str | None] = mapped_column(Text)
    started_by: Mapped[str] = mapped_column(String(100))
    started_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]


class EntityRow(Base):
    """An account, computer, file and so on that events name."""

    __tablename__ = "entities"
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"), primary_key=True)
    seq: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    kind: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(Text)
    identifier: Mapped[str | None] = mapped_column(Text)
    built_in: Mapped[bool]
    names: Mapped[list] = mapped_column(JSON)
    event_count: Mapped[int]
    first_at: Mapped[datetime | None]
    last_at: Mapped[datetime | None]


class RelationRow(Base):
    """What single records state about two entities."""

    __tablename__ = "relations"
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"), primary_key=True)
    seq: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    source: Mapped[int]
    verb: Mapped[str] = mapped_column(String(64))
    target: Mapped[int]
    event_count: Mapped[int]
    first_at: Mapped[datetime | None]
    last_at: Mapped[datetime | None]


class ConnectionRow(Base):
    """Events that a rule ties together, with the reason and how strong it is."""

    __tablename__ = "connections"
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"), primary_key=True)
    seq: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    rule: Mapped[str] = mapped_column(String(32))
    basis: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(Text)
    explanation: Mapped[str] = mapped_column(Text)
    event_count: Mapped[int]
    first_at: Mapped[datetime | None]
    last_at: Mapped[datetime | None]


class Citation(Base):
    """The events an entity, relation or connection rests on, by their lasting event key."""

    __tablename__ = "citations"
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"), primary_key=True)
    owner: Mapped[str] = mapped_column(String(12), primary_key=True)
    owner_seq: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    position: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    event_key: Mapped[str] = mapped_column(String(32))
    role: Mapped[str] = mapped_column(Text)


class Inquiry(Base):
    """One question put to a local model, with everything needed to see what it was given."""

    __tablename__ = "inquiries"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id"), index=True)
    analysis_id: Mapped[str] = mapped_column(ForeignKey("analyses.id"))
    question: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), index=True)
    error: Mapped[str | None] = mapped_column(Text)
    model: Mapped[str] = mapped_column(Text)
    model_digest: Mapped[str] = mapped_column(String(80))
    engine: Mapped[str] = mapped_column(Text)
    address: Mapped[str] = mapped_column(Text)
    prompt_version: Mapped[str] = mapped_column(String(16))
    options: Mapped[dict] = mapped_column(JSON)
    plan: Mapped[dict | None] = mapped_column(JSON)
    prompt: Mapped[str | None] = mapped_column(Text)
    output: Mapped[str | None] = mapped_column(Text)
    output_sha256: Mapped[str | None] = mapped_column(String(64))
    answerable: Mapped[str | None] = mapped_column(String(8))
    refused: Mapped[list] = mapped_column(JSON, default=list)
    counted: Mapped[list] = mapped_column(JSON, default=list)  # over all records, see tally.py
    second_look: Mapped[list] = mapped_column(JSON, default=list)  # see second.py
    event_count: Mapped[int] = mapped_column(default=0)  # events in the investigation
    given_count: Mapped[int] = mapped_column(default=0)  # of those, given to the model
    started_by: Mapped[str] = mapped_column(String(100))
    started_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]


class InquiryEvent(Base):
    """A record the model was given, by its lasting event key, as the text it saw."""

    __tablename__ = "inquiry_events"
    inquiry_id: Mapped[str] = mapped_column(ForeignKey("inquiries.id"), primary_key=True)
    position: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    event_key: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(String(16))
    text: Mapped[str] = mapped_column(Text)


class ClaimRow(Base):
    """A statement of the model that passed the checks in grounding.py. Never a finding by
    itself: `review` is what the analyst made of it."""

    __tablename__ = "claims"
    inquiry_id: Mapped[str] = mapped_column(ForeignKey("inquiries.id"), primary_key=True)
    seq: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    kind: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(Text)
    text: Mapped[str] = mapped_column(Text)
    confidence: Mapped[str | None] = mapped_column(String(8))
    stated_confidence: Mapped[str | None] = mapped_column(String(8))
    notes: Mapped[list] = mapped_column(JSON)
    review: Mapped[str | None] = mapped_column(String(16))
    review_note: Mapped[str] = mapped_column(Text, default="")
    reviewed_by: Mapped[str | None] = mapped_column(String(100))
    reviewed_at: Mapped[datetime | None]


class ClaimEvidence(Base):
    __tablename__ = "claim_evidence"
    inquiry_id: Mapped[str] = mapped_column(ForeignKey("inquiries.id"), primary_key=True)
    claim_seq: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    position: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    stance: Mapped[str] = mapped_column(String(8))  # supports, against
    label: Mapped[str] = mapped_column(String(8))
    event_key: Mapped[str] = mapped_column(String(32))


class EventMark(Base):
    """An event the analyst picked out for the report, by its lasting event key."""

    __tablename__ = "event_marks"
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id"), primary_key=True)
    event_key: Mapped[str] = mapped_column(String(32), primary_key=True)
    summary: Mapped[str] = mapped_column(Text)  # as marked, should the event be gone one day
    note: Mapped[str] = mapped_column(Text)
    marked_by: Mapped[str] = mapped_column(String(100))
    marked_at: Mapped[datetime]


class Report(Base):
    """A report as it was made. Its files are never written again; their hashes show it."""

    __tablename__ = "reports"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.id"), index=True)
    number: Mapped[str] = mapped_column(String(48), unique=True)
    title: Mapped[str] = mapped_column(String(200))
    options: Mapped[dict] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), index=True)
    error: Mapped[str | None] = mapped_column(Text)
    tool: Mapped[str] = mapped_column(String(64))
    finding_count: Mapped[int] = mapped_column(default=0)
    html_sha256: Mapped[str | None] = mapped_column(String(64))
    html_size: Mapped[int | None] = mapped_column(BigInteger)
    pdf_sha256: Mapped[str | None] = mapped_column(String(64))
    pdf_size: Mapped[int | None] = mapped_column(BigInteger)
    pdf_note: Mapped[str] = mapped_column(Text, default="")  # why there is no PDF
    created_by: Mapped[str] = mapped_column(String(100))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]
