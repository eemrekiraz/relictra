from datetime import datetime
from typing import Annotated, Literal
from zoneinfo import ZoneInfo

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

from .parsers import ENCODINGS

Priority = Literal["low", "medium", "high", "critical"]
CaseStatus = Literal["open", "in_review", "closed", "archived"]


def _timezone(value: str) -> str:
    try:
        ZoneInfo(value)
    except Exception as error:  # zoneinfo raises several types for bad names
        raise ValueError("unknown time zone; use an IANA name such as Europe/Istanbul") from error
    return value


def _timestamp_with_offset(value: str) -> str:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise ValueError("not an ISO 8601 date and time") from error
    if parsed.tzinfo is None:
        raise ValueError("the UTC offset is missing; without it the moment is ambiguous")
    return value


def Text(maximum: int):
    return Annotated[str, StringConstraints(strip_whitespace=True, max_length=maximum)]


def Required(maximum: int):
    return Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=maximum)
    ]


TimeZone = Annotated[str, AfterValidator(_timezone)]
OffsetTimestamp = Annotated[str, Field(max_length=64), AfterValidator(_timestamp_with_offset)]
Sha256 = Annotated[
    str, StringConstraints(strip_whitespace=True, to_lower=True, pattern=r"^[0-9a-fA-F]{64}$")
]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SettingsIn(Input):
    analyst_name: Required(100)


class ModelIn(Input):
    model: Required(200)


class QuestionIn(Input):
    question: Required(1000)


class ReviewIn(Input):
    decision: Literal["accepted", "dismissed"] | None
    note: Text(2000) = ""


class MarkIn(Input):
    note: Text(2000) = ""


class ReportIn(Input):
    title: Required(200) = "Investigation report"
    summary: Text(20_000) = ""  # the analyst's own words
    connections: bool = True  # results of the fixed rules
    activity: bool = False
    verify: bool = True  # hash every stored file again first
    pdf: bool = True


class CaseIn(Input):
    title: Required(200)
    description: Text(10_000) = ""
    investigation_type: Text(100) = ""
    evidence_source: Text(200) = ""
    operating_system: Text(100) = ""
    priority: Priority = "medium"
    timezone: TimeZone = "UTC"


class CasePatch(Input):
    # Fields may be left out but not set to null, so no type here includes None.
    title: Required(200) = ""
    description: Text(10_000) = ""
    investigation_type: Text(100) = ""
    evidence_source: Text(200) = ""
    operating_system: Text(100) = ""
    priority: Priority = "medium"
    status: CaseStatus = "open"
    timezone: TimeZone = "UTC"


class Provenance(Input):
    """What the analyst states about the evidence. Left out means "not stated"."""

    source_description: Text(2000) | None = None
    source_timezone: TimeZone | None = None
    acquired_at: OffsetTimestamp | None = None
    acquired_by: Text(100) | None = None
    acquisition_tool: Text(200) | None = None
    expected_sha256: Sha256 | None = None
    notes: Text(10_000) | None = None
    synthetic: bool = False


class UploadMetadata(Provenance):
    filename: Annotated[str, Field(min_length=1, max_length=1000)]
    declared_size: Annotated[int, Field(ge=0)] | None = None
    source_modified_at: OffsetTimestamp | None = None


class PathImport(Provenance):
    path: Required(4000)


class Mapping(Input):
    """Which field of a CSV or JSON record means what."""

    read_as: Literal["csv", "json", "jsonl"] | None = None
    encoding: Literal[ENCODINGS] = "auto"
    time_column: Required(500) | None = None
    # "iso", an epoch unit, or a strptime pattern such as %d.%m.%Y %H:%M:%S
    time_format: Required(100) = "iso"
    time_zone: TimeZone | None = None
    type_column: Required(500) | None = None
    summary_column: Required(500) | None = None
    user_column: Required(500) | None = None
    computer_column: Required(500) | None = None


class ParseIn(Input):
    mapping: Mapping | None = None
    # For disk images, archives and file tables: every file, or only those that matter
    files: Literal["selected", "all"] = "selected"


class Output(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class CaseOut(Output):
    id: str
    number: str
    title: str
    description: str
    investigation_type: str
    evidence_source: str
    operating_system: str
    priority: Priority
    status: CaseStatus
    timezone: str
    created_by: str
    created_at: datetime
    updated_at: datetime
    evidence_count: int = 0


class EvidenceOut(Output):
    id: str
    case_id: str
    label: str
    synthetic: bool
    original_filename: str
    size: int
    sha256: str
    duplicate_of: str | None
    format: str
    format_confidence: str
    format_note: str
    parsing_status: str
    source_description: str | None
    source_timezone: str | None
    acquired_at: datetime | None
    acquired_at_original: str | None
    acquired_by: str | None
    acquisition_tool: str | None
    expected_sha256: str | None
    acquisition_hash_match: bool | None
    notes: str | None
    source_path: str | None
    source_modified_at: datetime | None
    ingest_method: str
    ingest_tool: str
    ingested_by: str
    ingested_at: datetime
    integrity_status: str
    last_verified_at: datetime
    event_count: int | None


class EvidencePage(BaseModel):
    items: list[EvidenceOut]
    total: int


class CheckOut(Output):
    id: str
    kind: str
    result: str
    expected_sha256: str
    actual_sha256: str | None
    actual_size: int | None
    error: str | None
    tool: str
    performed_by: str
    performed_at: datetime


class JobOut(Output):
    id: str
    kind: str
    status: str
    case_id: str
    evidence_id: str | None
    bytes_total: int
    bytes_done: int
    params: dict
    error: str | None
    created_by: str
    created_at: datetime
    finished_at: datetime | None


class AuditOut(Output):
    seq: int
    at: datetime
    actor: str
    os_account: str
    action: str
    case_id: str | None
    evidence_id: str | None
    details: dict
    app_version: str
    prev_hash: str
    entry_hash: str


class AuditPage(BaseModel):
    items: list[AuditOut]
    total: int


class RunOut(Output):
    id: str
    parser: str
    parser_version: str
    engine: str
    tool: str
    config: dict
    status: str
    is_current: bool
    input_sha256: str
    output_sha256: str | None
    event_count: int
    skipped_count: int
    warning_count: int
    file_count: int
    error: str | None
    started_by: str
    started_at: datetime
    finished_at: datetime | None


class IssueOut(Output):
    seq: int
    kind: str
    locator: str
    message: str


class SourceFileOut(Output):
    seq: int
    path: str
    size: int
    sha256: str
    parser: str
    modified: str | None
    note: str
    event_count: int


class EventOut(Output):
    seq: int
    event_key: str
    locator: str
    record_id: str | None
    duplicate_of: int | None
    event_type: str
    event_code: str | None
    provider: str | None
    channel: str | None
    computer: str | None
    user_name: str | None
    user_sid: str | None
    summary: str
    time_raw: str | None
    time_utc: datetime | None
    time_precision: str | None
    time_basis: str | None
    time_meaning: str
    time_note: str


class EventDetail(EventOut):
    payload: dict
    file: SourceFileOut | None = None  # the file inside the image or archive it came from


class EventPage(BaseModel):
    items: list[EventOut]
    total: int
    types: dict[str, int]


class AnalysisOut(Output):
    id: str
    rules_version: str
    tool: str
    status: str
    is_current: bool
    inputs: list[dict]
    output_sha256: str | None
    event_count: int
    entity_count: int
    relation_count: int
    connection_count: int
    error: str | None
    started_by: str
    started_at: datetime
    finished_at: datetime | None


class AnalysisState(BaseModel):
    current: AnalysisOut | None
    latest: AnalysisOut | None
    stale: bool  # the events are no longer the ones the current analysis read
    event_count: int


class EntityOut(Output):
    seq: int
    kind: str
    name: str
    identifier: str | None
    built_in: bool
    names: list[str]
    event_count: int
    first_at: datetime | None
    last_at: datetime | None


class RelationOut(Output):
    seq: int
    source: int
    verb: str
    target: int
    event_count: int
    first_at: datetime | None
    last_at: datetime | None


class Graph(BaseModel):
    nodes: list[EntityOut]
    relations: list[RelationOut]
    total: int  # entities that match, shown or not
    hidden_built_in: int


class ConnectionOut(Output):
    seq: int
    rule: str
    basis: str
    title: str
    explanation: str
    event_count: int
    first_at: datetime | None
    last_at: datetime | None


class ConnectionPage(BaseModel):
    items: list[ConnectionOut]
    total: int
    rules: dict[str, int]


class EvidenceRef(Output):
    label: str
    original_filename: str
    synthetic: bool
    integrity_status: str


class PlacedEvent(EventOut):
    case_id: str
    evidence_id: str


class CitedEvent(PlacedEvent):
    role: str


class CitationPage(BaseModel):
    items: list[CitedEvent]
    total: int
    evidence: dict[str, EvidenceRef]


class TimelinePage(BaseModel):
    items: list[PlacedEvent]
    total: int
    unplaced: int  # events that match but have no known time
    evidence: dict[str, EvidenceRef]


class Facets(BaseModel):
    types: dict[str, int]
    computers: dict[str, int]
    evidence: dict[str, int]


class Bucket(BaseModel):
    start: datetime
    count: int


class Histogram(BaseModel):
    seconds: int
    buckets: list[Bucket]  # only those that hold events


class EventMatches(BaseModel):
    items: list[PlacedEvent]
    total: int
    evidence: dict[str, EvidenceRef]


class SearchOut(BaseModel):
    cases: list[CaseOut]
    evidence: list[EvidenceOut]
    events: EventMatches


class ModelOut(Output):
    name: str
    size: int
    parameters: str
    quantization: str


class AiState(BaseModel):
    reachable: bool
    detail: str
    url: str
    local: bool  # whether the address is this computer
    models: list[ModelOut]
    selected: str | None


class Gap(BaseModel):
    id: str
    title: str
    explanation: str
    connection: int | None  # the rule result it comes from


class InquirySummary(Output):
    id: str
    question: str
    status: str
    error: str | None
    answerable: str | None
    model: str
    started_by: str
    started_at: datetime
    finished_at: datetime | None


class ClaimRecord(Output):
    label: str
    stance: str
    event_key: str


class ClaimOut(Output):
    seq: int
    kind: str
    title: str
    text: str
    confidence: str | None
    stated_confidence: str | None
    notes: list[str]
    review: str | None
    review_note: str
    reviewed_by: str | None
    reviewed_at: datetime | None
    records: list[ClaimRecord] = []


class GivenOut(Output):
    event_key: str
    reason: str
    text: str


class InquiryOut(InquirySummary):
    case_id: str
    model_digest: str
    engine: str
    address: str
    prompt_version: str
    options: dict
    plan: dict | None
    prompt: str | None
    output: str | None
    output_sha256: str | None
    refused: list[dict]
    counted: list[dict]
    second_look: list[dict]
    event_count: int
    given_count: int
    claims: list[ClaimOut] = []
    given: list[GivenOut] = []
    events: dict[str, PlacedEvent] = {}  # by key; one that is gone from the evidence is absent
    evidence: dict[str, EvidenceRef] = {}


class MarkOut(Output):
    event_key: str
    summary: str
    note: str
    marked_by: str
    marked_at: datetime
    event: PlacedEvent | None = None  # None when it is no longer among the extracted events


class ReportOut(Output):
    id: str
    case_id: str
    number: str
    title: str
    options: dict
    status: str
    error: str | None
    finding_count: int
    html_sha256: str | None
    html_size: int | None
    pdf_sha256: str | None
    pdf_size: int | None
    pdf_note: str
    created_by: str
    created_at: datetime
    finished_at: datetime | None


class ComparedEntity(Output):
    seq: int
    name: str
    identifier: str | None
    event_count: int
    first_at: datetime | None
    last_at: datetime | None


class SharedEntity(BaseModel):
    kind: str
    # identifier, address, private_address, name; different: one name, two identifiers
    basis: str
    a: ComparedEntity
    b: ComparedEntity


class SameFile(BaseModel):
    sha256: str
    filename: str
    a: str
    b: str


class SameRecord(BaseModel):
    a: PlacedEvent
    b: PlacedEvent


class SameRecords(BaseModel):
    items: list[SameRecord]
    total: int


class ComparedCase(BaseModel):
    id: str
    number: str
    title: str
    timezone: str
    analysis: Literal["current", "stale", "none"]
    event_count: int
    first_at: datetime | None
    last_at: datetime | None
    types: dict[str, int]


class Comparison(BaseModel):
    a: ComparedCase
    b: ComparedCase
    overlap_start: datetime | None
    overlap_end: datetime | None
    same_files: list[SameFile]
    same_records: SameRecords
    shared: list[SharedEntity]
    shared_total: int
