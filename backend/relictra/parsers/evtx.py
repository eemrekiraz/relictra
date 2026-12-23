"""Windows event logs, read with the open-source `evtx` library (Rust, github.com/omerbenamram)."""

import json
import warnings
from collections.abc import Iterator
from importlib.metadata import version as package_version
from pathlib import Path

from evtx import PyEvtxParser

from .base import About, ParsedEvent, ParseFailure, ParseIssue
from .evtx_rules import RULES, Data
from .times import BadTime, parse_time

MAX_CONSECUTIVE_ERRORS = 10_000
NO_RECORD = 2**64 - 1


def _attributes(node) -> dict:
    return (node.get("#attributes") or {}) if isinstance(node, dict) else {}


def _text(node):
    return node.get("#text") if isinstance(node, dict) else node


def event_data(event: dict) -> Data:
    """EventData holds named values; UserData wraps them in one provider-specific element."""
    data = event.get("EventData")
    if not isinstance(data, dict):
        wrapped = event.get("UserData")
        inner = [v for v in wrapped.values() if isinstance(v, dict)] if isinstance(
            wrapped, dict
        ) else []
        data = inner[0] if inner else {}
    return Data({k: _text(v) for k, v in data.items() if not k.startswith("#")})


def _optional(value) -> str | None:
    return None if value is None or value == "" else str(value)


def _valid(header) -> bool:
    return header.major_version == 3 and header.header_size == 128


def _gap(first: int, last: int) -> ParseIssue:
    which = f"Record {first} is" if first == last else f"Records {first} to {last} are"
    return ParseIssue(
        f"record {first}", f"{which} absent from the file, or could not be read where they stood."
    )


def _check_structure(log: PyEvtxParser, header) -> Iterator[ParseIssue]:
    """The evtx library passes over blank blocks and wrong checksums without an error.
    An investigator needs to know about both."""
    if not _valid(header):
        yield ParseIssue("file header", "The file header is not a valid event log header.")
        return
    if not header.checksum_valid:
        yield ParseIssue("file header", "The file header does not match its own checksum.")
    if header.is_dirty:
        yield ParseIssue(
            "file header",
            "The log was still open when it was copied. This is normal for a running computer; "
            "the newest records may be missing.",
        )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)  # damaged blocks are reported on reading
        for block in log.chunks():
            if block.header_checksum_valid and block.events_checksum_valid:
                continue
            if block.first_event_record_id == NO_RECORD:
                yield ParseIssue(
                    f"block {block.number}",
                    "This block holds no records and does not match its checksum. "
                    "It is usually unused space.",
                )
            else:
                yield ParseIssue(
                    f"block {block.number}",
                    f"Records {block.first_event_record_id} to {block.last_event_record_id} do "
                    "not match the checksum Windows stored with them. They may be damaged or "
                    "altered.",
                )


class EvtxParser:
    id = "evtx"
    version = "1"
    engine = f"evtx {package_version('evtx')}"

    def parse(
        self, path: Path, config: dict, about: About = About()
    ) -> Iterator[ParsedEvent | ParseIssue]:
        try:
            log = PyEvtxParser(str(path))
            header = log.header
            yield from _check_structure(PyEvtxParser(str(path), skip_errors=True), header)
            records = iter(log.records_json())
        except (RuntimeError, OSError, ValueError) as error:
            raise ParseFailure(f"The event log cannot be opened: {error}") from error

        errors_in_a_row = 0
        previous = None
        while True:
            try:
                record = next(records)
            except StopIteration:
                break
            except (RuntimeError, OSError, ValueError) as error:
                errors_in_a_row += 1
                if errors_in_a_row > MAX_CONSECUTIVE_ERRORS:
                    raise ParseFailure("Too many damaged records in a row.") from error
                yield ParseIssue("unknown record", str(error), "skipped")
                continue
            number = record["event_record_id"]
            if previous is not None and number > previous + 1:
                yield _gap(previous + 1, number - 1)
            previous = number
            errors_in_a_row = 0
            locator = f"record {record['event_record_id']}"
            try:
                event, issue = self._event(locator, json.loads(record["data"]))
            except (ValueError, KeyError, TypeError, AttributeError) as error:
                yield ParseIssue(
                    locator, f"Unexpected structure: {type(error).__name__}: {error}", "skipped"
                )
                continue
            yield event
            if issue:
                yield issue

        expected = header.next_record_id - 1 if _valid(header) else 0
        if expected > (previous or 0):
            yield ParseIssue(
                "end of file",
                f"The file header expects records up to {expected}, "
                f"but the last one found is {previous or 'none'}.",
            )

    def _event(self, locator: str, payload: dict) -> tuple[ParsedEvent, ParseIssue | None]:
        event = payload["Event"]
        system = event["System"]
        provider = _optional(_attributes(system.get("Provider")).get("Name"))
        source = _optional(_attributes(system.get("Provider")).get("EventSourceName"))
        code = str(_text(system["EventID"]))
        data = event_data(event)

        rule = RULES.get((provider, code)) or RULES.get((source, code))
        user_name = user_sid = None
        if rule:
            user_name = data.account(rule.user) or data.get("User")
            user_sid = data.get(f"{rule.user}UserSid")
        else:
            user_name, user_sid = data.account("Subject"), data.get("SubjectUserSid")
        user_sid = user_sid or _optional(_attributes(system.get("Security")).get("UserID"))

        raw = _optional(_attributes(system.get("TimeCreated")).get("SystemTime"))
        time = issue = None
        try:
            time = parse_time(raw or "", "iso", "UTC")
        except BadTime as error:
            issue = ParseIssue(locator, f"No usable time: {error}")

        return (
            ParsedEvent(
                locator=locator,
                record_id=_optional(_text(system.get("EventRecordID"))),
                event_type=rule.event_type if rule else "windows.event",
                summary=(
                    rule.summary(data) if rule else f"Event {code} from {provider or 'no provider'}"
                ),
                payload=payload,
                time_raw=raw,
                time=time,
                time_meaning="When Windows recorded the event, by that computer's clock",
                event_code=code,
                provider=provider,
                channel=_optional(_text(system.get("Channel"))),
                computer=_optional(_text(system.get("Computer"))),
                user_name=user_name,
                user_sid=user_sid,
            ),
            issue,
        )
