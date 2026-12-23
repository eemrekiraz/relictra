from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from .times import ParsedTime


@dataclass
class ParsedEvent:
    """One record, in the shape every parser shares. Unknown fields stay None."""

    locator: str
    event_type: str
    summary: str
    payload: dict
    time_raw: str | None = None
    time: ParsedTime | None = None
    time_meaning: str = ""
    record_id: str | None = None
    event_code: str | None = None
    provider: str | None = None
    channel: str | None = None
    computer: str | None = None
    user_name: str | None = None
    user_sid: str | None = None


@dataclass
class ParseIssue:
    """ "skipped": the record could not be read. "warning": it was kept, but something is off.
    "note": nothing is wrong, but the analyst should know."""

    locator: str
    message: str
    kind: str = "warning"


@dataclass
class SourceFile:
    """A file that was read from inside an image or archive. The events after it came from it."""

    path: str
    size: int
    sha256: str
    parser: str
    modified: str | None = None
    note: str = ""


class ParseFailure(Exception):
    """The file as a whole cannot be read. The message is shown to the analyst."""


@dataclass
class About:
    """What is known about a file besides its content."""

    filename: str = ""
    segments: list[Path] = field(default_factory=list)  # the later parts of a split image
    work: Path | None = None  # where working copies may be written
    cancelled: Callable[[], bool] = lambda: False
    computer: str | None = None  # the computer the file comes from, when the image says so
    zone: str | None = None  # the time zone of that computer
    user_name: str | None = None  # whose profile the file was in
    user_sid: str | None = None
    names: dict[str, str] = field(default_factory=dict)  # account names by SID
    drive: str = ""  # "C:\\" when the image says which letter the volume had
    folder: Callable[[int, int], str | None] | None = None  # finds a folder by its number


Item = ParsedEvent | ParseIssue | SourceFile


class Parser(Protocol):
    id: str
    version: str
    engine: str

    def parse(self, path: Path, config: dict, about: About) -> Iterator[Item]: ...


@dataclass
class Fields:
    columns: list[str]
    rows: list[list[str]]
    suggestion: dict = field(default_factory=dict)
