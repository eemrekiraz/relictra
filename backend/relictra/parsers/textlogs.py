"""Two plain text files: what the compatibility assistant of Windows 11 noted about programs, and
the commands typed into PowerShell.

The first was described by Andrew Rathbun and Lucas Gonzalez. PowerShell writes its history through
the module PSReadLine, without times.
"""

import re
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from .base import About, ParsedEvent, ParseIssue
from .shell import compact, stamped
from .times import ParsedTime, Stamp

LAUNCHED = (
    "The last time that Windows noted a start of this program from Explorer. Earlier starts are "
    "not kept."
)
NOTED = "When Windows noted the end of the program."
FIELDS = ("path", "description", "vendor", "file_version", "program_id", "note")


def _moment(text: str) -> Stamp:
    wall = datetime.strptime(text, "%Y-%m-%d %H:%M:%S.%f")
    note = "The file does not name a time zone. Windows writes these times in UTC."
    return Stamp(text, ParsedTime(wall.replace(tzinfo=UTC), "ms", "utc_in_record", note))


class PcaParser:
    id = "pca"
    version = "1"
    engine = "relictra"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        data = path.read_bytes()
        wide = b"\0" in data[:4]
        text = data.decode("utf-16-le" if wide else "utf-8", "replace").lstrip("\ufeff")
        for n, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            parts = line.split("|")
            try:
                if len(parts) == 2:
                    stamp, payload, meaning = _moment(parts[1]), {"path": parts[0]}, LAUNCHED
                else:
                    stamp, meaning = _moment(parts[0]), NOTED
                    payload = dict(zip(FIELDS, parts[2:], strict=False))
            except ValueError:
                yield ParseIssue(f"line {n}", "The line has no time that can be read.", "skipped")
                continue
            note = f" ({payload['note']})" if payload.get("note") else ""
            yield ParsedEvent(
                f"line {n}",
                "program.run",
                f"Program ran: {payload.get('path') or 'unknown'}{note}",
                compact(payload),
                computer=about.computer,
                **stamped(stamp, meaning),
            )


class PowerShellHistoryParser:
    id = "powershell_history"
    version = "1"
    engine = "relictra"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        text = path.read_bytes().decode("utf-8-sig", "replace")
        start, command = 0, ""
        for n, line in enumerate(re.split(r"\r?\n", text), 1):
            start = start or n
            command += line
            if line.endswith("`"):  # goes on in the next line
                command = command[:-1] + "\n"
                continue
            if command.strip():
                yield ParsedEvent(
                    f"line {start}",
                    "command.typed",
                    f"Typed into PowerShell: {command}",
                    {"command": command, "line": start},
                    computer=about.computer,
                    user_name=about.user_name,
                    user_sid=about.user_sid,
                )
            start, command = 0, ""
