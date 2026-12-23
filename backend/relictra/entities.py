"""What events name: accounts, computers, files, devices and so on, and when two names are one."""

import ipaddress
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

NOBODY = "S-1-0-0"
WELL_KNOWN = {
    "S-1-5-7": "ANONYMOUS LOGON", "S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE",
    "S-1-5-20": "NETWORK SERVICE",
}
# Issued per domain, computer or cloud directory. Every other SID means the same everywhere.
ISSUED = ("S-1-5-21-", "S-1-12-1-")
# Last part of a domain SID that Microsoft reserves for a group
GROUP_RIDS = {
    "512": "Domain Admins", "513": "Domain Users", "514": "Domain Guests",
    "515": "Domain Computers", "516": "Domain Controllers", "518": "Schema Admins",
    "519": "Enterprise Admins", "520": "Group Policy Creator Owners",
}


@dataclass(frozen=True)
class Record:
    """One event, reduced to what the rules read."""

    key: str
    evidence: str
    event_type: str
    code: str | None
    provider: str | None
    channel: str | None
    computer: str | None
    record_id: str | None
    time: datetime | None
    user_name: str | None
    user_sid: str | None
    data: dict
    content: str = ""  # hash of the whole record, to compare copies

    def get(self, name: str) -> str | None:
        value = self.data.get(name)
        if value is None or isinstance(value, (dict, list)):
            return None
        value = str(value).strip()
        return None if value in ("", "-") else value

    def number(self, name: str) -> int | None:
        try:
            return int(self.get(name) or "", 0)
        except ValueError:
            return None


@dataclass
class Draft:
    """A finding of one rule, before it gets its number."""

    rule: str
    basis: str
    title: str
    explanation: str
    records: list[tuple[Record, str]]


# Every Windows has these, so a path without a drive letter means the Windows drive.
ON_WINDOWS_DRIVE = re.compile(
    r"^(?:[a-z]:)?\\(windows|program files|program files \(x86\)|programdata|users)(?=\\)"
)


def path_key(name: str) -> str:
    """One key for the ways Windows writes the same path."""
    key = name.casefold().replace("/", "\\")
    key = key.removeprefix("\\??\\").removeprefix("\\\\?\\")
    key = re.sub(r"^(%systemroot%|\\?systemroot)(?=\\)", r"\\windows", key)
    if re.match(r"^(windows|program files|program files \(x86\)|programdata|users)\\", key):
        key = f"\\{key}"
    # Windows sits on C: almost always. Another letter is kept, as it can be another Windows.
    return re.sub(r"^c:(?=\\)", "", key) if ON_WINDOWS_DRIVE.match(key) else key


@dataclass
class Cited:
    key: str
    role: str = ""


@dataclass
class Entity:
    kind: str
    name: str
    identifier: str | None
    built_in: bool
    names: list[str]
    events: list[Cited]
    first: datetime | None
    last: datetime | None
    seq: int = 0


# Entities


@dataclass
class _Seen:
    names: Counter = field(default_factory=Counter)
    times: dict[str, datetime | None] = field(default_factory=dict)  # event key to time
    identifier: str | None = None
    built_in: bool = False


Id = tuple[str, str]  # kind and a key that is unique within the investigation


class Entities:
    def __init__(self):
        self.seen: dict[Id, _Seen] = defaultdict(_Seen)
        self.sids_by_name: dict[str, set[Id]] = defaultdict(set)

    def add(self, kind: str, key: str, name: str, record: Record) -> Id:
        id_ = (kind, key)
        seen = self.seen[id_]
        seen.names[name] += 1
        seen.times[record.key] = record.time
        return id_

    def computer(self, r: Record) -> Id | None:
        return self.add("computer", r.computer.casefold(), r.computer, r) if r.computer else None

    def account(self, r: Record, name: str | None, sid: str | None) -> Id | None:
        sid = None if sid == NOBODY else sid
        here = r.computer or "unknown computer"
        # A bare name means something only on the computer that wrote it.
        by_name = name and "name:" + (name if "\\" in name else f"{here}\\{name}").casefold()
        if sid is None:
            return self.add("account", by_name, name, r) if name else None
        if sid.startswith(ISSUED):
            id_ = self.add("account", sid, name or sid, r)
        else:
            shown = WELL_KNOWN.get(sid) or name or sid
            id_ = self.add("account", f"{sid}@{here.casefold()}", f"{shown} ({here})", r)
            self.seen[id_].built_in = True
        self.seen[id_].identifier = sid
        if by_name:
            self.sids_by_name[by_name].add(id_)
        return id_

    def side(self, r: Record, side: str, sid: str = "UserSid") -> Id | None:
        name, domain = r.get(f"{side}UserName"), r.get(f"{side}DomainName")
        return self.account(
            r, f"{domain}\\{name}" if name and domain else name, r.get(side + sid)
        )

    def address(self, r: Record, field_: str) -> Id | None:
        try:
            address = ipaddress.ip_address(r.get(field_) or "")
        except ValueError:
            return None
        address = getattr(address, "ipv4_mapped", None) or address
        if address.is_loopback or address.is_unspecified:
            return None
        return self.add("address", str(address), str(address), r)

    def local(self, kind: str, r: Record, name: str | None) -> Id | None:
        """Something that exists on one computer: a program, file, service, task or device."""
        if not name:
            return None
        return self.add(kind, f"{(r.computer or '').casefold()}|{path_key(name)}", name, r)

    def device(self, r: Record, name: str | None, serial: str | None) -> Id | None:
        """A serial number stays with the device, on whichever computer it is seen."""
        if not serial:
            return self.local("device", r, name)
        id_ = self.add("device", f"serial:{serial.casefold()}", name or serial, r)
        self.seen[id_].identifier = serial
        return id_

    def anywhere(self, kind: str, r: Record, name: str | None) -> Id | None:
        """Something with one name for all computers: a website or a network."""
        return self.add(kind, name.casefold(), name, r) if name else None

    def group(self, r: Record) -> Id | None:
        sid, name, domain = r.get("TargetSid"), r.get("TargetUserName"), r.get("TargetDomainName")
        if not (sid or name):
            return None
        shown = f"{domain}\\{name}" if name and domain else name or sid
        if sid and sid.startswith(ISSUED):
            id_ = self.add("group", sid, shown, r)
        else:
            where = r.computer or "unknown computer"
            id_ = self.add("group", f"{sid or shown}@{where}".casefold(), f"{shown} ({where})", r)
        self.seen[id_].identifier = sid
        return id_

    def member(self, r: Record) -> Id | None:
        """Groups can be members of groups. Only reserved numbers tell that from the SID alone."""
        sid = r.get("MemberSid")
        if sid and sid.startswith("S-1-5-21-") and (name := GROUP_RIDS.get(sid.split("-")[-1])):
            id_ = self.add("group", sid, f"{name} ({sid})", r)
            self.seen[id_].identifier = sid
            return id_
        return self.account(r, r.get("MemberName"), sid)

    def settle(self) -> Callable[[Id], Id]:
        """Joins a bare name to a SID when the records tie that name to exactly one SID."""
        moved: dict[Id, Id] = {}
        for name, sids in self.sids_by_name.items():
            id_ = ("account", name)
            if len(sids) == 1 and id_ in self.seen:
                target = moved[id_] = next(iter(sids))
                loose, kept = self.seen.pop(id_), self.seen[target]
                kept.times.update(loose.times)
                if not kept.built_in:
                    kept.names.update(loose.names)
        return lambda id_: moved.get(id_, id_)
