"""Finds which records belong together, and why.

Input is the events of one investigation, output is entities, relations and connections. Nothing
here reads or changes evidence. Every result names the events it rests on, and says how strong the
link is:

- recorded: one record states it.
- matched:  several records share an identifier that Windows assigned.
- timing:   records are close in time. That alone is not a cause.
- conflict: records that should agree do not.
"""

import hashlib
import json
import re
from collections import defaultdict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from . import traces, unusual
from .entities import Cited, Draft, Entities, Entity, Id, Record

VERSION = "3"

FAILURES = 5
FAILURE_WINDOW = timedelta(minutes=10)
CLOCK_CHANGE = timedelta(minutes=1)
RESUMED = ("Microsoft-Windows-Kernel-Power", "107")
HARDWARE_CLOCK = "2"  # the reason that Windows gives

SECURITY = "Microsoft-Windows-Security-Auditing"
# Shared by everything the system itself runs, so they do not identify one session.
SHARED_LOGON_IDS = {0x0, 0x3E4, 0x3E5, 0x3E6, 0x3E7}


@dataclass
class Relation:
    source: int
    verb: str
    target: int
    events: list[Cited]
    first: datetime | None
    last: datetime | None
    seq: int = 0


@dataclass
class Connection:
    rule: str
    basis: str
    title: str
    explanation: str
    events: list[Cited]
    first: datetime | None
    last: datetime | None
    seq: int = 0


@dataclass
class Result:
    entities: list[Entity]
    relations: list[Relation]
    connections: list[Connection]

    def digest(self) -> str:
        """The same events and rules always give the same value."""
        out = hashlib.sha256()
        for item in (*self.entities, *self.relations, *self.connections):
            line = json.dumps(
                item, default=lambda o: o.isoformat() if isinstance(o, datetime) else vars(o),
                sort_keys=True,
            )
            out.update(line.encode())
        return out.hexdigest()


# Relations: what single records state


def _user(r: Record, e: Entities) -> Id | None:
    return e.account(r, r.get("User") or r.user_name, None)


def _logon(verb: str, verb_from: str):
    def read(r: Record, e: Entities):
        who = e.side(r, "Target")
        yield who, verb, e.computer(r)
        yield who, verb_from, e.address(r, "IpAddress")

    return read


def _account_change(verb: str):
    def read(r: Record, e: Entities):
        yield e.side(r, "Subject"), verb, e.side(r, "Target", "Sid")

    return read


def _member_added(r: Record, e: Entities):
    group = e.group(r)
    yield e.member(r), "was added to", group
    yield e.side(r, "Subject"), "added a member to", group


def _credentials(r: Record, e: Entities):
    yield e.side(r, "Subject"), "used the credentials of", e.side(r, "Target")


def _process(r: Record, e: Entities):
    sysmon = r.get("Image")
    program = e.local("program", r, r.get("NewProcessName") or sysmon)
    yield program, "ran on", e.computer(r)
    yield _user(r, e) if sysmon else e.side(r, "Subject"), "started", program
    parent = e.local("program", r, r.get("ParentProcessName") or r.get("ParentImage"))
    yield parent, "launched", program


def _file_access(r: Record, e: Entities):
    if r.get("ObjectType") != "File":
        return
    file = e.local("file", r, r.get("ObjectName"))
    yield e.side(r, "Subject"), "requested access to", file
    yield e.local("program", r, r.get("ProcessName")), "requested access to", file


def _file_created(r: Record, e: Entities):
    if r.get("drive_type"):  # a shortcut says when the file it leads to was created
        yield from traces.shortcut(r, e)
        return
    file = e.local("file", r, r.get("TargetFilename"))
    yield e.local("program", r, r.get("Image")), "created", file


def _service(r: Record, e: Entities):
    service = e.local("service", r, r.get("ServiceName"))
    yield service, "was installed on", e.computer(r)
    yield e.side(r, "Subject"), "installed", service


def _task(r: Record, e: Entities):
    task = e.local("task", r, r.get("TaskName"))
    yield task, "was created on", e.computer(r)
    who = e.side(r, "Subject") or e.account(r, r.get("UserContext"), None)
    yield who, "created", task


def _network(r: Record, e: Entities):
    yield e.local("program", r, r.get("Image")), "connected to", e.address(r, "DestinationIp")


def _session(verb: str, verb_from: str):
    def read(r: Record, e: Entities):
        who = _user(r, e)
        yield who, verb, e.computer(r)
        yield who, verb_from, e.address(r, "Address")

    return read


def _device(r: Record, e: Entities):
    name = r.get("DeviceDescription") or r.get("DeviceId")
    yield e.local("device", r, name), "was recognised by", e.computer(r)


def _on_computer(verb: str):
    def read(r: Record, e: Entities):
        yield e.side(r, "Subject"), verb, e.computer(r)

    return read


def _imported(r: Record, e: Entities):
    yield e.account(r, r.user_name, None), "appears in records from", e.computer(r)


RELATIONS: dict[str, Callable] = {
    "logon.success": _logon("logged on to", "logged on from"),
    "logon.failed": _logon("failed to log on to", "failed to log on from"),
    "logon.explicit_credentials": _credentials,
    "session.logon": _session("opened a session on", "opened a session from"),
    "session.reconnected": _session("reconnected to", "reconnected from"),
    "account.created": _account_change("created"),
    "account.enabled": _account_change("enabled"),
    "account.disabled": _account_change("disabled"),
    "account.deleted": _account_change("deleted"),
    "account.password_reset": _account_change("tried to reset the password of"),
    "group.member_added": _member_added,
    "process.created": _process,
    "file.access_attempt": _file_access,
    "file.handle_requested": _file_access,
    "file.created": _file_created,
    "service.installed": _service,
    "task.created": _task,
    "network.connection": _network,
    "device.recognised": _device,
    "log.cleared": _on_computer("cleared a log on"),
    "system.time_changed": _on_computer("changed the clock of"),
    "imported.record": _imported,
    **traces.RELATIONS,
}


# Connections: what several records show together


def _who(r: Record, side: str = "Target") -> str:
    name, domain = r.get(f"{side}UserName"), r.get(f"{side}DomainName")
    return (f"{domain}\\{name}" if domain and name else name) or r.get(
        f"{side}UserSid"
    ) or "an unnamed account"


def _is_boot(r: Record) -> bool:
    return r.event_type == "system.started" or (r.provider == SECURITY and r.code == "4608")


def sessions(records: list[Record]) -> Iterable[Draft]:
    """Logon IDs are unique on one computer until it restarts."""
    live: dict[tuple[str, int], Draft] = {}
    for r in records:
        here = (r.computer or "").casefold()
        if _is_boot(r):
            for key in [k for k in live if k[0] == here]:
                yield live.pop(key)
            continue
        if r.event_type == "logon.success":
            number = r.number("TargetLogonId")
            if number is None or number in SHARED_LOGON_IDS:
                continue
            key = (here, number)
            if key in live:
                yield live.pop(key)
            live[key] = Draft(
                "logon_session", "matched", f"Logon session of {_who(r)} on {r.computer}",
                f"These records carry the same logon ID, {hex(number)}. Windows gives each logon "
                "its own ID, which stays unique on that computer until it restarts.",
                [(r, "Logon")],
            )
            continue
        ends = r.event_type == "logon.ended"
        for name in ("TargetLogonId",) if ends else ("SubjectLogonId", "LogonId"):
            if (draft := live.get((here, r.number(name)))) is not None:
                draft.records.append((r, "Logoff" if ends else "During the session"))
                break
    yield from live.values()


def failures_then_logon(records: list[Record]) -> Iterable[Draft]:
    failures: dict[tuple[str, str], deque[Record]] = defaultdict(deque)
    for r in records:
        name = r.get("TargetUserName")
        if not name or r.event_type not in ("logon.failed", "logon.success"):
            continue
        waiting = failures[((r.computer or "").casefold(), name.casefold())]
        while waiting and r.time - waiting[0].time > FAILURE_WINDOW:
            waiting.popleft()
        if r.event_type == "logon.failed":
            waiting.append(r)
            continue
        if len(waiting) >= FAILURES:
            yield Draft(
                "failures_then_logon", "timing",
                f"{len(waiting)} failed logons, then a logon as {_who(r)} on {r.computer}",
                f"At least {FAILURES} failed logons for this name came within "
                f"{FAILURE_WINDOW.seconds // 60} minutes before a successful one. Password "
                "guessing looks like this, and so does a user or a service with an old password. "
                "The timing does not show which.",
                [*((f, "Failed logon") for f in waiting), (r, "Logon")],
            )
        waiting.clear()


def deleted_objects(records: list[Record]) -> Iterable[Draft]:
    """Event 4660 says that something was deleted, but not what. The handle tells."""
    named: dict[tuple, Record] = {}
    for r in records:
        handle, process = r.number("HandleId"), r.number("ProcessId")
        if not handle or process is None:
            continue
        key = ((r.computer or "").casefold(), process, handle)
        if r.event_type in ("file.handle_requested", "file.access_attempt") and r.get("ObjectName"):
            named[key] = r
        elif r.event_type == "file.object_deleted" and (opened := named.pop(key, None)):
            yield Draft(
                "deleted_object_named", "matched", f"Deleted: {opened.get('ObjectName')}",
                "The deletion record holds no name. The last record before it with the same "
                "handle and process on this computer names the object. Handles are reused, so "
                "check that no record between them is missing.",
                [(opened, "Names the object"), (r, "Deletion")],
            )


def new_accounts(records: list[Record]) -> Iterable[Draft]:
    roles = {
        "account.enabled": "Enabled", "account.disabled": "Disabled", "account.deleted": "Deleted",
        "account.password_reset": "Password reset", "group.member_added": "Added to a group",
    }
    live: dict[str, Draft] = {}
    for r in records:
        if r.event_type == "account.created" and (sid := r.get("TargetSid")):
            live[sid] = Draft(
                "new_account_activity", "matched",
                f"New account {_who(r)} on {r.computer}, and what followed",
                "These records name the same security identifier (SID). Only the first logon is "
                "listed; the timeline has the rest.",
                [(r, "Created")],
            )
            continue
        sid = r.get("MemberSid") or r.get("TargetSid") or r.get("TargetUserSid")
        if (draft := live.get(sid or "")) is None:
            continue
        if r.event_type in roles:
            draft.records.append((r, roles[r.event_type]))
        elif r.event_type == "logon.success" and all(role != "First logon"
                                                    for _, role in draft.records):
            draft.records.append((r, "First logon"))
    yield from (d for d in live.values() if len(d.records) > 1)


def _moment(text: str | None) -> datetime | None:
    try:
        value = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text or ""))
    except ValueError:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def clock_changes(records: list[Record]) -> Iterable[Draft]:
    changes: dict[tuple, list[Record]] = defaultdict(list)  # the same change stands in two logs
    woke: dict[str, list[datetime]] = defaultdict(list)
    for r in records:
        if (r.provider, r.code) == RESUMED and r.time:
            woke[(r.computer or "").casefold()].append(r.time)
        if r.event_type != "system.time_changed":
            continue
        old = _moment(r.get("PreviousTime") or r.get("OldTime"))
        new = _moment(r.get("NewTime"))
        if old is None or new is None or abs(new - old) < CLOCK_CHANGE:
            continue
        changes[(r.computer or "").casefold(), old, new].append(r)
    for (here, old, new), items in changes.items():
        # While a computer sleeps, only its hardware clock runs. Windows records that it
        # wakes, and then catches up.
        reasons = {reason for r in items if (reason := r.get("Reason"))}  # one log gives none
        if reasons == {HARDWARE_CLOCK} and any(
            abs(old - at) < CLOCK_CHANGE for at in woke[here]
        ):
            continue
        r, way = items[0], "forward" if new > old else "back"
        yield Draft(
            "clock_changed", "recorded",
            f"Clock of {r.computer} moved {way} {str(abs(new - old)).split('.')[0]}",
            "Times this computer recorded before and after this moment do not run on one scale. "
            "Starting up and time synchronisation also change the clock. Links that depend "
            "on the order of records can be missing around this moment.",
            [(r, "Clock change") for r in items],
        )


def cleared_logs(records: list[Record]) -> Iterable[Draft]:
    for r in records:
        if r.event_type == "log.cleared":
            yield Draft(
                "log_cleared", "recorded", f"Event log cleared on {r.computer}",
                "Earlier records of this log are gone from it. Their absence from the timeline "
                "does not mean that nothing happened.",
                [(r, "Log cleared")],
            )


CONNECTIONS = (
    sessions, failures_then_logon, deleted_objects, new_accounts, clock_changes, cleared_logs,
    *traces.CONNECTIONS,
)
RULES = (
    "logon_session", "failures_then_logon", "deleted_object_named", "new_account_activity",
    "clock_changed", "log_cleared", "same_records", "conflicting_records", *traces.RULES,
    *unusual.RULES,
)


def _overlaps(records: list[Record]) -> tuple[set[str], list[Draft]]:
    """Finds records that are present in more than one file. Returns the copies to leave out."""
    first: dict[tuple, Record] = {}
    copies: dict[tuple[str, str], list[Record]] = defaultdict(list)
    conflicts = []
    for r in records:
        if r.time is None or not (r.record_id and r.channel and r.computer):
            continue
        # Record numbers start again after a log is cleared, so the time is part of the identity.
        same = first.setdefault((r.computer.casefold(), r.channel, r.record_id, r.time), r)
        if same.evidence == r.evidence:
            continue
        if (same.content, same.data) == (r.content, r.data):
            copies[(same.evidence, r.evidence)] += [same, r]
        else:
            conflicts.append(
                Draft(
                    "conflicting_records", "conflict",
                    f"Record {r.record_id} differs between {same.evidence} and {r.evidence}",
                    "Both files hold this record with the same computer, log, number and time, "
                    "but its content is not the same. One of the files may be damaged or altered.",
                    [(same, same.evidence), (r, r.evidence)],
                )
            )
    shared = [
        Draft(
            "same_records", "matched",
            f"{a} and {b} share {len(rows) // 2:,} {'record' if len(rows) == 2 else 'records'}",
            "Computer, log, record number, time and content are the same. The copies are counted "
            "once in relations and connections.",
            [(r, r.evidence) for r in rows],
        )
        for (a, b), rows in copies.items()
    ]
    return {r.key for rows in copies.values() for r in rows[1::2]}, conflicts + shared


def _span(times: Iterable[datetime | None]) -> tuple[datetime | None, datetime | None]:
    known = [t for t in times if t is not None]
    return (min(known), max(known)) if known else (None, None)


_LAST = datetime.max.replace(tzinfo=UTC)


def correlate(events: Iterable[Record], check: Callable[[], None] = lambda: None) -> Result:
    """`check` is called now and then and may raise to stop the work."""

    def order(r: Record):
        number = int(r.record_id) if r.record_id and r.record_id.isdecimal() else 0
        return (r.time or _LAST, r.evidence, number, r.key)

    records = sorted(events, key=order)
    check()
    copies, drafts = _overlaps(records)
    records = [r for r in records if r.key not in copies]

    entities = Entities()
    stated: dict[tuple[Id, str, Id], dict[str, datetime | None]] = defaultdict(dict)
    for n, r in enumerate(records):
        if n % 5000 == 0:
            check()
        if (read := RELATIONS.get(r.event_type)) is None:
            continue
        for source, verb, target in read(r, entities):
            if source and target:
                stated[(source, verb, target)][r.key] = r.time
    settle = entities.settle()

    found = []
    seqs: dict[Id, int] = {}
    for id_, seen in sorted(entities.seen.items()):
        by_use = sorted(seen.names, key=lambda n: (-seen.names[n], n))
        # A name says more than a SID, even when the SID was written more often
        named = [n for n in by_use if n != seen.identifier] or by_use
        first, last = _span(seen.times.values())
        found.append(
            Entity(id_[0], named[0], seen.identifier, seen.built_in, named,
                   [Cited(k) for k in seen.times], first, last, len(found) + 1)
        )
        seqs[id_] = len(found)

    merged: dict[tuple[int, str, int], dict[str, datetime | None]] = defaultdict(dict)
    for (source, verb, target), times in stated.items():
        merged[(seqs[settle(source)], verb, seqs[settle(target)])].update(times)
    relations = []
    for (source, verb, target), times in sorted(merged.items()):
        first, last = _span(times.values())
        relations.append(
            Relation(source, verb, target, [Cited(k) for k in times], first, last,
                     len(relations) + 1)
        )

    placed = [r for r in records if r.time is not None]
    for rule in CONNECTIONS:
        check()
        drafts += rule(placed)
    for rule in unusual.RULES_FOUND:
        check()
        drafts += rule(records)  # some traces, such as startup entries, hold no time of their own
    connections = []
    for d in drafts:
        if d.rule == "logon_session" and len(d.records) < 2:
            continue  # a logon with nothing linked to it connects nothing
        first, last = _span(r.time for r, _ in d.records)
        connections.append(
            Connection(d.rule, d.basis, d.title, d.explanation,
                       [Cited(r.key, role) for r, role in d.records], first, last)
        )
    connections.sort(key=lambda c: (c.first or _LAST, RULES.index(c.rule), c.events[0].key))
    for n, connection in enumerate(connections, 1):
        connection.seq = n
    return Result(found, relations, connections)
