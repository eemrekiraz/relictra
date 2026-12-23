"""What the evidence of an investigation cannot show. Fixed rules, no model.

An analyst reads an empty result as "it did not happen". These entries say where that would be
wrong, or cannot be known.
"""

from sqlalchemy import func, select

from .formats import CATALOGUE
from .models import Analysis, ConnectionRow, Event, Evidence, ParserRun
from .parsers import READERS

# What Windows may not have kept, and why. Only asked when something of Windows was read.
WINDOWS_TOPICS = (
    (
        "logons", "logons", ("logon.success", "logon.failed", "session.logon"),
        "They are in the Security log, and only as long as logon auditing is on.",
    ),
    (
        "programs", "programs being started", ("process.created", "program.run"),
        "Event logs hold this only if process auditing or Sysmon is switched on, which is not the "
        "default. Prefetch files and the registry usually know more, and a disk image holds them.",
    ),
    (
        "files", "access to files", (
            "file.access_attempt", "file.handle_requested", "file.opened", "file.used",
            "shortcut.target", "file.recycled", "file.deleted",
        ),
        "Event logs hold this only for files whose auditing was switched on, which is not the "
        "default. Shortcuts, jump lists, the recycle bin and the change journal usually know "
        "more, and a disk image holds them.",
    ),
    (
        "devices", "devices being connected", (
            "device.recognised", "device.connected", "device.first_connected", "device.installed",
        ),
        "Windows does not record USB devices in the Security log unless that auditing is on. The "
        "registry hive SYSTEM and setupapi.dev.log usually know more.",
    ),
    (
        "browsing", "visited websites", ("web.visit",),
        "Browsers keep this in each user's profile. Private windows, cleared history and other "
        "browsers than Chrome, Edge, Firefox and their relatives leave nothing that is read here.",
    ),
)
FROM_RULES = ("log_cleared", "clock_changed", "conflicting_records")


def _few(labels: list[str]) -> str:
    return ", ".join(labels[:6]) + (f" and {len(labels) - 6} more" if len(labels) > 6 else "")


def find_gaps(session, case_id: str) -> list[dict]:
    rows = session.execute(
        select(Evidence, ParserRun)
        .outerjoin(
            ParserRun, (ParserRun.evidence_id == Evidence.id) & ParserRun.is_current.is_(True)
        )
        .where(Evidence.case_id == case_id).order_by(Evidence.label)
    ).all()
    gaps: list[dict] = []

    def add(id_: str, title: str, explanation: str, connection: int | None = None) -> None:
        gaps.append(
            {"id": id_, "title": title, "explanation": explanation, "connection": connection}
        )

    altered = [e.label for e, _ in rows if e.integrity_status != "verified"]
    if altered:
        add("integrity", f"{_few(altered)}: the stored file does not match its recorded hash",
            "Events that were read from it before are still shown, but the file can no longer "
            "confirm them.")
    parts = {p["evidence_id"] for _, run in rows if run for p in run.config.get("segments", ())}
    unread = [e for e, run in rows if run is None and e.id not in parts]
    if waiting := [e.label for e in unread if e.parsing_status == "available"]:
        add("not_extracted", f"{_few(waiting)}: events have not been extracted yet",
            "Nothing in these files takes part in the timeline, the graph or an answer.")
    if closed := [
        f"{e.label} ({known.label if (known := CATALOGUE.get(e.format)) else 'unknown format'})"
        for e in unread if e.parsing_status != "available"
    ]:
        add("not_readable", f"{_few(closed)}: RELICTRA cannot read events from this yet",
            "The files are stored safely, but nothing in them takes part in an answer.")
    if damaged := [
        f"{e.label} ({run.skipped_count:,} not readable, {run.warning_count:,} warnings)"
        for e, run in rows if run and (run.skipped_count or run.warning_count)
    ]:
        add("damaged", f"Problems while reading {_few(damaged)}",
            "Records can be missing or damaged. The evidence page lists each problem.")

    events = select(Event).where(
        Event.run_id.in_([run.id for _, run in rows if run])
    )
    types = dict(
        session.execute(
            events.with_only_columns(Event.event_type, func.count()).group_by(Event.event_type)
        ).all()
    )
    if unplaced := session.scalar(
        events.where(Event.time_utc.is_(None)).with_only_columns(func.count())
    ):
        one = unplaced == 1
        add("no_time", f"{unplaced:,} {'event has' if one else 'events have'} no known time",
            f"{'It is' if one else 'They are'} not on the timeline, and no rule compares "
            f"{'its' if one else 'their'} order with other events.")
    if any(run and run.parser not in READERS for _, run in rows):
        for id_, what, wanted, why in WINDOWS_TOPICS:
            if not any(t in types for t in wanted):
                add(id_, f"No records of {what}",
                    f"That does not show that there were none. {why}")

    if images := [e.label for e, run in rows if run and run.parser in ("ewf", "raw_disk")]:
        add("image_scope", f"{_few(images)}: only files that Windows still lists were read",
            "Shadow copies, space that is no longer in use and the contents of documents were not "
            "searched. A deleted file can still be in them.")

    analysis = session.scalar(
        select(Analysis.id).where(Analysis.case_id == case_id, Analysis.is_current.is_(True))
    )
    if analysis:
        for c in session.scalars(
            select(ConnectionRow).where(
                ConnectionRow.analysis_id == analysis, ConnectionRow.rule.in_(FROM_RULES)
            ).order_by(ConnectionRow.seq).limit(50)
        ):
            add(f"{c.rule}-{c.seq}", c.title, c.explanation, c.seq)
    return gaps
