"""Counts what all records of a kind say, so that a list does not depend on what a model read.

The model chooses which kinds of record fit a question. Everything after that is done here, over
every record of the investigation: each different content once, how often, and when.
"""

from collections.abc import Iterable

from sqlalchemy import func, or_

from .models import Event
from .query import matches

MOST_DIFFERENT = 60  # more than that is no list any more
MOST_RECORDS = 20_000
MOST_TIMES = 10


def tally(session, within, kind: str, words: Iterable[str], first: Iterable[str]) -> dict | None:
    """`within` selects the records of one kind. If they say too many different things to list,
    only those that hold one of `words` count. Contents that hold one of `words` or `first` are
    listed first."""
    words, first = list(words), list(first)

    def size(query) -> tuple[int, int]:
        return session.execute(
            query.with_only_columns(func.count(), func.count(Event.summary.distinct()))
        ).one()

    held = []
    total, different = size(within)
    if not total:
        return None
    if different > MOST_DIFFERENT:
        held = [
            w for w in words if session.scalar(
                within.where(matches(w)).with_only_columns(Event.event_key).limit(1)
            )
        ]
        if held:
            within = within.where(or_(*(matches(w) for w in held)))
            total, different = size(within)
    found = {"kind": kind, "words": held, "total": total, "different": different, "items": []}
    if different > MOST_DIFFERENT or total > MOST_RECORDS:
        return found
    items: dict[tuple, dict] = {}
    for key, summary, user, time in session.execute(
        within.with_only_columns(
            Event.event_key, Event.summary, Event.user_name, Event.time_utc
        ).order_by(Event.time_utc.is_(None), Event.time_utc, Event.evidence_id, Event.seq)
    ):
        item = items.setdefault((summary, user), {
            "text": summary, "user": user, "count": 0, "first": None, "last": None,
            "times": [], "key": key, "last_key": key,
        })
        item["count"] += 1
        if time:
            at = time.isoformat()
            item["first"] = item["first"] or at
            item["last"], item["last_key"] = at, key
            if len(item["times"]) <= MOST_TIMES:
                item["times"].append(at)
    for item in items.values():
        if len(item["times"]) > MOST_TIMES:
            item["times"] = []  # first and last then stand for them
    if len(items) > 2 * MOST_DIFFERENT:
        return found

    # A word that few of the contents hold tells more than one that most of them hold
    texts = {id(i): i["text"].casefold() for i in items.values()}
    weights = [
        (word, share / holding)
        for some, share in ((words, 2), (first, 1)) for word in {w.casefold() for w in some}
        if (holding := sum(word in t for t in texts.values()))
    ]
    found["items"] = sorted(
        items.values(), key=lambda i: -sum(w for word, w in weights if word in texts[id(i)])
    )
    found["different"] = len(items)
    return found


def keys(found: dict) -> list[str]:
    """One record of each content, then the last one of each."""
    return list(dict.fromkeys(
        [*(i["key"] for i in found["items"]), *(i["last_key"] for i in found["items"])]
    ))


def told(tallies: list[dict], labels: dict[str, str], most: int = 2000) -> str:
    """The counts as the model reads them, with the numbers of the records it was given."""
    lines, used = [], 0
    for found in tallies:
        head = f"- {found['kind']}"
        if found["words"]:
            head += f" with {' or '.join(found['words'])}"
        head += f": {found['total']:,} records"
        if not found["items"]:
            line = f"{head}, too many different ones to list."
        else:
            given, absent = [], 0
            for i in found["items"]:
                label, last = labels.get(i["key"]), labels.get(i["last_key"])
                if not (label or last):
                    absent += 1
                    continue
                name = label or last
                given.append(name if i["count"] == 1 else f"{name} ({i['count']} times" + (
                    f", last {last})" if last and last != name else ")"
                ))
            line = f"{head}, {found['different']} different: {', '.join(given)}"
            if absent:
                line += f"{' and ' if given else ''}{absent} not among the records below"
            line += "."
        if used + len(line) > most:
            break
        lines.append(line)
        used += len(line)
    return "\n".join(lines)

