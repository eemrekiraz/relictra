"""Decides what of a model's answer may be shown, and as what.

Nothing here trusts the model. A claim must name records that were really given to it, and the
details in its text (names, addresses, files, times, numbers) must stand in those records. This
cannot prove that a sentence follows from its records: an analyst still has to read them.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime

LEVELS = ("low", "medium", "high")

# Any number is allowed here, so that a made-up one shows itself and its claim is refused.
_LABELS = {"type": "array", "items": {"type": "string", "pattern": "^E[0-9]+$"}, "maxItems": 12}
_RECORDS = {**_LABELS, "minItems": 1}
_TEXT = {"type": "string"}
_LEVEL = {"type": "string", "enum": list(LEVELS)}


def _object(**properties) -> dict:
    return {"type": "object", "properties": properties, "required": list(properties)}


def _list(item: dict, most: int) -> dict:
    return {"type": "array", "items": item, "maxItems": most}


# The model writes in this order: records before the sentence about them, claims before the answer.
SCHEMA = _object(
    observations=_list(_object(records=_RECORDS, text=_TEXT), 8),
    interpretations=_list(
        _object(supports=_RECORDS, against=_LABELS, text=_TEXT, confidence=_LEVEL), 4
    ),
    hypotheses=_list(
        _object(title=_TEXT, supports=_RECORDS, against=_LABELS, text=_TEXT, confidence=_LEVEL),
        4,
    ),
    unverified=_list(_TEXT, 3),
    missing=_list(_object(text=_TEXT, why=_TEXT), 4),
    answerable={"type": "string", "enum": ["yes", "partly", "no"]},
    answer=_object(records=_LABELS, text=_TEXT),
    follow_up=_list(_TEXT, 3),
)


@dataclass(frozen=True)
class Given:
    """One record, exactly as the model saw it."""

    label: str
    key: str
    text: str


@dataclass
class Claim:
    # answer, observation, interpretation, hypothesis, unverified, missing or follow_up
    kind: str
    text: str
    title: str = ""
    supports: list[str] = field(default_factory=list)
    against: list[str] = field(default_factory=list)
    confidence: str | None = None
    stated_confidence: str | None = None  # what the model said, before the limits below
    notes: list[str] = field(default_factory=list)
    concluded: bool = False  # goes beyond what its records state
    faults: list[str] = field(default_factory=list)  # those notes that a better text would avoid


@dataclass
class Outcome:
    answerable: str
    claims: list[Claim]
    refused: list[dict]


class _Refused(Exception):
    pass


_LABEL = re.compile(r"\bE\d+\b")
_CLOCK = re.compile(
    r"(?<![\d:])(\d{1,2}):(\d{2})(:\d{2})?(?![\d:])(\s*(?:UTC|GMT|Z)\b(?!\s*[+-]\s*\d))?"
)
_STAMP = re.compile(r"\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ([+-]\d{2}:\d{2})\]")
# Windows hardly ever records copying, and never records intent. Models like to state both.
_COPIED = re.compile(
    r"\b(copied|copying|kopyala\w*|kopiert\w*|kopieren|copiad[oa]s?|copiée?s?)\b", re.IGNORECASE
)
_INTENT = re.compile(
    r"\b(intent(?:ional(?:ly)?)?|deliberate(?:ly)?|on purpose|purposely|kasıtlı|kasten|bilerek|"
    r"kasıtla|plan(?:ned|ning)? to|"
    r"planla(?:dı|mış|yordu)\w*|absichtlich|vorsätzlich|intencionad\w*|délibérément|intentionnel\w*)\b",
    re.IGNORECASE,
)
# "When was it copied?", "…, and when?", but not "What was open when it was copied?"
_WHEN = re.compile(
    r"(?:^|[,;]|\band)\s*(?:when|wann|quand|cuándo)\b|\bat what time\b|\bne zaman\b|\bsaat kaçta\b",
    re.IGNORECASE,
)
_YEAR = re.compile(r"\b(?:19|20)\d\d\b")
_DRIVE = re.compile(r"\b(?:drive|letter|sürücüsü?|Laufwerk)\s+([A-Z])\b|(?<!\w)([A-Z]):(?!\w)")
# "No other record", "the only file". Whoever read a part of the records cannot say that.
_SILENCE = re.compile(
    r"\b(?:no|not any|any) other\b|\bnothing else\b|\b(?:the|is|was) only\b|"
    r"\bno (?:\w+ )?(?:record|evidence|event|log)s?\b|"
    r"\brecords? (?:do|does|did)(?: not|n['’]t)\b|\b(?:is|are|was|were) not recorded\b|"
    r"\bbaşka (?:hiçbir\b|(?:\w+ ){1,5}(?:yok|bulunm|bulunam))|"
    r"\bhiçbir kay[ıi]t\b|\btek (?:kayıt|dosya|program)\b",
    re.IGNORECASE,
)
_PROFILE = re.compile(r"(?:[a-z]:)?[\\/]+users[\\/]+[^\\/|<>\"\s]+")
_DENIED = re.compile(
    r"\b(no|not|never|cannot|nor|without|whether|if|değil|yok|hiçbir|kein\w*|nicht|ne|pas|aucune?)\b"
    r"|n['’]t\b", re.IGNORECASE,
)
_ADDRESS = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")  # IPv4
_FILE = re.compile(r"[\w$~-]+\.[A-Za-z][A-Za-z0-9]{1,4}\b")  # or host
_DETAILS = (
    _ADDRESS,
    re.compile(r"\bS-1-\d[\d-]*\d"),  # SID
    re.compile(r"\b\d{4}-\d{2}-\d{2}\b"),  # date
    _FILE,
    re.compile(r"[\w.-]+\\[\w.$~-]*[\w$~-]"),  # part of a path, or DOMAIN\account
    re.compile(r"(?<![\w.,:\\/-])\d{3,}(?![\w:\\/-]|[.,]\d)"),  # event number, size and so on
    re.compile(r'["“«`]([^"“”«»`]{3,})["”»`]'),  # a quotation
)


def _holds(text: str, name: str) -> bool:
    return re.search(rf"(?<!\w){re.escape(name)}(?!\w)", text) is not None


def details(text: str) -> list[str]:
    """Names, addresses, files, numbers and quotations written in a text."""
    return list(dict.fromkeys(
        match.group(match.lastindex or 0).strip()
        for pattern in _DETAILS for match in pattern.finditer(text)
    ))


def drives(text: str) -> list[str]:
    """Drive letters in a text, such as "D:" for "drive D"."""
    return list(dict.fromkeys(f"{m[1] or m[2]}:" for m in _DRIVE.finditer(text)))


def _clock(match: re.Match) -> str:
    hour, minute, second = match.groups()[:3]
    return f"{int(hour):02}:{minute}{second or ''}"


def _utc_clocks(source: str) -> set[str]:
    """The times of records as UTC, with and without seconds."""
    found = set()
    for moment, offset in _STAMP.findall(source):
        utc = datetime.fromisoformat(f"{moment}{offset}").astimezone(UTC)
        found |= {f"{utc:%H:%M}", f"{utc:%H:%M:%S}"}
    return found


def _not_utc(text: str, records: Iterable[str]) -> list[str]:
    """Notes on local times of the records that a text without records of its own calls UTC."""
    source = "\n".join(records)
    in_utc = _utc_clocks(source)
    return [
        f"The records give {clock} as local time, not as UTC."
        for clock in dict.fromkeys(_clock(m) for m in _CLOCK.finditer(text) if m.group(4))
        if clock not in in_utc and clock in source
    ]


def _concluded(text: str, records: list[str]) -> tuple[str | None, str | None]:
    """What a text says about copying and about intent although none of its records does."""
    source = "\n".join(records)

    def said(pattern: re.Pattern) -> str | None:
        if pattern.search(source):
            return None
        for clause in re.split(r"(?<=[.!?;,])\s+|\s(?:but|ama|ancak|fakat|aber|mais|pero)\s", text):
            if (match := pattern.search(clause)) and not _DENIED.search(clause):
                return match.group()
        return None

    copied, intent = said(_COPIED), said(_INTENT)
    return (
        copied and f"No cited record states “{copied}”. It is a conclusion.",
        intent and f"“{intent}”: records do not show intent.",
    )


def absent(
    text: str, records: Iterable[str], names: Iterable[str], people: Iterable[str] = ()
) -> list[str]:
    """Details in `text` that none of the records holds."""
    source = "\n".join(records).casefold()
    found = {d: None for d in details(text) if d.casefold() not in source}
    in_utc = _utc_clocks(source)
    for match in _CLOCK.finditer(text):
        clock = _clock(match)
        if not (match.group(4) and clock in in_utc) and (
            match.group(4) or clock not in source
        ) and f"{clock}{(match.group(4) or '').casefold()}" not in source:
            found[match.group()] = None
    for letter in drives(text):
        if not re.search(rf"(?<!\w){letter}", source, re.IGNORECASE):
            found[letter] = None
    folded = text.casefold()
    for name in names:
        if len(name) > 2 and _holds(folded, name.casefold()) and not _holds(
            source, name.casefold()
        ):
            # "recent documents" does not mean the folder Documents
            if name.istitle() and name.isalpha() and name not in people and not _holds(text, name):
                continue
            found[name] = None
    # "10.0.0.9" says it all, so its part "10.0" need not be named again
    return [d for d in found if not any(d != other and d in other for other in found)]


def _text(item, key: str = "text") -> str:
    value = item.get(key) if isinstance(item, dict) else None
    if not isinstance(value, str) or not value.strip():
        raise _Refused("It had no text.")
    return " ".join(value.split())


def _labels(item: dict, key: str, given: dict[str, Given]) -> list[str]:
    value = item.get(key) or []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise _Refused("Its list of records was unreadable.")
    labels = list(dict.fromkeys(v.strip(" []()").upper() for v in value))
    if unknown := [label for label in labels if label not in given]:
        raise _Refused(f"It names a record that was not given to the model: {unknown[0][:40]}.")
    return labels


def _of_others(
    text: str, records: list[str], accounts: Iterable[str], given
) -> tuple[list[str], list[str]]:
    """Of a text about an account: records that name only others, and records that name none."""
    def named(where: str) -> set[str]:
        # A file in somebody's folder does not say that this person touched it
        folded = _PROFILE.sub(" ", where.casefold())
        return {a for a in accounts if a.casefold() in folded and _holds(folded, a.casefold())}

    about = named(text)
    if not about:
        return [], []
    there = {r: named(given[r].text) for r in records}
    return [r for r in records if there[r] and not there[r] & about], [
        r for r in records if not there[r]
    ]


def _holders(wrong: list[str], given: dict[str, Given], accounts: Iterable[str]) -> list[str]:
    """Given records that hold all of these details. None if one is missing or names a person."""
    people = {a.casefold() for a in accounts}
    found = []
    for detail in wrong:
        if detail.casefold() in people:
            return []
        name = [] if details(detail) or _CLOCK.search(detail) or _DRIVE.search(detail) else [detail]
        holder = next(
            (g.label for g in given.values() if not absent(detail, [g.text], name)), None
        )
        if holder is None:
            return []
        found.append(holder)
    return list(dict.fromkeys(found))


def _naming(text: str, records: list[str], accounts: Iterable[str], given) -> tuple[str, str]:
    """The record that names the account and holds all details of a text, if the cited records
    leave the account out."""
    folded = text.casefold()
    source = "\n".join(given[r].text for r in records).casefold()
    wanted = details(text)
    for account in sorted(accounts):
        name = account.casefold()
        if wanted and _holds(folded, name) and not _holds(source, name):
            for g in given.values():
                if _holds(_PROFILE.sub(" ", g.text.casefold()), name) and not absent(
                    text, [g.text], []
                ):
                    return g.label, account
    return "", ""


def _left_out(answer: str, observations: Iterable[str]) -> list[str]:
    """Addresses and files that the observations name and the answer does not, if it names others
    of the same kind."""
    seen, folded = list(observations), answer.casefold()
    return list(dict.fromkeys(
        name for pattern in (_ADDRESS, _FILE) if pattern.search(answer)
        for text in seen for name in pattern.findall(text) if name.casefold() not in folded
    ))


def _claim(kind: str, item, given, names, doubts, accounts, total) -> Claim:
    text = _text(item)
    title = " ".join(str(item.get("title") or "").split())
    supports = _labels(item, "records" if kind in ("answer", "observation") else "supports", given)
    against = _labels(item, "against", given)
    if not supports:
        raise _Refused("It names no record that supports it.")
    source = "\n".join(given[label].text for label in (*supports, *against))
    for label in _LABEL.findall(text):
        if label in given:
            if label not in supports and label not in against:
                supports.append(label)
        elif label not in source:
            raise _Refused(f"It names a record that was not given to the model: {label}.")
    added = None
    if kind == "answer":
        label, account = _naming(text, supports, accounts, given)
        if label:
            supports.append(label)
            added = f"{label} was added, because it names {account}."
    cited = [given[label].text for label in (*supports, *against)]

    claim = Claim(kind, text, title, supports, against, notes=[added] if added else [])
    silence = (
        f"The model read {len(given):,} of {total:,} records. It cannot know what the others hold."
        if len(given) < total and _SILENCE.search(f"{title}. {text}") else None
    )
    wrong = absent(f"{title} {text}", cited, names, accounts)
    lacking = f"The cited records do not contain {', '.join(wrong)[:200]}." if wrong else None
    others, nameless = _of_others(f"{title} {text}", supports, accounts, given)
    unnamed = (
        f"{', '.join(nameless)} {'names' if len(nameless) == 1 else 'name'} no account, so "
        f"{'it does' if len(nameless) == 1 else 'they do'} not show whose action it was."
    ) if nameless else None
    copied, intent = _concluded(f"{title}. {text}" if title else text, cited)
    if kind in ("answer", "observation"):
        if lacking and kind == "answer" and (elsewhere := _holders(wrong, given, accounts)):
            claim.notes.append(f"{lacking} {' and '.join(elsewhere)} "
                               f"{'does' if len(elsewhere) == 1 else 'do'}.")
            claim.faults.append(claim.notes[-1])
            claim.concluded = True
        elif lacking:
            claim.kind = "unverified"
            claim.notes.append(lacking)
        if others:
            claim.kind = "unverified"
            claim.notes.append(
                f"{', '.join(others)} {'names' if len(others) == 1 else 'name'} another account "
                "and none that the statement names."
            )
        if unnamed:
            if kind == "observation":
                claim.kind = "unverified"
            claim.notes.append(unnamed)
            claim.concluded = True
        if concluded := [note for note in (copied, intent, silence) if note]:
            # An answer may conclude something, if it says so. An observation may not.
            if kind == "observation":
                claim.kind = "unverified"
            claim.notes += concluded
            claim.faults += [note for note in (copied, intent) if note]
            claim.concluded = True
        return claim

    level = item.get("confidence")
    claim.stated_confidence = level if level in LEVELS else "low"
    limits = [("low", reason) for label in supports for reason in doubts.get(label, ())]
    if lacking:
        limits.append(("low", lacking))
    if against:
        limits.append(("medium", "Some records speak against it."))
    if unnamed:
        limits.append(("medium", unnamed))
    if copied:
        limits.append(("medium", copied))
    if intent:
        limits.append(("low", intent))
    if silence:
        limits.append(("medium", silence))
    if len(supports) == 1:
        limits.append(("medium", "Only one record supports it."))
    claim.confidence = min((claim.stated_confidence, *(most for most, _ in limits)),
                           key=LEVELS.index)
    claim.notes = list(dict.fromkeys(reason for _, reason in limits))
    return claim


def check(
    raw: dict, given: dict[str, Given], names: Iterable[str], doubts: dict[str, list[str]],
    accounts: Iterable[str] = (), total: int = 0, question: str = "",
) -> Outcome:
    """`doubts` says, for each record, why its content is disputed. `total` is the number of
    records in the investigation, of which `given` are a part."""
    names, accounts = list(names), list(accounts)
    everything = [g.text for g in given.values()]
    claims: list[Claim] = []
    refused: list[dict] = []
    seen = set()

    def add(kind: str, item, make) -> None:
        try:
            claim = make(item)
        except _Refused as reason:
            text = item.get("text") if isinstance(item, dict) else item
            refused.append({"kind": kind, "text": str(text or "")[:1000], "reason": str(reason)})
            return
        if (claim.kind, claim.text) not in seen:
            seen.add((claim.kind, claim.text))
            claims.append(claim)

    def items(key: str) -> list:
        value = raw.get(key)
        return value if isinstance(value, list) else []

    def cited(kind: str):
        return lambda item: _claim(
            kind, item, given, names, doubts, accounts, total
        )

    def missing(item) -> Claim:
        why = item.get("why") if isinstance(item, dict) else None
        text = _text(item)
        if isinstance(why, str) and why.strip():
            text = f"{text.rstrip('.')}. {' '.join(why.split())}"
        return Claim("missing", text, notes=_not_utc(text, everything))

    answer = raw.get("answer")
    if isinstance(answer, dict) and answer.get("text"):
        add("answer", answer, cited("answer"))
    for key, kind in (("observations", "observation"), ("interpretations", "interpretation"),
                      ("hypotheses", "hypothesis")):
        for item in items(key):
            add(kind, item, cited(kind))

    if claims and claims[0].kind == "answer" and (left := _left_out(
        claims[0].text, (c.text for c in claims if c.kind == "observation")
    )):
        more = f" and {len(left) - 5} more" if len(left) > 5 else ""
        claims[0].notes.append(
            f"The observations also name {', '.join(left[:5])}{more}. "
            f"The answer leaves {'it' if len(left) == 1 else 'them'} out."
        )
        claims[0].faults.append(claims[0].notes[-1])
    if claims and claims[0].kind == "answer" and raw.get("answerable") != "no" and (
        _WHEN.search(question)
        and not _YEAR.search(claims[0].text) and not _CLOCK.search(claims[0].text)
    ):
        claims[0].notes.append("The question asks when. The answer names no date or time.")
        claims[0].faults.append(claims[0].notes[-1])

    def bare(kind: str):
        def make(item) -> Claim:
            text = _text({"text": item})
            return Claim(kind, text, notes=_not_utc(text, everything))
        return make

    for item in items("unverified"):
        add("unverified", item, bare("unverified"))
    for item in items("missing"):
        add("missing", item, missing)
    for item in items("follow_up"):
        if item:
            add("follow_up", item, bare("follow_up"))

    answerable = raw.get("answerable")
    if not any(c.kind == "answer" for c in claims):
        answerable = "no"
    elif answerable not in ("yes", "partly", "no"):
        answerable = "partly"
    elif answerable == "yes" and any(c.kind == "answer" and c.concluded for c in claims):
        answerable = "partly"
    if answerable == "no":
        # Mostly conclusions from silence, such as "no record shows it, so it did not happen"
        for claim in claims:
            if claim.confidence:
                claim.confidence = "low"
                claim.notes.append("The records do not answer the question.")
    return Outcome(answerable, claims, refused)
