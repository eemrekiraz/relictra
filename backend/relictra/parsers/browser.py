"""Browser history: Chrome, Edge and other Chromium browsers, and Firefox.

Both keep it in SQLite databases, which are opened read-only here.
"""

import sqlite3
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .base import About, ParsedEvent, ParseFailure, ParseIssue
from .shell import compact, stamped
from .times import unix, webkit

VISIT = (
    "When the browser recorded the visit. Browsers that share an account also share history, so "
    "the visit can come from another device."
)
# How the visit began, for Chromium: the low byte of `transition`
CHROMIUM = {
    0: "link",
    1: "typed",
    2: "bookmark",
    3: "frame loaded by a page",
    4: "frame opened by the user",
    5: "suggestion",
    6: "start page",
    7: "form sent",
    8: "reloaded",
    9: "search keyword",
    10: "search keyword",
}
FIREFOX = {
    1: "link",
    2: "typed",
    3: "bookmark",
    4: "embedded in a page",
    5: "permanent redirect",
    6: "temporary redirect",
    7: "download",
    8: "frame",
    9: "reloaded",
}
DOWNLOAD = {0: "in progress", 1: "complete", 2: "cancelled", 3: "interrupted", 4: "interrupted"}
DANGER = {
    0: None,
    1: "dangerous file",
    2: "dangerous address",
    3: "dangerous content",
    4: "could be dangerous",
    5: "uncommon",
    6: "the user kept it despite a warning",
    7: "dangerous host",
    8: "unwanted program",
}


def _shown(url: str, title: str | None) -> str:
    return f"{url} ({title})" if title else url


def _site(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


class BrowserParser:
    id = "sqlite"
    version = "1"
    engine = f"SQLite {sqlite3.sqlite_version}"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        # `immutable` keeps SQLite from writing anything beside the file. With a working copy that
        # has its write-ahead log next to it, the log must be read too.
        journal = path.with_name(path.name + "-wal").is_file()
        address = f"{path.resolve().as_uri()}?mode=ro{'' if journal else '&immutable=1'}"
        try:
            db = sqlite3.connect(address, uri=True)
        except sqlite3.Error as error:
            raise ParseFailure(f"The database cannot be opened: {error}") from error
        try:
            db.row_factory = sqlite3.Row
            db.text_factory = lambda b: b.decode("utf-8", "replace")
            db.execute("PRAGMA trusted_schema = OFF")
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if {"urls", "visits"} <= tables:
                yield from self._chromium(db, tables, about)
            elif {"moz_places", "moz_historyvisits"} <= tables:
                yield from self._firefox(db, tables, about)
            else:
                yield ParseIssue(
                    "database",
                    "This SQLite database holds no browser history that RELICTRA knows. "
                    f"Its tables: {', '.join(sorted(tables)[:20]) or 'none'}.",
                    "skipped",
                )
        except sqlite3.Error as error:
            raise ParseFailure(f"The database cannot be read: {error}") from error
        finally:
            db.close()

    def _event(self, locator, type_, summary, payload, stamp, meaning, about) -> ParsedEvent:
        return ParsedEvent(
            locator,
            type_,
            summary,
            compact(payload),
            computer=about.computer,
            user_name=about.user_name,
            user_sid=about.user_sid,
            **stamped(stamp, meaning),
        )

    def _chromium(self, db, tables, about) -> Iterator:
        browser = _browser(about.filename) or "Chromium browser"
        columns = {r[1] for r in db.execute("PRAGMA table_info(visits)")}
        duration = "v.visit_duration" if "visit_duration" in columns else "0"  # not in old versions
        for r in db.execute(
            f"SELECT v.id, v.visit_time, v.transition, {duration} AS visit_duration,"
            " u.url, u.title, u.visit_count, u.typed_count, f.url AS source"
            " FROM visits v JOIN urls u ON u.id = v.url"
            " LEFT JOIN visits p ON p.id = v.from_visit LEFT JOIN urls f ON f.id = p.url"
            " ORDER BY v.id"
        ):
            kind = CHROMIUM.get(r["transition"] & 0xFF)
            yield self._event(
                f"visit {r['id']}",
                "web.visit",
                f"Visited {_shown(r['url'], r['title'])}",
                {
                    "url": r["url"],
                    "title": r["title"],
                    "site": _site(r["url"]),
                    "browser": browser,
                    "began_with": kind,
                    "came_from": r["source"],
                    "visits_in_total": r["visit_count"],
                    "times_typed": r["typed_count"],
                    "seconds_open": round(r["visit_duration"] / 1e6) or None,
                },
                webkit(r["visit_time"]),
                VISIT,
                about,
            )
        if "downloads" in tables:
            yield from self._chromium_downloads(db, tables, browser, about)

    def _chromium_downloads(self, db, tables, browser, about) -> Iterator:
        chains: dict[int, list[str]] = {}
        if "downloads_url_chains" in tables:
            for r in db.execute(
                "SELECT id, url FROM downloads_url_chains ORDER BY id, chain_index"
            ):
                chains.setdefault(r["id"], []).append(r["url"])
        for r in db.execute("SELECT * FROM downloads ORDER BY id"):
            d = dict(r)
            urls = chains.get(d["id"], [])
            target = d.get("target_path") or d.get("current_path") or "a file"
            source = urls[-1] if urls else d.get("tab_url")
            opened = d.get("opened")
            yield self._event(
                f"download {d['id']}",
                "web.download",
                f"Downloaded {target}{f' from {source}' if source else ''}",
                {
                    "path": target,
                    "url": source,
                    "addresses": urls if len(urls) > 1 else None,
                    "page": d.get("tab_url") or d.get("referrer"),
                    "site": source and _site(source),
                    "browser": browser,
                    "state": DOWNLOAD.get(d.get("state")),
                    "file_size": d.get("total_bytes"),
                    "opened_from_browser": bool(opened) or None,
                    "warning": DANGER.get(d.get("danger_type")),
                    "content_type": d.get("mime_type"),
                },
                webkit(d.get("start_time")),
                "When the download began.",
                about,
            )

    def _firefox(self, db, tables, about) -> Iterator:
        for r in db.execute(
            "SELECT v.id, v.visit_date, v.visit_type, p.url, p.title, p.visit_count,"
            " f.url AS source FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id"
            " LEFT JOIN moz_historyvisits o ON o.id = v.from_visit"
            " LEFT JOIN moz_places f ON f.id = o.place_id ORDER BY v.id"
        ):
            yield self._event(
                f"visit {r['id']}",
                "web.visit",
                f"Visited {_shown(r['url'], r['title'])}",
                {
                    "url": r["url"],
                    "title": r["title"],
                    "site": _site(r["url"]),
                    "browser": "Firefox",
                    "began_with": FIREFOX.get(r["visit_type"]),
                    "came_from": r["source"],
                    "visits_in_total": r["visit_count"],
                },
                unix(r["visit_date"], "us"),
                VISIT,
                about,
            )
        if not {"moz_annos", "moz_anno_attributes"} <= tables:
            return
        for r in db.execute(
            "SELECT a.id, a.content, a.dateAdded, p.url FROM moz_annos a"
            " JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id"
            " JOIN moz_places p ON p.id = a.place_id"
            " WHERE n.name = 'downloads/destinationFileURI' ORDER BY a.id"
        ):
            target = unquote(str(r["content"])).removeprefix("file:///").replace("/", "\\")
            yield self._event(
                f"download {r['id']}",
                "web.download",
                f"Downloaded {target} from {r['url']}",
                {"path": target, "url": r["url"], "site": _site(r["url"]), "browser": "Firefox"},
                unix(r["dateAdded"], "us"),
                "When the download began.",
                about,
            )


def _browser(path: str) -> str | None:
    for part, name in (
        ("\\Edge\\", "Edge"),
        ("\\Chrome\\", "Chrome"),
        ("\\Brave-", "Brave"),
        ("\\Opera", "Opera"),
        ("\\Vivaldi\\", "Vivaldi"),
    ):
        if part.lower() in path.replace("/", "\\").lower():
            return name
    return None
