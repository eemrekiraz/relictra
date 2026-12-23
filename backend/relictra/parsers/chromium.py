"""Pages that Chromium browsers keep outside their history: open and closed tabs, and the cache.

Both can hold a page after its visit was deleted from the history. The session files (SNSS) and the
cache (one index with numbered block files) are described in the sources of Chromium, in
components/sessions and net/disk_cache/blockfile.
"""

import re
import struct
from collections.abc import Iterator
from pathlib import Path

from .base import About, ParsedEvent, ParseFailure, ParseIssue
from .browser import _browser, _shown, _site
from .shell import compact, stamped
from .times import webkit

TAB = (
    "When this page was loaded in a tab. The browser keeps it to open its tabs again after a "
    "restart. It can be missing from the history."
)
CACHED = (
    "When the browser stored this page. It can be a part of another page, such as an "
    "advertisement, and pages can be loaded before anybody opens them."
)
INDEX, BLOCKS = 0xC103CAC3, 0xC104CAC3
SIZES = {1: 36, 2: 256, 3: 1024, 4: 4096}
# Documents that a person looks at. Images, scripts and the like are only counted.
DOCUMENT = re.compile(
    r"text/html|application/(xhtml\+xml|pdf|rtf|msword|vnd\.(ms-|openxmlformats|oasis))", re.I
)
# A search is kept whatever its answer is, because Google sends some as data. The suggestions that
# appear while typing are not.
SEARCH = re.compile(
    r"https?://([\w-]+\.)*(google|bing|yahoo|duckduckgo|ecosia|yandex|baidu|startpage)\.[^/]+/"
    r"(search|images/search|web|s|do/search)?/?\?(.*&)?(q|p|wd|text|query)=[^&]",
    re.I,
)
ADVERTS = re.compile(
    r"https?://(www\.google\.[^/]+/(ads|pagead)|([\w-]+\.)*(doubleclick\.net|googlesyndication\.com|2mdn\.net|pubmatic\.com|"
    r"adsrvr\.org|adnxs\.com|rubiconproject\.com|criteo\.(com|net)|amazon-adsystem\.com|"
    r"casalemedia\.com|openx\.net|simpli\.fi|exelator\.com|nexac\.com|taboola\.com|"
    r"outbrain\.com|smartadserver\.com|adform\.net))/",
    re.I,
)


class _Pickle:
    """Values one after the other, each filled up to four bytes."""

    def __init__(self, data: bytes, at: int = 0):
        self.data, self.at = data, at

    def number(self, form: str = "<i") -> int:
        (value,) = struct.unpack_from(form, self.data, self.at)
        self.at += struct.calcsize(form)
        return value

    def raw(self, width: int = 1) -> bytes:
        size = self.number() * width
        if size < 0 or self.at + size > len(self.data):
            raise ValueError("a text is longer than its record")
        value = self.data[self.at : self.at + size]
        self.at += (size + 3) // 4 * 4
        return value


class SessionParser:
    id = "chromium_session"
    version = "1"
    engine = "relictra"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        data = path.read_bytes()
        if data[:4] != b"SNSS" or len(data) < 8:
            raise ParseFailure("This is not a session file of a Chromium browser.")
        if struct.unpack_from("<i", data, 4)[0] not in (1, 3):
            raise ParseFailure("The session file is encrypted or of a version not known.")
        name = re.split(r"[\\/]", about.filename)[-1].lower()
        page = 1 if "tabs" in name else 6  # the number of the command that holds a page
        closed = page == 1
        browser = _browser(about.filename) or "Chromium browser"
        at, seen, damaged = 8, set(), 0
        while at + 3 <= len(data):
            start = at
            size = struct.unpack_from("<H", data, at)[0]
            if size == 0 or at + 2 + size > len(data):
                yield ParseIssue(
                    f"byte {at}", "The file ends in the middle of a record.", "warning"
                )
                break
            command, at = data[at + 2], at + 2 + size
            if command != page:
                continue
            try:
                url, title, source, stamp = self._page(data[start + 3 : at])
            except (struct.error, ValueError):
                damaged += 1
                continue
            if not stamp or (url, stamp.raw) in seen:
                continue  # written again each time the tab changes
            seen.add((url, stamp.raw))
            yield ParsedEvent(
                f"byte {start}",
                "web.tab",
                f"Page in a {'closed ' if closed else ''}tab: {_shown(url, title)}",
                compact(
                    {
                        "url": url,
                        "title": title,
                        "site": _site(url),
                        "browser": browser,
                        "came_from": source,
                    }
                ),
                computer=about.computer,
                user_name=about.user_name,
                user_sid=about.user_sid,
                **stamped(stamp, TAB),
            )
        if damaged:
            yield ParseIssue("pages", f"Pages that could not be read: {damaged}.", "skipped")

    @staticmethod
    def _page(payload: bytes):
        values = _Pickle(payload, 4)  # after its own length
        values.number()  # tab
        values.number()  # place among the pages of the tab
        url = values.raw().decode("utf-8", "replace")
        title = values.raw(2).decode("utf-16-le", "replace")
        values.raw()  # state of the page
        values.number()  # transition
        values.number()  # whether a form was sent
        source = values.raw().decode("utf-8", "replace")
        values.number()  # policy
        values.raw()  # address before redirects
        values.number()  # pretends to be another browser
        return url, title, source, webkit(values.number("<q"))


class CacheParser:
    id = "chromium_cache"
    version = "1"
    engine = "relictra"

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        index = path.read_bytes()
        if len(index) < 368 or struct.unpack_from("<I", index)[0] != INDEX:
            raise ParseFailure("This is not the index of a browser cache.")
        blocks = {}
        for file in path.parent.glob("data_*"):
            data = file.read_bytes()
            if len(data) >= 8192 and struct.unpack_from("<I", data)[0] == BLOCKS:
                blocks[int(file.name[5:])] = data
        if not blocks:
            raise ParseFailure(
                "The pages are in the files data_0, data_1 and so on beside this index. Add the "
                "whole image, or a ZIP archive that keeps the folders from Users on."
            )
        browser = _browser(about.filename) or "Chromium browser"
        other = damaged = 0
        for address in self._entries(index, blocks):
            if about.cancelled():
                return
            try:
                key, stamp, used, head, page = self._entry(address, blocks)
            except (KeyError, struct.error, ValueError):
                damaged += 1
                continue
            url, inside = _address(key)
            kind = re.search(rb"\0content-type:\s*([^\0;]*)", head, re.IGNORECASE)
            kind = kind[1].decode("latin-1").strip() if kind else None
            wanted = SEARCH.match(url) or (
                kind
                and DOCUMENT.match(kind)
                and page  # counters send an empty page
                and not inside
                and not ADVERTS.match(url)
            )
            if not wanted or not stamp:
                other += 1
                continue
            yield ParsedEvent(
                f"cache entry {address:08x}",
                "web.cached",
                f"Page kept in the browser cache: {url}",
                compact(
                    {
                        "url": url,
                        "site": _site(url),
                        "browser": browser,
                        "content_type": kind,
                        "last_used": used.time.utc.isoformat() if used else None,
                    }
                ),
                computer=about.computer,
                user_name=about.user_name,
                user_sid=about.user_sid,
                **stamped(stamp, CACHED),
            )
        if other:
            yield ParseIssue(
                "cache",
                f"{other:,} images, scripts, advertisements and other parts of pages were not made "
                "into events.",
                "note",
            )
        if damaged:
            yield ParseIssue("cache", f"Entries that could not be read: {damaged:,}.", "skipped")

    @staticmethod
    def _entries(index: bytes, blocks: dict) -> Iterator[int]:
        """Every slot of the index starts a chain of entries."""
        length = struct.unpack_from("<I", index, 28)[0] or 0x10000
        seen = set()
        for slot in range(min(length, (len(index) - 368) // 4)):
            address = struct.unpack_from("<I", index, 368 + 4 * slot)[0]
            while address >> 31 and address not in seen:
                seen.add(address)
                yield address
                try:
                    address = struct.unpack_from("<I", _blocks(address, blocks), 4)[0]
                except (KeyError, struct.error, ValueError):
                    break

    @staticmethod
    def _entry(address: int, blocks: dict):
        entry = _blocks(address, blocks)
        ranking = struct.unpack_from("<I", entry, 8)[0]
        created, length, long_key = struct.unpack_from("<QiI", entry, 24)
        size, page = struct.unpack_from("<2i", entry, 40)
        stream = struct.unpack_from("<I", entry, 56)[0]
        if not 0 < length < 1 << 20 or size < 0:
            raise ValueError("a length that cannot be")
        key = _blocks(long_key, blocks) if long_key else entry[96:]
        head = _blocks(stream, blocks)[:size] if stream else b""
        try:  # the list of what was used last is kept apart
            used = webkit(struct.unpack_from("<Q", _blocks(ranking, blocks))[0])
        except (KeyError, struct.error, ValueError):
            used = None
        return key[:length].decode("utf-8", "replace"), webkit(created), used, head, page


def _blocks(address: int, blocks: dict) -> bytes:
    size = SIZES.get(address >> 28 & 7)
    if not address >> 31 or not size:
        raise ValueError("kept in a file of its own")
    start = 8192 + (address & 0xFFFF) * size
    data = blocks[address >> 16 & 0xFF][start : start + ((address >> 24 & 3) + 1) * size]
    if not data:
        raise ValueError("outside its file")
    return data


def _address(key: str) -> tuple[str, bool]:
    """Newer versions write the site that asked before the address, and mark parts of a page."""
    inside = "_dk_s_" in key.partition("http")[0]
    return re.sub(r"^\d+/(\d+/)?", "", key.rpartition(" ")[2]), inside
