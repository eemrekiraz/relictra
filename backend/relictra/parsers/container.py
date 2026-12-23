"""Disk images (E01, raw) and ZIP archives: finds the files that hold traces and reads each.

An image is opened read-only with The Sleuth Kit (pytsk3) and libewf. Each file of interest is
copied out, hashed and given to its own parser. The copies are removed afterwards; the image in the
evidence store stays the only source, and the path and hash of every file read are kept.
"""

import fnmatch
import hashlib
import re
import shutil
import tempfile
import zipfile
from collections.abc import Callable, Iterator
from contextlib import suppress
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from importlib.metadata import version as package_version
from pathlib import Path

import pyewf
import pytsk3

from .base import About, ParsedEvent, ParseFailure, ParseIssue, SourceFile
from .browser import BrowserParser
from .chromium import CacheParser, SessionParser
from .evtx import EvtxParser
from .hive_logs import OLDER, finish
from .ntfs import JournalParser, MftParser, folders_of
from .registry import RegistryParser, computer_of, open_hive, profiles_of, zone_of
from .scope import LEFT_OUT, of_interest
from .shell import JumpListParser, LnkParser, PrefetchParser, RecycleBinParser, stamped
from .textlogs import PcaParser, PowerShellHistoryParser
from .times import ParsedTime, Stamp, wall_clock
from .usage import DeviceLogParser, UsageParser

CHUNK = 1 << 20
LARGEST = 32 << 30  # a single file inside an image or archive
RATIO = 1000  # an archive that grows more than this is not an honest one

PROFILE = "users/*/"
BROWSERS = (
    "appdata/local/google/chrome/user data/*/history",
    "appdata/local/microsoft/edge/user data/*/history",
    "appdata/local/bravesoftware/brave-browser/user data/*/history",
    "appdata/local/vivaldi/user data/*/history",
    "appdata/roaming/opera software/*/history",
    "appdata/roaming/mozilla/firefox/profiles/*/places.sqlite",
)
CHROMIUM = [b.removesuffix("history") for b in BROWSERS if b.endswith("/history")]
SESSION_FILES = (
    "current session", "current tabs", "last session", "last tabs",
    "sessions/session_*", "sessions/tabs_*",
)  # fmt: skip
CACHES = [*CHROMIUM, "appdata/local/opera software/*/"]
RECENT = "appdata/roaming/microsoft/windows/recent/"
# Where Windows 10 and 11 keep traces. The first three tell whose traces the others are.
TARGETS: tuple[tuple[str, object], ...] = (
    ("windows/system32/config/system", RegistryParser()),
    ("windows/system32/config/software", RegistryParser()),
    ("windows/system32/config/sam", RegistryParser()),
    ("$mft", MftParser()),
    ("$extend/$usnjrnl:$j", JournalParser()),
    ("windows/system32/winevt/logs/*.evtx", EvtxParser()),
    ("windows/prefetch/*.pf", PrefetchParser()),
    ("windows/appcompat/programs/amcache.hve", RegistryParser()),
    ("windows/system32/sru/srudb.dat", UsageParser()),
    ("windows/inf/setupapi.dev.log", DeviceLogParser()),
    ("windows/appcompat/pca/pcaapplaunchdic.txt", PcaParser()),
    ("windows/appcompat/pca/pcageneraldb*.txt", PcaParser()),
    (PROFILE + "appdata/roaming/microsoft/windows/powershell/psreadline/*_history.txt",
     PowerShellHistoryParser()),
    (PROFILE + "ntuser.dat", RegistryParser()),
    (PROFILE + "appdata/local/microsoft/windows/usrclass.dat", RegistryParser()),
    (PROFILE + RECENT + "*.lnk", LnkParser()),
    (PROFILE + RECENT + "automaticdestinations/*.automaticdestinations-ms", JumpListParser()),
    (PROFILE + RECENT + "customdestinations/*.customdestinations-ms", JumpListParser()),
    (PROFILE + "desktop/*.lnk", LnkParser()),
    *((PROFILE + b, BrowserParser()) for b in BROWSERS),
    *((PROFILE + c + s, SessionParser()) for c in CHROMIUM for s in SESSION_FILES),
    *((PROFILE + c + "cache/" + i, CacheParser()) for c in CACHES
      for i in ("index", "cache_data/index")),
    (PROFILE + "appdata/local/microsoft/windows/webcache/webcachev01.dat", UsageParser()),
    ("$recycle.bin/*/$i*", RecycleBinParser()),
)
# In an archive the folders above may be missing, so the name alone has to do.
LOOSE: tuple[tuple[str, object], ...] = (
    ("system", RegistryParser()),
    ("software", RegistryParser()),
    ("sam", RegistryParser()),
    ("$mft", MftParser()),
    ("$j", JournalParser()),
    ("$usnjrnl*$j", JournalParser()),
    ("*.evtx", EvtxParser()),
    ("*.pf", PrefetchParser()),
    ("amcache.hve", RegistryParser()),
    ("srudb.dat", UsageParser()),
    ("webcachev01.dat", UsageParser()),
    ("setupapi.dev.log", DeviceLogParser()),
    ("pcaapplaunchdic.txt", PcaParser()),
    ("pcageneraldb*.txt", PcaParser()),
    ("consolehost_history.txt", PowerShellHistoryParser()),
    ("ntuser.dat", RegistryParser()),
    ("usrclass.dat", RegistryParser()),
    ("*.lnk", LnkParser()),
    ("*.automaticdestinations-ms", JumpListParser()),
    ("*.customdestinations-ms", JumpListParser()),
    ("history", BrowserParser()),
    ("places.sqlite", BrowserParser()),
    *((name, SessionParser()) for name in SESSION_FILES[:4]),
    ("$i??????*", RecycleBinParser()),
)
# Event logs that hold most of what an investigation asks for. "Every file" reads the others too.
LOGS = re.compile(
    r"(^|/)(security|system|application|setup|windows powershell|openssh.*|microsoft-windows-("
    r"powershell|taskscheduler|terminalservices|remotedesktopservices|sysmon|partition|"
    r"driverframeworks|kernel-pnp|windows defender|wmi-activity|bits-client|ntlm|smb|winrm|"
    r"user profile|codeintegrity|applocker|windows firewall|networkprofile|"
    r"wlan-autoconfig|storage).*)\.evtx$",
    re.IGNORECASE,
)
# Files that belong to another one: what follows its name, or whole names after a slash
SIDE_FILES = {
    "registry": (".LOG1", ".LOG2"),
    "sqlite": ("-wal",),
    "chromium_cache": tuple(f"/data_{n}" for n in range(16)),
}


@dataclass
class Found:
    """A file inside the image or archive."""

    path: str  # as Windows writes it, without a drive letter
    size: int
    copy: Callable[[Path], tuple[int, str]]  # writes a working copy, returns size and SHA-256
    modified: Stamp | None = None
    created: Stamp | None = None
    beside: Callable[[str], "Found | None"] = lambda ending: None


@dataclass
class Volume:
    """What the hives of one Windows installation say about it."""

    label: str
    about: About
    profiles: dict[str, str] = field(default_factory=dict)  # SID by profile folder, in lower case


class ContainerParser:
    version = "1"

    def __init__(self, id: str):
        self.id = id
        self.engine = {
            "zip": "relictra",
            "raw_disk": f"The Sleuth Kit {package_version('pytsk3')}",
            "ewf": f"The Sleuth Kit {package_version('pytsk3')}, "
            f"libewf {package_version('libewf-python')}",
        }[id]

    def parse(self, path: Path, config: dict, about: About) -> Iterator:
        everything = config.get("files") == "all"
        with tempfile.TemporaryDirectory(
            prefix="read-", dir=about.work, ignore_cleanup_errors=True
        ) as work:
            read = _Reader(Path(work), config, everything)
            if self.id == "zip":
                yield from _archive(path, about, read)
            else:
                yield from _disk(path, about, read, self.id == "ewf")
            if not read.count:
                yield ParseIssue(
                    "image" if self.id != "zip" else "archive",
                    "No file with traces of Windows activity was found in it.",
                    "skipped",
                )


class _Reader:
    """Copies one file out, reads it, and says for every event which file it came from."""

    def __init__(self, work: Path, config: dict, everything: bool):
        self.work, self.config, self.everything = work, config, everything
        self.count = 0
        self.kept: dict[str, Path] = {}

    def __call__(self, found: Found, parser, volume: Volume) -> Iterator:
        path = f"{volume.label}{found.path}"
        if found.size > LARGEST:
            yield ParseIssue(path, "The file is too large to be copied out.", "skipped")
            return
        if found.size == 0:
            return
        copy = self.work / "file" / f"f{self.count}"
        copy.parent.mkdir(exist_ok=True)
        try:
            size, sha256 = found.copy(copy)
            note = self._sides(found, parser, copy)
        except (
            OSError,
            ValueError,
            RuntimeError,
            zipfile.BadZipFile,
            NotImplementedError,
        ) as error:
            yield ParseIssue(path, f"The file cannot be read: {_brief(error)}", "skipped")
            shutil.rmtree(copy.parent, ignore_errors=True)
            return
        self.count += 1
        yield SourceFile(
            path,
            size,
            sha256,
            f"{parser.id} {parser.version}",
            found.modified and found.modified.raw,
            note,
        )
        about = _whose(volume, found.path)
        try:
            items = parser.parse(copy, self.config, about)
            if parser.id == "lnk" and "\\recent\\" in found.path.lower():
                items = list(items)
                yield from self._times(found, path, about, items)
            for item in items:
                item.locator = f"{path}, {item.locator}"
                yield item
        except ParseFailure as error:
            yield ParseIssue(path, str(error), "skipped")
        except (GeneratorExit, KeyboardInterrupt, SystemExit):
            raise
        except BaseException as error:  # a Rust panic arrives as a BaseException
            # One file, damaged or unlike any seen before, must not end the reading of the image.
            yield ParseIssue(
                path, f"Reading stopped: {type(error).__name__}: {_brief(error)}", "skipped"
            )
        finally:
            if parser.id == "mft":  # the change journal needs it to name folders
                self.kept["mft"] = self.work / "mft"
                shutil.move(copy, self.kept["mft"])
            shutil.rmtree(copy.parent, ignore_errors=True)

    def _sides(self, found: Found, parser, copy: Path) -> str:
        """Hives and databases keep their newest changes in files beside them."""
        sides = []
        for ending in SIDE_FILES.get(parser.id, ()):
            if (other := found.beside(ending)) and 0 < other.size < 1 << 30:
                target = copy.with_name(ending[1:] if ending[0] == "/" else copy.name + ending)
                other.copy(target)
                sides.append(target)
        if not sides:
            return ""
        if parser.id == "registry":
            count = finish(copy, sides)
            if count == OLDER:
                return "Its .LOG files are older than the hive itself, so they were left aside."
            return f"{count} newer changes from its .LOG files were added to the working copy." * (
                count > 0
            )
        if parser.id == "chromium_cache":
            return f"Read together with its {len(sides)} block files."
        return "Read together with its write-ahead log."

    def _times(self, found: Found, path: str, about: About, items: list) -> Iterator[ParsedEvent]:
        """For a shortcut in "Recent", its own times say when the target was opened."""
        name = found.path.rpartition("\\")[2].removesuffix(".lnk")
        link = next((i for i in items if isinstance(i, ParsedEvent)), None)
        kept = ("path", "drive_type", "volume_serial", "volume_label")
        target = {k: link.payload[k] for k in kept if link and k in link.payload}
        for stamp, verb, meaning in (
            (
                found.created,
                "first",
                "When Windows made this shortcut, which it does the first time "
                "a file of this name is opened.",
            ),
            (
                found.modified,
                "last",
                "When Windows last wrote this shortcut, which it does each time "
                "the file is opened.",
            ),
        ):
            if verb == "first" and stamp and found.modified and stamp.raw == found.modified.raw:
                continue  # opened once, so the last time says it all
            if stamp:
                yield ParsedEvent(
                    f"{path}, {verb} opened",
                    "file.opened",
                    f"File {verb} opened: {target.get('path') or name}",
                    {"name": name, **target, "shortcut": path, "stated_time": verb},
                    computer=about.computer,
                    user_name=about.user_name,
                    user_sid=about.user_sid,
                    **stamped(stamp, meaning),
                )


def _whose(volume: Volume, path: str) -> About:
    about = replace(volume.about, filename=path.rpartition("\\")[2])
    if "\\user data\\" in path.lower() or "\\opera software\\" in path.lower():
        about.filename = path  # the folder tells which browser it is
    if match := re.match(r"users\\([^\\]+)\\", path, re.IGNORECASE):
        about.user_name = match[1]
        about.user_sid = volume.profiles.get(match[1].lower())
    elif match := re.match(r"\$recycle\.bin\\(S-1-[\d-]+)\\", path, re.IGNORECASE):
        about.user_sid = match[1]
        about.user_name = about.names.get(match[1])
    return about


def _learn(volume: Volume, kind: str, copy: Path) -> None:
    """Computer name, time zone, drive letter and accounts, from SYSTEM and SOFTWARE."""
    with suppress(ParseFailure, OSError, ValueError, KeyError):
        hive, found = open_hive(copy, volume.about)
        if kind == "system" and found == "system":
            volume.about.computer = computer_of(hive)
            volume.about.zone = volume.about.zone or zone_of(hive)
        if kind == "software" and found == "software":
            for sid, folder in profiles_of(hive).items():
                name = folder.rpartition("\\")[2]
                volume.about.names[sid] = name
                volume.profiles[name.lower()] = sid
            root = hive.values(hive.key("Microsoft\\Windows NT\\CurrentVersion")).get("SystemRoot")
            if isinstance(root, str) and re.match(r"[A-Za-z]:\\", root):
                volume.about.drive = root[:3].upper()


def _read_all(
    files: Callable[[], Iterator[tuple[Found, object]]], volume: Volume, read: _Reader
) -> Iterator:
    """SYSTEM and SOFTWARE are looked at first: the others need what they say."""
    listed = list(files())
    for found, parser in listed:
        kind = found.path.rpartition("\\")[2].lower()
        if parser.id == "registry" and kind in ("system", "software") and 0 < found.size < LARGEST:
            copy = read.work / "look" / "hive"
            copy.parent.mkdir(exist_ok=True)
            with suppress(
                OSError, ValueError, RuntimeError, zipfile.BadZipFile, NotImplementedError
            ):
                found.copy(copy)
                read._sides(found, parser, copy)
                _learn(volume, kind, copy)
            shutil.rmtree(copy.parent, ignore_errors=True)
    for found, parser in listed:
        if volume.about.cancelled():
            return
        if parser.id == "usn_journal" and "mft" in read.kept:
            volume.about.folder = folders_of(read.kept["mft"])
        yield from read(found, parser, volume)
    volume.about.folder = None
    if kept := read.kept.pop("mft", None):
        kept.unlink(missing_ok=True)


# ZIP archives


def _archive(path: Path, about: About, read: _Reader) -> Iterator:
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as error:
        raise ParseFailure(f"The archive cannot be opened: {error}") from error
    with archive:
        entries = {}
        for info in archive.infolist():
            if not info.is_dir():
                entries[info.filename.replace("\\", "/")] = info
        lower = {name.lower(): name for name in entries}

        def wrap(name: str) -> Found:
            info = entries[name]
            return Found(
                name.replace("/", "\\"),
                info.file_size,
                lambda target: _unzip(archive, info, target),
                beside=lambda ending: (
                    wrap(other) if (other := lower.get(_beside(name, ending))) else None
                ),
            )

        # Collections often hold one folder for each computer or drive. Each is read on its own.
        groups: dict[str, list[tuple[Found, object]]] = {}
        images, skipped_logs = [], 0
        for name in sorted(entries):
            root, inner = _split(name)
            if not (parser := _parser_for(inner)):
                if inner.lower().endswith(
                    (".e01", ".dd", ".raw", ".img", ".vmdk", ".vhdx", ".zip")
                ):
                    images.append(name)
                continue
            if (
                parser.id == "evtx"
                and "winevt/logs/" in inner.lower()
                and not read.everything
                and not LOGS.search(inner)
            ):
                skipped_logs += 1
                continue
            found = wrap(name)
            found.path = inner.replace("/", "\\")
            groups.setdefault(root, []).append((found, parser))
        for root, files in sorted(groups.items()):
            files.sort(key=lambda f: (_rank(f[1], f[0].path), f[0].path))
            volume = Volume(root, replace(about, names={}))
            yield from _read_all(lambda files=files: iter(files), volume, read)
        for name in images[:50]:
            yield ParseIssue(
                name,
                "An image or archive inside an archive is not opened. Add it on its own.",
                "skipped",
            )
        if skipped_logs:
            yield ParseIssue("archive", _logs_left_out(skipped_logs), "note")


def _beside(name: str, ending: str) -> str:
    if ending.startswith("/"):
        return (name.rpartition("/")[0] + ending if "/" in name else ending[1:]).lower()
    return (name + ending).lower()


def _split(name: str) -> tuple[str, str]:
    """Separates the folders a collection tool added from the path on the computer."""
    match = re.search(
        r"(^|/)(windows/|users/|\$recycle\.bin/|\$extend/|\$mft$|programdata/)", name, re.IGNORECASE
    )
    if not match:
        folder, _, last = name.rpartition("/")
        return (folder.replace("/", "\\") + "\\" if folder else "", last)
    start = match.start(2)
    return name[:start].replace("/", "\\"), name[start:]


def _rank(parser, path: str) -> int:
    name = path.rpartition("\\")[2].lower()
    if name in ("system", "software", "sam"):
        return 0
    return {"mft": 1, "usn_journal": 2}.get(parser.id, 3)


def _parser_for(path: str):
    path = path.lower()
    for pattern, parser in TARGETS:
        if fnmatch.fnmatchcase(path, pattern.replace("[", "[[]")):
            return parser
    name = path.rpartition("/")[2]
    for pattern, parser in LOOSE:
        if fnmatch.fnmatchcase(name, pattern):
            # Many programs have a file of this name. Only the known folders count then.
            if name in ("history", "system", "software", "sam") and "/" in path:
                return None
            return parser
    return None


def _unzip(archive: zipfile.ZipFile, info: zipfile.ZipInfo, target: Path) -> tuple[int, str]:
    if info.flag_bits & 1:
        raise ValueError("it is encrypted with a password")
    if info.file_size > 100 << 20 and info.file_size > RATIO * max(info.compress_size, 1):
        raise ValueError("it would grow far more than real files do")
    digest, size = hashlib.sha256(), 0
    with archive.open(info) as source, target.open("wb") as out:
        while chunk := source.read(CHUNK):
            size += len(chunk)
            if size > info.file_size:
                raise ValueError("it is larger than the archive says")
            digest.update(chunk)
            out.write(chunk)
    return size, digest.hexdigest()


# Disk images


class _Ewf(pytsk3.Img_Info):
    def __init__(self, files: list[Path]):
        self.handle = pyewf.handle()
        # Opened as Python files, so that names on disk do not have to look like segments.
        self.files = [f.open("rb") for f in files]
        self.handle.open_file_objects(self.files)
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def read(self, offset, size):
        self.handle.seek(offset)
        return self.handle.read(size)

    def get_size(self):
        return self.handle.get_media_size()

    def close(self):
        self.handle.close()
        for f in self.files:
            f.close()


class _Parts(pytsk3.Img_Info):
    """A raw image that was split into numbered files."""

    def __init__(self, files: list[Path]):
        self.files = [f.open("rb") for f in files]
        self.sizes = [f.stat().st_size for f in files]
        super().__init__(url="", type=pytsk3.TSK_IMG_TYPE_EXTERNAL)

    def read(self, offset, size):
        out = b""
        for file, length in zip(self.files, self.sizes, strict=True):
            if offset < length and size:
                file.seek(offset)
                out += (chunk := file.read(min(size, length - offset)))
                offset, size = offset + len(chunk), size - len(chunk)
            offset -= min(offset, length)
        return out

    def get_size(self):
        return sum(self.sizes)

    def close(self):
        for f in self.files:
            f.close()


def _brief(error: Exception) -> str:
    """The libraries give their whole chain of calls. The first and last links say enough."""
    links = [part.partition(": ")[2] or part for part in str(error).rstrip(".").split(". ")]
    return links[0] if len(links) < 2 else f"{links[0]} ({links[-1]})"


BROKEN = (OSError, RuntimeError)  # pytsk3 turns an error while reading an image into the second
NTFS = (pytsk3.TSK_FS_TYPE_NTFS,)
LOCAL_TIME = (
    pytsk3.TSK_FS_TYPE_FAT12,
    pytsk3.TSK_FS_TYPE_FAT16,
    pytsk3.TSK_FS_TYPE_FAT32,
    pytsk3.TSK_FS_TYPE_EXFAT,
)


def _disk(path: Path, about: About, read: _Reader, ewf: bool) -> Iterator:
    try:
        image = (_Ewf if ewf else _Parts)([path, *about.segments])
        image.read(max(image.get_size() - 512, 0), 512)
    except OSError as error:
        hint = " If the image is split, add every part to the same investigation."
        raise ParseFailure(f"The image cannot be read: {_brief(error)}.{hint}") from error
    try:
        found_any = False
        for name, offset, size in _volumes(image):
            if about.cancelled():
                return
            head = image.read(offset, 512)
            if head[3:11] == b"-FVE-FS-":
                yield ParseIssue(
                    name or "volume",
                    "This volume is encrypted with BitLocker. RELICTRA cannot "
                    "unlock it. Make an image of the unlocked volume.",
                    "skipped",
                )
                found_any = True
                continue
            try:
                files = pytsk3.FS_Info(image, offset=offset)
            except BROKEN:
                if size > 1 << 20:
                    yield ParseIssue(name or "volume", "No file system that can be read.", "note")
                continue
            found_any = True
            label = f"{name}\\" if name else ""
            volume = Volume(label, replace(about, names={}))
            yield from _volume(files, volume, read)
        if not found_any:
            raise ParseFailure(
                "The image holds no volume that can be read. It may be incomplete, or one part of "
                "a split image."
            )
    finally:
        image.close()


def _volumes(image) -> list[tuple[str, int, int]]:
    try:
        table = pytsk3.Volume_Info(image)
    except BROKEN:
        return [("", 0, image.get_size())]
    size = table.info.block_size
    parts = [p for p in table if p.flags & pytsk3.TSK_VS_PART_FLAG_ALLOC]
    return [(f"Partition {n}", p.start * size, p.len * size) for n, p in enumerate(parts, 1)]


def _volume(files, volume: Volume, read: _Reader) -> Iterator:
    kind = files.info.ftype
    if kind in NTFS:
        logs = []

        def listed():
            seen = set()
            for pattern, parser in TARGETS:
                for found in _match(files, pattern):
                    if found.path.lower() in seen:
                        continue
                    seen.add(found.path.lower())
                    slashed = found.path.replace("\\", "/")
                    if parser.id == "evtx" and not read.everything and not LOGS.search(slashed):
                        logs.append(found)
                        continue
                    yield found, parser

        yield from _read_all(listed, volume, read)
        if logs:
            yield ParseIssue(volume.label or "volume", _logs_left_out(len(logs)), "note")
        return
    yield from _plain_files(files, volume, read, kind in LOCAL_TIME)


def _logs_left_out(count: int) -> str:
    return (
        f"Event logs that rarely matter and were not read: {count:,}. Extract again with every "
        "file to read them."
    )


def _name(entry) -> str:
    return entry.info.name.name.decode("utf-8", "replace")


def _children(files, inode: int | None, path: str):
    """A damaged folder must not hide the others."""
    with suppress(*BROKEN):
        folder = files.open_dir(inode=inode) if inode is not None else files.open_dir(path="/")
        for entry in folder:
            if entry.info.name and entry.info.meta and _name(entry) not in (".", ".."):
                yield entry


def _match(files, pattern: str) -> Iterator[Found]:
    """Follows a pattern folder by folder. Only folders that can match are opened."""
    steps = pattern.split("/")
    last, _, stream = steps[-1].partition(":")
    level = [(None, "")]
    for step in steps[:-1]:
        deeper = []
        for inode, path in level:
            for entry in _children(files, inode, path):
                name = _name(entry)
                if (
                    entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_DIR
                    and entry.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_ALLOC
                    and _fits(name, step)
                ):
                    deeper.append((entry.info.meta.addr, f"{path}{name}\\"))
        level = deeper
    for inode, path in level:
        for entry in _children(files, inode, path):
            if (
                entry.info.meta.type == pytsk3.TSK_FS_META_TYPE_REG
                and entry.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_ALLOC
                and _fits(_name(entry), last)
            ):
                yield _file(files, inode, path, entry, stream)


def _fits(name: str, pattern: str) -> bool:
    return fnmatch.fnmatchcase(name.lower(), pattern)


def _file(files, folder: int | None, path: str, entry, stream: str = "") -> Found:
    name, meta = _name(entry), entry.info.meta
    size, copy = meta.size, lambda target: _copy(entry, target)
    if stream:
        size = 0
        for a in entry:
            if a.info.name and a.info.name.decode("utf-8", "replace").lower() == stream:
                kind, number, block = a.info.type, a.info.id, files.info.block_size
                parts = [
                    (run.offset * block, min(run.len * block, a.info.size - run.offset * block))
                    for run in a
                    if not run.flags & pytsk3.TSK_FS_ATTR_RUN_FLAG_SPARSE
                ] or [(0, a.info.size)]  # small enough to be kept in the file table itself
                size = sum(length for _, length in parts)
                name = f"{name}:{a.info.name.decode()}"

                def copy(target, kind=kind, number=number, parts=parts):
                    return _copy_parts(entry, kind, number, parts, target)

    def beside(ending: str) -> Found | None:
        wanted = _beside(name, ending)
        for other in _children(files, folder, path):
            if _name(other).lower() == wanted:
                return _file(files, folder, path, other)
        return None

    return Found(
        path + name,
        size,
        copy,
        _moment(meta.mtime, getattr(meta, "mtime_nano", 0)),
        _moment(meta.crtime, getattr(meta, "crtime_nano", 0)),
        beside,
    )


def _moment(seconds: int, nano: int = 0) -> Stamp | None:
    if not seconds or seconds < 0:
        return None
    utc = datetime.fromtimestamp(seconds, UTC).replace(microsecond=nano // 1000)
    return Stamp(f"{utc:%Y-%m-%dT%H:%M:%S.%f}Z", ParsedTime(utc, "us", "utc_in_record"))


def _copy(entry, target: Path) -> tuple[int, str]:
    digest, at, size = hashlib.sha256(), 0, entry.info.meta.size
    with target.open("wb") as out:
        while at < size:
            chunk = entry.read_random(at, min(CHUNK, size - at))
            if not chunk:
                raise ValueError(f"only {at:,} of {size:,} bytes could be read")
            digest.update(chunk)
            out.write(chunk)
            at += len(chunk)
    return at, digest.hexdigest()


def _copy_parts(entry, kind, number, parts, target: Path) -> tuple[int, str]:
    """The change journal starts with gigabytes that were given back. Only the rest is copied."""
    digest, written = hashlib.sha256(), 0
    with target.open("wb") as out:
        for start, length in parts:
            at = 0
            while at < length:
                chunk = entry.read_random(start + at, min(CHUNK, length - at), kind, number)
                if not chunk:
                    raise ValueError(f"only {written:,} bytes could be read")
                digest.update(chunk)
                out.write(chunk)
                at += len(chunk)
                written += len(chunk)
    return written, digest.hexdigest()


def _plain_files(files, volume: Volume, read: _Reader, local: bool) -> Iterator:
    """Volumes without a file table or journal, such as USB sticks: the files themselves."""
    stack, seen = [(None, "")], set()
    left_out = 0
    zone = volume.about.zone or read.config.get("time_zone")
    read.count += 1
    while stack:
        inode, path = stack.pop()
        for entry in _children(files, inode, path):
            if volume.about.cancelled():
                return
            name, meta = _name(entry), entry.info.meta
            deleted = bool(entry.info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
            full = f"{path}{name}"
            if meta.type == pytsk3.TSK_FS_META_TYPE_DIR:
                if meta.addr not in seen and not deleted and name != "$OrphanFiles":
                    seen.add(meta.addr)
                    stack.append((meta.addr, f"{full}\\"))
                continue
            if not path and (name.startswith("$") or name.endswith("(Volume Label Entry)")):
                continue
            if not of_interest(full, read.everything):
                left_out += 1
                continue
            yield from _file_times(full, meta, deleted, volume, local, zone)
    if left_out:
        yield ParseIssue(volume.label or "volume", LEFT_OUT.format(count=left_out), "note")


def _file_times(path, meta, deleted, volume, local, zone) -> Iterator[ParsedEvent]:
    gone = " (since deleted)" if deleted else ""
    for seconds, type_, part, text, meaning in (
        (
            meta.crtime,
            "file.created",
            "created",
            f"File created{gone}",
            "When the file was created on this volume. Copying gives a file a new time.",
        ),
        (
            meta.mtime,
            "file.changed",
            "changed",
            f"File content last changed{gone}",
            "When the content was last changed. A copy keeps the time of the original.",
        ),
    ):
        if not seconds or seconds < 0:
            continue
        if local:  # The Sleuth Kit read the time as if it were this computer's. Undo that.
            stamp = wall_clock(datetime.fromtimestamp(seconds), zone)
            meaning += " This kind of volume keeps local time."
        else:
            stamp = _moment(seconds)
        yield ParsedEvent(
            f"{volume.label}{path}, entry {meta.addr}, {part}",
            type_,
            f"{text}: {path}",
            {
                "path": path,
                "volume": volume.label.rstrip("\\"),
                "entry": meta.addr,
                "file_size": meta.size,
                "stated_time": part,
                **({"deleted": True} if deleted else {}),
            },
            computer=volume.about.computer,
            **stamped(stamp, meaning),
        )
