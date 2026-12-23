"""Recognise evidence formats from content.

Detection answers "what does this look like", never "what happened". The file name is only
used to report a disagreement, and to tell apart formats whose content has no mark of its own.
`parsing` states what RELICTRA itself can do with a format; "available" means that a tested parser
ships with it.
"""

import csv
import json
import re
import struct
from dataclasses import dataclass

SAMPLE_SIZE = 64 * 1024


@dataclass(frozen=True)
class Format:
    id: str
    label: str
    extensions: tuple[str, ...] = ()
    parsing: str = "available"


CATALOGUE = {
    f.id: f
    for f in (
        Format("evtx", "Windows event log (EVTX)", (".evtx",)),
        Format("ewf", "EnCase disk image (E01)", (".e", ".ex", ".s", ".l")),
        Format("raw_disk", "Raw disk or volume image",
               (".raw", ".dd", ".img", ".bin", ".000", ".001")),
        Format("zip", "ZIP archive", (".zip",)),
        Format("registry", "Windows registry hive"),
        Format("prefetch", "Windows prefetch file", (".pf",)),
        Format("lnk", "Windows shortcut (LNK)", (".lnk",)),
        Format("jumplist", "Windows jump list",
               (".automaticdestinations-ms", ".customdestinations-ms")),
        Format("recycle_bin", "Recycle bin record ($I)"),
        Format("mft", "NTFS file table ($MFT)"),
        Format("usn_journal", "NTFS change journal ($UsnJrnl:$J)"),
        Format("sqlite", "Browser history (SQLite)"),
        Format("chromium_session", "Browser tabs (SNSS)"),
        Format("chromium_cache", "Index of a browser cache"),
        Format("esedb", "ESE database (SRUDB.dat, WebCacheV01.dat)"),
        Format("setupapi", "Device installation log (setupapi.dev.log)", (".log",)),
        Format("pca", "Compatibility assistant log of Windows 11 (PcaAppLaunchDic, PcaGeneralDb)",
               (".txt",)),
        Format("powershell_history", "PowerShell command history", (".txt",)),
        Format("json", "JSON document", (".json",)),
        Format("jsonl", "JSON Lines", (".jsonl", ".json", ".ndjson", ".log")),
        Format("csv", "Delimited text (CSV)", (".csv", ".tsv", ".txt", ".log")),
    )
}


@dataclass(frozen=True)
class Detection:
    format: str
    confidence: str  # signature | parsed | heuristic | none
    note: str = ""


def _signature(head: bytes) -> tuple[str, str] | None:
    if head.startswith(b"ElfFile\x00"):
        return "evtx", ""
    if head.startswith((b"EVF\x09\x0d\x0a\xff\x00", b"LVF\x09\x0d\x0a\xff\x00")):
        segment = struct.unpack_from("<H", head, 9)[0] if len(head) >= 11 else 1
        note = "" if segment == 1 else (
            f"This is segment {segment} of a split image. The first segment is needed to read it."
        )
        return "ewf", note
    if head.startswith(b"EVF2\x0d\x0a\x81\x00"):
        return "ewf", "EnCase 7 format (Ex01)."
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip", ""
    if head.startswith(b"regf"):
        return "registry", ""
    if head.startswith(b"MAM\x04") or head[4:8] == b"SCCA":
        return "prefetch", ""
    if head.startswith(b"SQLite format 3\x00"):
        return "sqlite", ""
    if head.startswith(b"SNSS"):
        return "chromium_session", ""
    if head.startswith(b"\xc3\xca\x03\xc1"):
        return "chromium_cache", ""
    if head.startswith(bytes.fromhex("4c0000000114020000000000c000000000000046")):
        return "lnk", ""
    if head[4:8] == b"\xef\xcd\xab\x89":
        return "esedb", ""
    if head.startswith(b"FILE0"):
        return "mft", ""
    if head.lstrip(b"\xef\xbb\xbf").startswith(b"[Device Install Log]"):
        return "setupapi", ""
    if _is_journal(head):
        return "usn_journal", ""
    return _disk(head)


def _is_journal(head: bytes) -> bool:
    """A change journal is records one after the other. Two in a row are no accident."""
    at = 0
    for _ in range(2):
        if len(head) < at + 60:
            return False
        length, major, minor = struct.unpack_from("<IHH", head, at)
        fixed = {2: 60, 3: 76}.get(major)
        if fixed is None or minor or length % 8 or not fixed <= length <= 1024:
            return False
        if struct.unpack_from("<H", head, at + fixed - 2)[0] != fixed:
            return False
        at += length
    return True


def _by_name(filename: str, head: bytes) -> str | None:
    """Formats whose content looks like others. The name decides, if the content allows it."""
    name = filename.casefold()
    if name.endswith(".automaticdestinations-ms") and head.startswith(
        bytes.fromhex("d0cf11e0a1b11ae1")
    ):
        return "jumplist"
    if name.endswith(".customdestinations-ms") and head[:4] == b"\x02\x00\x00\x00":
        return "jumplist"
    if name.startswith("$i") and len(head) >= 24 and head[:8] in (
        b"\x01" + bytes(7), b"\x02" + bytes(7)
    ):
        return "recycle_bin"
    if re.fullmatch(r"pca(applaunchdic|generaldb\d)\.txt", name):
        return "pca"
    if name == "consolehost_history.txt":
        return "powershell_history"
    # A journal begins with a long stretch that Windows has given back.
    if (name.endswith("$j") or "usnjrnl" in name) and not any(head):
        return "usn_journal"
    return None


def _disk(head: bytes) -> tuple[str, str] | None:
    if head[3:11] == b"NTFS    ":
        return "raw_disk", "NTFS volume."
    if head[3:11] == b"-FVE-FS-":
        return "raw_disk", "BitLocker-encrypted volume. It must be unlocked before analysis."
    if head[3:11] == b"EXFAT   ":
        return "raw_disk", "exFAT volume."
    if head[82:90] == b"FAT32   ":
        return "raw_disk", "FAT32 volume."
    if head[512:520] == b"EFI PART":
        return "raw_disk", "GPT partition table."
    if head[510:512] == b"\x55\xaa":
        entries = [head[446 + i * 16 : 462 + i * 16] for i in range(4)]
        used = [e for e in entries if e[4] != 0 and struct.unpack_from("<I", e, 12)[0] > 0]
        if used and all(e[0] in (0x00, 0x80) for e in entries):
            return "raw_disk", "MBR partition table."
    return None


def _decode(head: bytes, complete: bool) -> str | None:
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding, usable = "utf-16", head[: len(head) // 2 * 2]
    else:
        encoding, usable = "utf-8-sig", head
    for trim in range(1 if complete else 4):  # a cut sample may end inside a character
        try:
            text = usable[: len(usable) - trim].decode(encoding)
        except UnicodeDecodeError:
            continue
        control = sum(ord(c) < 32 and c not in "\t\r\n" for c in text)
        return None if control else text
    return None


def _is_json(text: str) -> bool:
    try:
        json.loads(text)
    except (ValueError, RecursionError):
        return False
    return True


def _text(head: bytes, complete: bool) -> Detection | None:
    text = _decode(head, complete)
    if not text or not text.strip():
        return None
    lines = [line for line in text.splitlines() if line.strip()]
    whole = lines if complete else lines[:-1]  # the last line may be cut

    if text.lstrip()[0] in "{[":
        if complete and _is_json(text):
            return Detection("json", "parsed")
        if len(whole) >= 2 and all(_is_json(line) for line in whole[:20]):
            return Detection("jsonl", "parsed" if complete and len(whole) <= 20 else "heuristic")
        if complete:
            return Detection("unknown", "none", "Starts like JSON but does not parse as JSON.")
        return Detection("json", "heuristic", "Only the start of the file was examined.")

    for delimiter in ",;\t|":
        rows = list(csv.reader(whole[:20], delimiter=delimiter))
        if len(rows) < 2 or len(rows[0]) < 2:
            continue
        uneven = sum(len(r) != len(rows[0]) for r in rows)
        if uneven <= len(rows) // 5:  # real exports sometimes hold a damaged row
            note = "Some rows have a different number of fields." if uneven else ""
            return Detection("csv", "heuristic", note)
    return None


def detect(filename: str, head: bytes, size: int) -> Detection:
    """`head` is the first SAMPLE_SIZE bytes (or the whole file when it is smaller)."""
    if size == 0:
        return Detection("empty", "parsed", "The file has no content.")

    if found := _signature(head):
        result = Detection(found[0], "signature", found[1])
    elif format_ := _by_name(filename, head):
        result = Detection(format_, "heuristic", "Recognised by its name and its first bytes.")
    else:
        result = _text(head, complete=len(head) >= size) or Detection("unknown", "none")

    dot = filename.rfind(".")
    extension = filename[dot:].lower() if dot > 0 else ""
    return _with_name_check(result, extension)


def _matches(extension: str, fmt: Format) -> bool:
    if fmt.id == "ewf":  # .e01, .ex01, .s01, .l01 and later segments
        return extension.rstrip("0123456789") in fmt.extensions
    return extension in fmt.extensions


def _with_name_check(result: Detection, extension: str) -> Detection:
    if not extension:
        return result
    fmt = CATALOGUE.get(result.format)
    if fmt and fmt.extensions and not _matches(extension, fmt):
        warning = f"The content is {fmt.label}, but the name ends in {extension}."
    elif not fmt and any(_matches(extension, f) for f in CATALOGUE.values()):
        warning = f"The name ends in {extension}, but the content does not match that format."
    else:
        return result
    return Detection(result.format, result.confidence, f"{result.note} {warning}".strip())
