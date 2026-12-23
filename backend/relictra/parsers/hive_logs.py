"""Finishes a registry hive that Windows had not finished writing.

Windows writes changes to .LOG1 and .LOG2 first, and later to the hive. On a running computer the
newest changes are only there. This applies them to a WORKING COPY, as Windows does at its next
start. The format is documented by Maxim Suhanov (github.com/msuhanov/regf).
"""

import struct
from pathlib import Path

SEED = 0x82EF4D887A4E55C5
LARGEST = 0x7FFF_F000
YEAR_2000, YEAR_2100 = 125_911_584_000_000_000, 157_469_184_000_000_000
OLDER = -1


def _marvin32(data: bytes) -> int:
    low, high = SEED & 0xFFFFFFFF, SEED >> 32
    rest = len(data) % 4
    last = (b"\x80" + b"\0" * 3) if rest == 0 else data[-rest:] + b"\x80" + b"\0" * (3 - rest)
    words = (
        *struct.unpack(f"<{len(data) // 4}I", data[: len(data) - rest]),
        struct.unpack("<I", last)[0],
        0,
    )
    for word in words:
        low = (low + word) & 0xFFFFFFFF
        high ^= low
        low = ((low << 20 | low >> 12) + high) & 0xFFFFFFFF
        high = (high << 9 | high >> 23) & 0xFFFFFFFF ^ low
        low = ((low << 27 | low >> 5) + high) & 0xFFFFFFFF
        high = (high << 19 | high >> 13) & 0xFFFFFFFF
    return high << 32 | low


def _entries(log: bytes) -> list[tuple[int, int, list[tuple[int, bytes]]]]:
    """Reads entries up to the first that is damaged: nothing after it can be trusted."""
    found = []
    at = 512
    while log[at : at + 4] == b"HvLE" and at + 40 <= len(log):
        size, _, sequence, bins, count = struct.unpack_from("<5I", log, at + 4)
        first, second = struct.unpack_from("<QQ", log, at + 24)
        end = at + size
        data = at + 40 + count * 8
        if size < 40 or end > len(log) or data > end or bins % 4096 or bins > LARGEST:
            break
        if _marvin32(log[at + 40 : end]) != first or _marvin32(log[at : at + 32]) != second:
            break
        pages = []
        for n in range(count):
            offset, length = struct.unpack_from("<II", log, at + 40 + n * 8)
            if data + length > end or offset + length > bins:
                return found
            pages.append((offset, log[data : data + length]))
            data += length
        found.append((sequence, bins, pages))
        at = end
    return found


def _newest_key(hive: bytes) -> int:
    """The latest time at which any key of the hive was written."""
    newest, at = 0, hive.find(b"nk", 4096)
    while at >= 0:
        # Cells lie at multiples of 8 behind their size, which is negative while they are in use.
        if at % 8 == 4 and at + 12 <= len(hive) and hive[at - 1] & 0x80:
            written = struct.unpack_from("<Q", hive, at + 4)[0]
            if YEAR_2000 < written < YEAR_2100:
                newest = max(newest, written)
        at = hive.find(b"nk", at + 2)
    return newest


def finish(hive: Path, logs: list[Path]) -> int:
    """Returns how many log entries were applied. 0 means that the hive was left as it is, OLDER
    that it holds newer changes than its log files. They can be copied minutes apart when the image
    is made on a running computer, and would then turn the hive back."""
    data = bytearray(hive.read_bytes())
    if len(data) < 4096 or data[:4] != b"regf":
        return 0
    first, second = struct.unpack_from("<II", data, 4)
    if first == second:
        return 0
    entries = {}
    for log in logs:
        for sequence, bins, pages in _entries(log.read_bytes()):
            entries.setdefault(sequence, (bins, pages))
    # The hive holds everything before its second number. A log that was started later begins with
    # everything not yet in the hive, so the first number may be higher. After it, no gap may come.
    sequence = min((n for n in entries if n >= second), default=second)
    applied, before = 0, _newest_key(data)
    while sequence in entries:
        bins, pages = entries[sequence]
        if len(data) < 4096 + bins:
            data.extend(bytes(4096 + bins - len(data)))
        for offset, page in pages:
            data[4096 + offset : 4096 + offset + len(page)] = page
        struct.pack_into("<I", data, 40, bins)
        applied += 1
        sequence += 1
    if applied and _newest_key(data) < before:
        return OLDER
    if applied:
        struct.pack_into("<II", data, 4, sequence, sequence)
        checksum = 0
        for word in struct.unpack_from("<127I", data):
            checksum ^= word
        struct.pack_into("<I", data, 508, {0: 1, 0xFFFFFFFF: 0xFFFFFFFE}.get(checksum, checksum))
        hive.write_bytes(data)
    return applied
