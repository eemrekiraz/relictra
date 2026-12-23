import struct

import pytest

from relictra.formats import detect

LNK = bytes.fromhex("4c0000000114020000000000c000000000000046")

OLE = bytes.fromhex("d0cf11e0a1b11ae1")


def usn():
    return struct.pack("<IHH", 64, 2, 0) + b"\x00" * 48 + struct.pack("<HH", 4, 60) + b"\x00" * 4


def mbr(entry=b"\x80\x20\x21\x00\x07\xfe\xff\xff\x00\x08\x00\x00\x00\x00\x10\x00"):
    return b"\xfa" * 446 + entry + b"\x00" * 48 + b"\x55\xaa" + b"\x00" * 512


@pytest.mark.parametrize(
    "name,head,expected",
    [
        ("a.evtx", b"ElfFile\x00" + b"\x00" * 100, "evtx"),
        ("a.E01", b"EVF\x09\x0d\x0a\xff\x00\x01\x01\x00\x00\x00", "ewf"),
        ("a.zip", b"PK\x03\x04rest", "zip"),
        ("empty.zip", b"PK\x05\x06" + b"\x00" * 18, "zip"),
        ("SYSTEM", b"regf" + b"\x00" * 100, "registry"),
        ("X.pf", b"MAM\x04" + b"\x00" * 20, "prefetch"),
        ("X.pf", struct.pack("<I", 30) + b"SCCA" + b"\x00" * 20, "prefetch"),
        ("History", b"SQLite format 3\x00" + b"\x00" * 100, "sqlite"),
        ("a.lnk", LNK, "lnk"),
        ("SRUDB.dat", b"\x00\x00\x00\x00\xef\xcd\xab\x89" + b"\x00" * 20, "esedb"),
        ("$MFT", b"FILE0\x00" + b"\x00" * 100, "mft"),
        ("setupapi.dev.log", b"[Device Install Log]\r\n     OS Version = 10.0", "setupapi"),
        ("$J", usn() * 2, "usn_journal"),
        ("$UsnJrnl_$J", b"\x00" * 4096, "usn_journal"),
        ("zeros.bin", b"\x00" * 4096, "unknown"),
        ("a.automaticDestinations-ms", OLE + b"\x00" * 504, "jumplist"),
        ("letter.doc", OLE + b"\x00" * 504, "unknown"),
        ("a.customDestinations-ms", b"\x02" + b"\x00" * 30, "jumplist"),
        ("$I103S5F.jpg", b"\x02" + b"\x00" * 30, "recycle_bin"),
        ("disk.raw", mbr(), "raw_disk"),
        ("vol.dd", b"\xeb\x52\x90NTFS    " + b"\x00" * 499 + b"\x55\xaa", "raw_disk"),
        ("a.json", b'{"a": 1}', "json"),
        ("a.json", b'\xef\xbb\xbf[{"a": 1}]', "json"),
        ("a.jsonl", b'{"a": 1}\n{"a": 2}\n', "jsonl"),
        ("a.csv", b"time,event\n1,2\n", "csv"),
        ("a.csv", "time;event\n1;2\n".encode("utf-16"), "csv"),
        ("empty.evtx", b"", "empty"),
        ("x.bin", b"\x01\x02\x03\x04" * 10, "unknown"),
    ],
)
def test_format_comes_from_content(name, head, expected):
    assert detect(name, head, len(head)).format == expected


def test_extension_that_disagrees_with_content_is_reported():
    d = detect("holiday.jpg", b"ElfFile\x00" + b"\x00" * 100, 108)
    assert d.format == "evtx"
    assert ".jpg" in d.note


def test_file_named_evtx_without_the_signature_is_not_called_evtx():
    d = detect("Security.evtx", b"garbage garbage", 15)
    assert d.format == "unknown"
    assert ".evtx" in d.note


def test_truncated_json_is_not_reported_as_valid():
    d = detect("a.json", b'{"a": [1, 2', 11)
    assert d.format == "unknown"


def test_json_longer_than_the_sample_is_marked_heuristic():
    head = b"[" + b'{"a": 1},' * 1000
    d = detect("a.json", head, 10_000_000)
    assert (d.format, d.confidence) == ("json", "heuristic")


def test_later_ewf_segment_is_called_out():
    d = detect("a.E02", b"EVF\x09\x0d\x0a\xff\x00\x01\x02\x00\x00\x00", 1000)
    assert d.format == "ewf"
    assert "segment 2" in d.note


def test_mbr_signature_alone_is_not_a_disk():
    # 0x55AA at 510 also ends other boot-sector-like data; a partition entry must be valid.
    assert detect("x.bin", mbr(entry=b"\x13" * 16), 1024).format == "unknown"
