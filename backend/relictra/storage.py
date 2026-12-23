"""The evidence store: write once, then only read.

data/incoming/<random>.part                    while bytes arrive
data/work/                                     copies of files inside images, while they are read
data/evidence/<case>/<evidence>/original.bin   read-only original
data/evidence/<case>/<evidence>/manifest.json  provenance, readable without the database

Original file names live in the database and the manifest only, so a hostile name can never
choose a path.
"""

import hashlib
import json
import os
import shutil
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

from .errors import AppError
from .formats import SAMPLE_SIZE

CHUNK = 4 * 1024 * 1024
FREE_SPACE_MARGIN = 256 * 1024 * 1024


class Cancelled(Exception):
    pass


@dataclass(frozen=True)
class HashResult:
    sha256: str
    size: int


def hash_file(path: Path, progress: Callable[[int], None] = lambda n: None) -> HashResult:
    digest, size = hashlib.sha256(), 0
    with path.open("rb") as f:
        while chunk := f.read(CHUNK):
            digest.update(chunk)
            size += len(chunk)
            progress(len(chunk))
    return HashResult(digest.hexdigest(), size)


class Incoming:
    """Bytes on their way in. Hashed as received, then hashed again from disk by commit()."""

    def __init__(self, directory: Path):
        self.path = directory / f"{uuid4()}.part"
        self._file = self.path.open("xb")
        self._digest = hashlib.sha256()
        self.size = 0
        self.head = b""

    def write(self, chunk: bytes) -> None:
        self._file.write(chunk)
        self._digest.update(chunk)
        self.size += len(chunk)
        if len(self.head) < SAMPLE_SIZE:
            self.head += chunk[: SAMPLE_SIZE - len(self.head)]

    def finish(self, progress: Callable[[int], None] = lambda n: None) -> str:
        """Flush to disk, read everything back, and return the SHA-256 both passes agree on."""
        self._file.flush()
        os.fsync(self._file.fileno())
        self._file.close()
        received = self._digest.hexdigest()
        on_disk = hash_file(self.path, progress)
        if (on_disk.sha256, on_disk.size) != (received, self.size):
            raise AppError(
                500, "write_verification_failed",
                "The copy on disk does not match the bytes that were received. "
                "Nothing was added. Check the disk before you try again.",
            )
        return received

    def abort(self) -> None:
        self._file.close()
        self.path.unlink(missing_ok=True)


class EvidenceStore:
    def __init__(self, data_dir: Path):
        self.root = data_dir / "evidence"
        self.incoming_dir = data_dir / "incoming"
        self.root.mkdir(parents=True, exist_ok=True)
        self.incoming_dir.mkdir(parents=True, exist_ok=True)
        # Copies of files inside images live here while they are read.
        self.work_dir = data_dir / "work"

    def clear_incoming(self) -> int:
        leftovers = list(self.incoming_dir.glob("*.part"))
        for path in leftovers:
            path.unlink()
        shutil.rmtree(self.work_dir, ignore_errors=True)
        self.work_dir.mkdir(exist_ok=True)
        return len(leftovers)

    def require_space(self, size: int) -> None:
        free = shutil.disk_usage(self.root).free
        if size + FREE_SPACE_MARGIN > free:
            raise AppError(
                507, "disk_full",
                f"The evidence needs {size:,} bytes but only {free:,} bytes are free.",
            )

    def receive(self) -> Incoming:
        return Incoming(self.incoming_dir)

    def original(self, case_id: str, evidence_id: str) -> Path:
        return self.root / case_id / evidence_id / "original.bin"

    def commit(self, incoming: Incoming, case_id: str, evidence_id: str, manifest: dict) -> None:
        target = self.original(case_id, evidence_id)
        target.parent.mkdir(parents=True)
        manifest_path = target.parent / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        os.replace(incoming.path, target)
        # On Windows this sets the read-only attribute.
        target.chmod(0o444)
        manifest_path.chmod(0o444)

    def rollback(self, case_id: str, evidence_id: str) -> None:
        """Undo commit() when the database refused the record."""
        folder = self.original(case_id, evidence_id).parent
        for path in folder.glob("*"):
            path.chmod(0o600)
            path.unlink()
        if folder.exists():
            folder.rmdir()
