"""Builds the Windows package: RELICTRA with its own Python, ready to run from a folder.

    python tools/package_windows.py            (writes release/RELICTRA-<version>-windows-x64.zip)

Needs pip, the internet, and a built interface (`npm run build` and `npm ci` in frontend).
It runs on Windows and Linux. The same sources give the same ZIP, byte for byte.
"""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# The Python Software Foundation's own Windows build, as published on nuget.org.
PYTHON = "3.14.11"
PYTHON_URL = f"https://api.nuget.org/v3-flatcontainer/python/{PYTHON}/python.{PYTHON}.nupkg"
PYTHON_SHA256 = "8a4fa1ea5416120d30b6488ac4757cd0ccca3f132e3b7da22d696ccad30090ae"

# Parts of Python that RELICTRA never runs.
UNUSED = ("include/", "libs/", "Scripts/", "Lib/site-packages/", "Lib/ensurepip/", "Lib/idlelib/",
          "Lib/test/", "Lib/tkinter/", "Lib/turtledemo/", "Lib/venv/", "pythonw.exe")  # fmt: skip
SOURCES = ("README.md", "LICENSE", ".env.example", "start.bat", "docs", "demo", "backend/relictra",
           "backend/requirements.txt", "frontend/dist")  # fmt: skip


def add_python(folder: Path) -> None:
    print(f"Python {PYTHON}")
    with tempfile.TemporaryFile() as archive:
        with urllib.request.urlopen(PYTHON_URL) as response:
            shutil.copyfileobj(response, archive)
        archive.seek(0)
        if hashlib.file_digest(archive, "sha256").hexdigest() != PYTHON_SHA256:
            raise SystemExit("The downloaded Python is not the expected file. Nothing was built.")
        with zipfile.ZipFile(archive) as z:
            for name in z.namelist():
                inner = name.removeprefix("tools/")
                if inner != name and not inner.endswith("/") and not inner.startswith(UNUSED):
                    write(folder / inner, z.read(name))


def add_packages(site: Path) -> None:
    requirements = ROOT / "backend" / "requirements.txt"
    if re.search(r"^[^#\s].*;", requirements.read_text("utf-8"), re.MULTILINE):
        # pip would judge the condition by this computer, not by Windows.
        raise SystemExit("requirements.txt has a conditional package. This script cannot judge it.")
    print("Packages", flush=True)
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "-q", "--disable-pip-version-check",
         "--target", str(site), "--platform", "win_amd64", "--implementation", "cp",
         "--python-version", PYTHON.rpartition(".")[0], "--only-binary", ":all:",
         "--require-hashes", "--no-deps", "--no-compile", "-r", str(requirements)],
        check=True,
    )  # fmt: skip
    # Start scripts for the computer that built the package. RELICTRA does not use them.
    shutil.rmtree(site / "bin", ignore_errors=True)
    shutil.rmtree(site / "Scripts", ignore_errors=True)


def add_licences(folder: Path, site: Path) -> None:
    """The licence text of everything in the package that others wrote."""
    missing = []
    for info in sorted(site.glob("*.dist-info")):
        name = info.name.removesuffix(".dist-info")
        texts = [f for f in sorted(info.rglob("*")) if f.is_file() and is_licence(f)]
        own = ROOT / "tools" / "licences" / f"{name.partition('-')[0]}.txt"
        texts = texts or ([own] if own.is_file() else [])
        if texts:
            write(folder / "python" / f"{name}.txt", joined(texts))
        else:
            missing.append(name)
    write(folder / "SOURCES.txt", (ROOT / "tools" / "licences" / "SOURCES.txt").read_bytes())
    modules = ROOT / "frontend" / "node_modules"
    lock = json.loads((ROOT / "frontend/package-lock.json").read_text("utf-8"))
    for path, package in lock["packages"].items():
        # Type definitions are used while building and leave nothing in the interface.
        if not path or package.get("dev") or "@types/" in path or path.endswith("/csstype"):
            continue
        name = path.rpartition("node_modules/")[2]
        source = modules.parent / path
        texts = [f for f in sorted(source.glob("*")) if f.is_file() and is_licence(f)]
        if texts:
            file = f"{name.replace('/', '-')}-{package['version']}.txt"
            write(folder / "interface" / file, joined(texts))
        elif not package.get("optional") or source.is_dir():
            missing.append(name)
    if missing:
        raise SystemExit(f"No licence text was found for: {', '.join(missing)}")


def is_licence(file: Path) -> bool:
    named = re.match(r"(licen[cs]e|copying|notice)", file.name, re.IGNORECASE)
    return "licenses" in file.parts or bool(named)


def joined(files: list[Path]) -> bytes:
    return b"\n\n".join(f.read_bytes() for f in files)


def add_sources(folder: Path) -> None:
    for name in SOURCES:
        source = ROOT / name
        if source.is_dir():
            shutil.copytree(
                source, folder / name, ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
            )
        elif source.is_file():
            write(folder / name, source.read_bytes())
        elif name != "LICENSE":
            raise SystemExit(f"{name} is missing. Build the interface first.")
        else:
            print("Note: there is no LICENSE file, so nobody else may use this package yet.")


def write(file: Path, content: bytes) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(content)


def pack(folder: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for file in sorted(p for p in folder.rglob("*") if p.is_file()):
            # A fixed time and system, so that the same content always gives the same ZIP.
            name = file.relative_to(folder.parent).as_posix()
            entry = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.create_system = 0
            z.writestr(entry, file.read_bytes())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("--out", type=Path, default=ROOT / "release", help="folder for the ZIP")
    out = parser.parse_args().out
    version = re.search(
        r'__version__ = "(.+)"', (ROOT / "backend/relictra/__init__.py").read_text("utf-8")
    )[1]
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary) / f"RELICTRA-{version}"
        add_sources(folder)
        add_python(folder / "python")
        site = folder / "python" / "Lib" / "site-packages"
        add_packages(site)
        add_licences(folder / "licences", site)
        target = out / f"RELICTRA-{version}-windows-x64.zip"
        pack(folder, target)
    with target.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    target.with_suffix(".zip.sha256").write_text(f"{digest}  {target.name}\n", "utf-8")
    print(f"{target}\n{target.stat().st_size / 1e6:.1f} MB, SHA-256 {digest}")


if __name__ == "__main__":
    main()
