"""Prints a finished report as PDF with the Edge or Chrome that is already on the computer.

Windows 10 and 11 come with Edge, so nothing has to be installed. The browser gets an empty
profile of its own and cannot look up any address, and the page it prints holds no scripts.
"""

import os
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

from .storage import Cancelled

SECONDS = 180
# How long to wait for the PDF after a browser ended well without one.
HANDOVER_SECONDS = 20
WINDOWS = (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe")
COMMANDS = ("microsoft-edge", "google-chrome", "chromium", "chromium-browser")


class PdfError(Exception):
    pass


def find_browser(chosen: Path | None = None) -> str | None:
    if chosen:
        return str(chosen) if chosen.is_file() else None
    for variable in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        if folder := os.environ.get(variable):
            for program in WINDOWS:
                if (path := Path(folder) / program).is_file():
                    return str(path)
    return next((path for c in COMMANDS if (path := shutil.which(c))), None)


def print_page(
    browser: str, source: Path, target: Path, cancelled: Callable[[], bool] = lambda: False
) -> None:
    with tempfile.TemporaryDirectory(prefix="relictra-pdf-", ignore_cleanup_errors=True) as own:
        # Printed beside the profile and copied when complete, so that nothing that arrives late
        # can appear among the reports.
        printed = Path(own) / "printed.pdf"
        command = [
            browser, "--headless", "--disable-gpu", "--no-first-run",
            "--no-default-browser-check", "--disable-extensions", "--disable-sync",
            "--disable-background-networking", "--disable-component-update",
            "--host-resolver-rules=MAP * ~NOTFOUND", "--no-proxy-server",
            f"--user-data-dir={own}",
            "--no-pdf-header-footer", f"--print-to-pdf={printed}",
            # Without this, Edge starts itself again and the process started here ends at once.
            "--edge-skip-compat-layer-relaunch",
        ]
        if getattr(os, "geteuid", lambda: 1)() == 0:
            command.append("--no-sandbox")  # Chrome refuses to start as root otherwise
        try:
            process = subprocess.Popen(
                [*command, source.resolve().as_uri()], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except OSError as error:
            raise PdfError(f"The browser could not be started: {error.strerror}.") from error
        try:
            deadline = time.monotonic() + SECONDS
            while process.poll() is None:
                if cancelled():
                    raise Cancelled
                if time.monotonic() > deadline:
                    raise PdfError(f"The browser did not finish within {SECONDS} seconds.")
                time.sleep(0.1)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
        deadline = time.monotonic() + (HANDOVER_SECONDS if process.returncode == 0 else 0)
        while not _complete(printed):
            if cancelled():
                raise Cancelled
            if time.monotonic() >= deadline:
                raise PdfError(
                    f"The browser wrote no complete PDF (exit code {process.returncode})."
                )
            time.sleep(0.1)
        shutil.copyfile(printed, target)


def _complete(path: Path) -> bool:
    if not path.is_file() or path.stat().st_size < 100:
        return False
    with path.open("rb") as f:
        head = f.read(5)
        f.seek(-64, os.SEEK_END)
        return head == b"%PDF-" and b"%%EOF" in f.read()
