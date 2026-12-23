"""Tries an extracted Windows package: starts it, reads the demo image and makes a report.

    python tools/check_package.py C:\\path\\to\\RELICTRA-1.1.0
    python tools/check_package.py C:\\path\\to\\RELICTRA-1.1.0 --ask    asks the local AI model too

Everything is stored in a temporary folder that is removed afterwards. The data folder of the
package is not touched.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote

PORT = 8799
QUESTIONS = (
    "Were files from the Kestrel folder copied to a USB drive?",
    "Who deleted the drawings, and when?",
    "Did alex send the files by e-mail?",
)


def call(method: str, path: str, body=None, headers=None):
    raw = isinstance(body, bytes)
    data = body if raw or body is None else json.dumps(body).encode()
    kind = "application/octet-stream" if raw else "application/json"
    request = urllib.request.Request(
        f"http://127.0.0.1:{PORT}{path}", data, {"Content-Type": kind, **(headers or {})},
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as reply:
            content = reply.read()
            return json.loads(content) if "json" in reply.headers["Content-Type"] else content
    except urllib.error.HTTPError as error:
        raise SystemExit(f"FAILED {method} {path}: {error.code} {error.read()[:500]!r}") from error


def finished(job: dict, seconds: int = 120) -> dict:
    end = time.monotonic() + seconds
    while job["status"] in ("queued", "running"):
        if time.monotonic() > end:
            raise SystemExit(f"FAILED: {job['kind']} did not finish in {seconds} s")
        time.sleep(0.3)
        job = call("GET", f"/api/jobs/{job['id']}")
    if job["status"] != "succeeded":
        raise SystemExit(f"FAILED: {job['kind']}: {job['error']}")
    return job


def expect(name: str, found, wanted) -> None:
    print(f"{'ok    ' if found == wanted else 'FAILED'} {name}: {found}")
    if found != wanted:
        raise SystemExit(f"expected {wanted}")


def walk(package: Path, ask: bool) -> None:
    version = call("GET", "/api/system")["version"]
    print(f"RELICTRA {version}")
    page = call("GET", "/")
    expect("interface is served", b'<div id="root">' in page, True)
    call("PUT", "/api/settings", {"analyst_name": "Package check"})
    case = call("POST", "/api/cases", {"title": "SYNTHETIC", "timezone": "Europe/Istanbul"})["id"]
    image = package / "demo" / "relictra-demo-SYNTHETIC.E01"
    meta = quote(json.dumps({"filename": image.name, "synthetic": True}))
    evidence = call("POST", f"/api/cases/{case}/evidence", image.read_bytes(),
                    {"X-Evidence-Metadata": meta})
    expect("SHA-256 of the image", evidence["sha256"],
           hashlib.sha256(image.read_bytes()).hexdigest())
    finished(call("POST", f"/api/evidence/{evidence['id']}/parse", {}))
    run = call("GET", f"/api/evidence/{evidence['id']}/runs")[0]
    expect("files read inside the image", run["file_count"], 11)
    expect("events", run["event_count"], 274)
    finished(call("POST", f"/api/cases/{case}/analysis"))
    unusual = call("GET", f"/api/cases/{case}/connections?unusual=true")
    expect("unusual activity", sorted(c["rule"] for c in unusual["items"]), [
        "backdated_file", "cleaner_run", "download_run", "mass_deletion", "odd_hours",
        "odd_startup",
    ])
    event = call("GET", f"/api/cases/{case}/timeline?limit=1")["items"][0]
    call("PUT", f"/api/cases/{case}/marks/{event['event_key']}", {"note": "Checked"})
    finished(call("POST", f"/api/cases/{case}/reports", {"title": "Package check"}))
    report = call("GET", "/api/reports")[0]["id"]
    expect("HTML report", b"R1" in call("GET", f"/api/reports/{report}/html"), True)
    expect("PDF report", call("GET", f"/api/reports/{report}/pdf")[:5], b"%PDF-")
    finished(call("POST", f"/api/evidence/{evidence['id']}/verify"))
    expect("log", call("GET", "/api/audit/verify")["valid"], True)
    if not ask:
        return
    state = call("GET", "/api/ai")
    print(f"\n{state['detail']}, model {state['selected']}")
    for question in QUESTIONS:
        began = time.monotonic()
        finished(call("POST", f"/api/cases/{case}/inquiries", {"question": question}), 900)
        found = call("GET", f"/api/cases/{case}/inquiries")[0]
        found = call("GET", f"/api/inquiries/{found['id']}")
        texts = {g["text"].split()[0]: g["text"] for g in found["given"]}
        print(f"\n=== {question}\n    {time.monotonic() - began:.0f} s, answerable: "
              f"{found['answerable']}, read {found['given_count']} of {found['event_count']}")
        for c in found["claims"]:
            records = " ".join(("-" if r["stance"] == "against" else "") + r["label"]
                               for r in c["records"])
            print(f"  {c['kind']} [{c['confidence']}] {c['title']} {c['text']} ({records})")
            for note in c["notes"]:
                print(f"      ! {note}")
            for r in c["records"]:
                if r["label"] in texts:
                    print(f"      {texts.pop(r['label'])[:160]}")
        for r in found["refused"]:
            print(f"  REFUSED {r['text']} | {r['reason']}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("package", type=Path)
    parser.add_argument("--ask", action="store_true", help="ask the local AI model too")
    options = parser.parse_args()
    package = options.package.resolve()
    own = package / "python" / "python.exe"
    command = [str(own), "-E", "-s"] if own.is_file() else [sys.executable]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as data:
        server = subprocess.Popen(
            [*command, "-m", "relictra"], cwd=package / "backend",
            env={**os.environ, "RELICTRA_DATA_DIR": data, "RELICTRA_PORT": str(PORT)},
        )
        try:
            for _ in range(120):
                if server.poll() is not None:
                    raise SystemExit("FAILED: RELICTRA stopped while starting")
                try:
                    call("GET", "/api/health")
                    break
                except (urllib.error.URLError, ConnectionError):
                    time.sleep(0.5)
            walk(package, options.ask)
            print("\nAll checks passed.")
        finally:
            server.terminate()
            server.wait(20)


if __name__ == "__main__":
    main()
