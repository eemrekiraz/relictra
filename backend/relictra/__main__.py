import argparse
import json
import socket
import sys
import threading
import time
import urllib.request
import webbrowser

import uvicorn

from .config import Settings
from .main import create_app


def is_relictra(url: str) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"{url}/api/health", timeout=1) as response:
            return json.load(response).get("status") == "ok"
    except (OSError, ValueError, AttributeError):
        return False


def port_in_use(host: str, port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def open_when_ready(url: str) -> None:
    for _ in range(100):
        if is_relictra(url):
            webbrowser.open(url)
            return
        time.sleep(0.2)


def main() -> int:
    parser = argparse.ArgumentParser(prog="relictra")
    parser.add_argument("--open", action="store_true", help="open the interface in a browser")
    args = parser.parse_args()
    settings = Settings()
    url = f"http://{settings.host}:{settings.port}"

    if port_in_use(settings.host, settings.port):
        if is_relictra(url):
            print(f"RELICTRA is already running at {url}")
            if args.open:
                webbrowser.open(url)
            return 0
        print(f"Another program uses port {settings.port}. Set RELICTRA_PORT to a free port.")
        return 1

    print(f"RELICTRA: {url}")
    print(f"Investigation data: {settings.data_dir}")
    print("Keep this window open while you work. Press Ctrl+C to stop.", flush=True)
    if args.open:
        threading.Thread(target=open_when_ready, args=(url,), daemon=True).start()
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
