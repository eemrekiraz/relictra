"""Look for the two programs RELICTRA can use. Reports only what is really on this computer.

Both are optional: evidence is read with libraries that come with RELICTRA.
"""

from . import pdf
from .ollama import Ollama, OllamaError


def _ollama(ollama: Ollama) -> dict:
    try:
        return {"available": True, "detail": f"Version {ollama.version()}"}
    except OllamaError as error:
        return {"available": False, "detail": error.message}


def inspect(ollama: Ollama, pdf_browser=None) -> list[dict]:
    browser = pdf.find_browser(pdf_browser)
    return [
        {
            "id": "ollama", "name": "Ollama", "purpose": "Runs the local model of the AI "
            "investigator", **_ollama(ollama),
        },
        {
            "id": "browser", "name": "Edge or Chrome", "purpose": "Prints reports as PDF",
            "available": browser is not None,
            "detail": browser or "Not found. Reports are then made as HTML only.",
        },
    ]
