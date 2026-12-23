"""Talks to an Ollama server. Only http.client: no proxy settings apply and nothing is retried.

Ollama can also list models that run on somebody else's servers. Records must not leave this
computer that way, so such models are never offered or used.
"""

import http.client
import ipaddress
import json
import socket
import threading
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from .errors import AppError
from .storage import Cancelled

QUICK = 3  # seconds, for questions about the server itself
SILENCE = 900  # seconds without a sign of life while a model loads and reads


class OllamaError(AppError):
    def __init__(self, message: str, code: str = "ollama_failed"):
        super().__init__(503, code, message)


@dataclass(frozen=True)
class Model:
    name: str
    digest: str
    size: int
    parameters: str
    quantization: str
    capabilities: tuple[str, ...]


@dataclass(frozen=True)
class Reply:
    text: str
    complete: bool
    prompt_tokens: int
    output_tokens: int


def _message(body: bytes, status: int) -> str:
    try:
        return str(json.loads(body)["error"])[:500]
    except (ValueError, KeyError, TypeError):
        return f"HTTP status {status}"


class Ollama:
    def __init__(self, url: str):
        self.url = url.rstrip("/")
        self._parts = urlsplit(self.url)

    @property
    def is_local(self) -> bool:
        host = self._parts.hostname or ""
        try:
            return ipaddress.ip_address(host).is_loopback
        except ValueError:
            return host == "localhost"

    def _connect(self, timeout: float) -> http.client.HTTPConnection:
        kind = (
            http.client.HTTPSConnection if self._parts.scheme == "https"
            else http.client.HTTPConnection
        )
        return kind(self._parts.hostname, self._parts.port, timeout=timeout)

    def _json(self, method: str, path: str, body: dict | None = None) -> dict:
        connection = self._connect(QUICK)
        try:
            connection.request(
                method, f"{self._parts.path}{path}", json.dumps(body) if body else None,
                {"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            content = response.read()
            if response.status != 200:
                raise OllamaError(f"Ollama answered: {_message(content, response.status)}")
            result = json.loads(content)
            if not isinstance(result, dict):
                raise ValueError("not an object")
            return result
        except (OSError, http.client.HTTPException) as error:
            raise OllamaError(f"No answer from Ollama at {self.url}.", "ollama_missing") from error
        except ValueError as error:
            raise OllamaError(
                f"What answers at {self.url} is not Ollama.", "ollama_missing"
            ) from error
        finally:
            connection.close()

    def version(self) -> str:
        return str(self._json("GET", "/api/version").get("version", "unknown"))[:40]

    def models(self) -> list[Model]:
        """Models that are stored where Ollama runs and can write text."""
        found = []
        for m in self._json("GET", "/api/tags").get("models") or []:
            if m.get("remote_host") or m.get("remote_model"):
                continue
            capabilities = m.get("capabilities")
            if capabilities is None:  # older versions say it only for one model at a time
                shown = self._json("POST", "/api/show", {"model": m["name"]})
                if shown.get("remote_host") or shown.get("remote_model"):
                    continue
                capabilities = shown.get("capabilities") or ["completion"]
            if "completion" not in capabilities:
                continue
            details = m.get("details") or {}
            found.append(
                Model(
                    m["name"], str(m.get("digest", "")), int(m.get("size", 0)),
                    str(details.get("parameter_size", "")),
                    str(details.get("quantization_level", "")), tuple(capabilities),
                )
            )
        return sorted(found, key=lambda m: m.name)

    def chat(
        self,
        model: Model,
        messages: list[dict],
        schema: dict,
        options: dict,
        progress: Callable[[int], None],
        cancelled: Callable[[], bool],
    ) -> Reply:
        """`progress` is told about every piece of text that arrives."""
        body = {
            "model": model.name, "messages": messages, "format": schema, "options": options,
            "stream": True, "keep_alive": "10m",
            # Fail instead of quietly leaving out the beginning of the records
            "truncate": False, "shift": False,
        }
        if "thinking" in model.capabilities:
            body["think"] = False
        try:
            return self._stream(body, progress, cancelled)
        except OllamaError as error:
            # Some models cannot switch their reasoning off
            if "think" not in body or "think" not in error.message:
                raise
            del body["think"]
            return self._stream(body, progress, cancelled)

    def _stream(self, body: dict, progress, cancelled) -> Reply:
        connection = self._connect(SILENCE)
        finished = threading.Event()

        def watch():
            # Reading blocks for minutes while a model loads. Closing the line ends it, and
            # makes Ollama stop working too.
            while not finished.wait(0.2):
                if cancelled():
                    line = connection.sock
                    if line is not None:
                        try:
                            line.shutdown(socket.SHUT_RDWR)  # wakes the reader on Linux
                        except OSError:
                            pass
                        socket.close(line.detach())  # and this one on Windows
                        return

        watcher = threading.Thread(target=watch, daemon=True, name="relictra-ollama-watch")
        try:
            connection.connect()
            watcher.start()
            connection.request(
                "POST", f"{self._parts.path}/api/chat", json.dumps(body),
                {"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            if response.status != 200:
                raise OllamaError(
                    f"Ollama answered: {_message(response.read(), response.status)}"
                )
            text = []
            for line in response:
                if cancelled():
                    raise Cancelled
                if not line.strip():
                    continue
                part = json.loads(line)
                if part.get("error"):
                    raise OllamaError(f"Ollama stopped: {str(part['error'])[:500]}")
                text.append((part.get("message") or {}).get("content") or "")
                progress(1)
                if part.get("done"):
                    return Reply(
                        "".join(text), part.get("done_reason") != "length",
                        int(part.get("prompt_eval_count") or 0), int(part.get("eval_count") or 0),
                    )
            raise OllamaError("Ollama ended the answer before it was complete.")
        except (OSError, http.client.HTTPException, ValueError) as error:
            if cancelled():
                raise Cancelled from error
            raise OllamaError(
                f"The connection to Ollama was lost ({type(error).__name__})."
            ) from error
        finally:
            finished.set()
            connection.close()
