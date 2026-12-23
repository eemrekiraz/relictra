"""A stand-in for Ollama. It is NOT a model: it returns what a test wrote beforehand.

It speaks Ollama's real HTTP protocol, so RELICTRA's own client, checks and storage are tested as
they are. How well a real model answers cannot be tested this way.
"""

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCAL = {
    "name": "stand-in:latest", "model": "stand-in:latest", "digest": "ab" * 32, "size": 1000,
    "details": {"parameter_size": "0B", "quantization_level": "none"},
    "capabilities": ["completion", "thinking"],
}
HOSTED = {**LOCAL, "name": "hosted:cloud", "remote_host": "https://ollama.com:443",
          "remote_model": "hosted"}
EMBEDDING = {**LOCAL, "name": "embed:latest", "capabilities": ["embedding"]}


class StandIn:
    def __init__(self):
        self.models = [LOCAL, HOSTED, EMBEDDING]
        self.plan = {"event_types": [], "words": [], "start": "", "end": ""}
        self.answer = lambda records: {}
        self.second = lambda prompt: {"why": "", "verdict": "all"}
        self.rewrite = lambda prompt: {"records": [], "text": ""}
        self.error = lambda body: None  # (status, message) to refuse a request
        self.done_reason = "stop"
        self.hold = None  # an Event: answer only once it is set
        self.asked = threading.Event()
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self._send(200, {"version": "0.0.0-stand-in"} if self.path == "/api/version"
                           else {"models": outer.models})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.requests.append(body)
                outer.asked.set()
                if refusal := outer.error(body):
                    return self._send(refusal[0], {"error": refusal[1]})
                if outer.hold:
                    outer.hold.wait(20)
                self.send_response(200)
                self.end_headers()
                try:
                    for part in outer.parts(body):
                        self.wfile.write(json.dumps(part).encode() + b"\n")
                except OSError:
                    pass  # RELICTRA hung up

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        threading.Thread(target=self._server.serve_forever, args=(0.02,), daemon=True).start()

    @property
    def put(self) -> list[dict]:
        """The requests that put the question, without the second looks that follow it."""
        later = {"verdict", "text"}
        return [r for r in self.requests if not later & set(r["format"]["properties"])]

    def parts(self, body):
        if "event_types" in body["format"]["properties"]:
            text = json.dumps(self.plan)
        elif "verdict" in body["format"]["properties"]:
            text = json.dumps(self.second(body["messages"][-1]["content"]))
        elif "text" in body["format"]["properties"]:
            text = json.dumps(self.rewrite(body["messages"][-1]["content"]))
        else:
            answer = self.answer(records_in(body))
            text = answer if isinstance(answer, str) else json.dumps(answer)
        for i in range(0, len(text), 40):
            yield {"message": {"role": "assistant", "content": text[i:i + 40]}, "done": False}
        yield {"message": {"role": "assistant", "content": ""}, "done": True,
               "done_reason": self.done_reason, "prompt_eval_count": 100, "eval_count": 50}

    def close(self):
        self._server.shutdown()
        self._server.server_close()


def records_in(body) -> dict[str, str]:
    """The records in a prompt, by label."""
    text = body["messages"][-1]["content"].split("<records>")[1].split("</records>")[0]
    return {m.group(1): m.group(0) for m in re.finditer(r"^(E\d+) .*$", text, re.M)}


def label_of(records: dict[str, str], *parts: str) -> str:
    return next(k for k, v in records.items() if all(p in v for p in parts))
