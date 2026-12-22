"""HTTP API: POST /check with {"text": "...", "sender": "..."} or {"messages": [{...}]}."""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__, check

LIMIT = 1_000_000


class Handler(BaseHTTPRequestHandler):
    def reply(self, code, data):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            return self.reply(200, {"ok": True, "version": __version__})
        self.reply(404, {"error": "use POST /check"})

    def do_POST(self):
        if self.path != "/check":
            return self.reply(404, {"error": "use POST /check"})
        try:
            size = int(self.headers.get("Content-Length", 0))
            if size > LIMIT:
                return self.reply(413, {"error": "body too large"})
            data = json.loads(self.rfile.read(size))
            if "messages" in data:
                return self.reply(200, {"results": [check(m["text"], m.get("sender", "")).to_dict() for m in data["messages"]]})
            self.reply(200, check(data["text"], data.get("sender", "")).to_dict())
        except KeyError as e:
            self.reply(400, {"error": f"missing field {e}"})
        except (ValueError, TypeError, AttributeError) as e:
            self.reply(400, {"error": str(e)})

    def log_message(self, *args):
        pass  # messages are private, nothing is logged


def make_server(host="127.0.0.1", port=8000):
    return ThreadingHTTPServer((host, port), Handler)
