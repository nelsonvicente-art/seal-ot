"""Small JSON-over-HTTP helpers shared by the range services (standard library only)."""

from __future__ import annotations

import json
import threading
import traceback
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

# A route answers (status, body). GET routes take no argument, POST routes take the decoded JSON body.
GetRoute = Callable[[], tuple[int, dict]]
PostRoute = Callable[[dict], tuple[int, dict]]


def json_server(get: dict[str, GetRoute], post: dict[str, PostRoute],
                host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """An HTTP server for the given routes. Requests are handled one at a time, in arrival order."""
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code: int, body: dict):
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _answer(self, call):
            """Run a route under the lock. An unexpected error answers 500 with its message, so a
            client sees a server fault for what it is and never mistakes it for a network cut."""
            with lock:
                try:
                    code, body = call()
                except Exception as e:  # noqa: BLE001 - reported to the client, then logged
                    traceback.print_exc()
                    code, body = 500, {"error": f"{type(e).__name__}: {e}"}
            self._send(code, body)

        def do_GET(self):
            route = get.get(self.path)
            if route is None:
                return self._send(404, {"error": "not found"})
            self._answer(route)

        def do_POST(self):
            route = post.get(self.path)
            if route is None:
                return self._send(404, {"error": "not found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
            except (ValueError, json.JSONDecodeError):
                return self._send(400, {"error": "body must be JSON"})
            self._answer(lambda: route(body))

    return ThreadingHTTPServer((host, port), Handler)


def serve_in_background(server: ThreadingHTTPServer) -> str:
    """Start the server on a daemon thread and return its base URL."""
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address[:2]
    return f"http://{host}:{port}"


class HttpStatusError(Exception):
    def __init__(self, status: int, body: str):
        super().__init__(f"HTTP {status}: {body[:200]}")
        self.status = status


def post_json(url: str, body: dict, timeout: float = 5.0) -> dict:
    """POST a JSON body and return the JSON answer. Raises HttpStatusError on a non-2xx answer
    and OSError (urllib.error.URLError, ConnectionError, timeout) when the peer cannot be reached."""
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise HttpStatusError(e.code, e.read().decode(errors="replace")) from None


def get_json(url: str, timeout: float = 5.0) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.load(r)
