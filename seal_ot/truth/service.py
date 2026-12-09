"""Truth service: the simulated clock and the true state of every asset.

Emulators ask this service what to show. The scorer uses the same model to
know what really happened.
"""

from __future__ import annotations

import argparse
import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .model import Site, load_site, power_w


class SimClock:
    """Seconds since the start of the run, optionally faster than real time."""

    def __init__(self, speed: float = 1.0):
        self.speed = speed
        self._t0 = time.monotonic()

    def now(self) -> float:
        return (time.monotonic() - self._t0) * self.speed


class Truth:
    def __init__(self, site: Site, clock: SimClock):
        self.site = site
        self.clock = clock
        self._lock = threading.Lock()
        self._acc: dict[str, list] = {a: [0, 0.0, 0.0] for a in site.assets}

    def now(self) -> float:
        return self.clock.now()

    def asset_state(self, asset_id: str) -> dict:
        """Power now and energy counters up to the last whole second."""
        if asset_id not in self.site.assets:
            raise KeyError(asset_id)
        second = int(self.clock.now())
        with self._lock:
            acc = self._acc[asset_id]
            while acc[0] < second:
                w = power_w(self.site, asset_id, acc[0])
                if w >= 0:
                    acc[1] += w / 3600
                else:
                    acc[2] -= w / 3600
                acc[0] += 1
            pos, neg = acc[1], acc[2]
        return {
            "asset": asset_id,
            "second": second,
            "power_w": power_w(self.site, asset_id, second),
            "energy_pos_wh": pos,
            "energy_neg_wh": neg,
        }


def make_server(truth: Truth, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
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

        def do_GET(self):
            if self.path == "/v1/now":
                self._send(200, {"second": truth.now()})
            elif self.path.startswith("/v1/asset/"):
                try:
                    self._send(200, truth.asset_state(self.path.rsplit("/", 1)[1]))
                except KeyError:
                    self._send(404, {"error": "unknown asset"})
            else:
                self._send(404, {"error": "not found"})

    return ThreadingHTTPServer((host, port), Handler)


class TruthClient:
    def __init__(self, base_url: str, timeout: float = 3.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _get(self, path: str) -> dict:
        with urllib.request.urlopen(self.base_url + path, timeout=self.timeout) as r:
            return json.load(r)

    def now(self) -> float:
        return self._get("/v1/now")["second"]

    def asset_state(self, asset_id: str) -> dict:
        return self._get(f"/v1/asset/{asset_id}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="SEAL-OT truth service")
    ap.add_argument("--site", required=True)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8600)
    ap.add_argument("--speed", type=float, default=1.0)
    args = ap.parse_args(argv)
    server = make_server(Truth(load_site(args.site), SimClock(args.speed)), args.host, args.port)
    print(f"truth listening on {args.host}:{args.port} speed={args.speed}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
