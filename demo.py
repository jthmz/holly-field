#!/usr/bin/env python3
"""Holly Field 2.0 — self-contained synthetic demo.

Stands up a couple of harmless listeners on loopback, then runs a *real*,
fully scoped Holly assessment against 127.0.0.1 only and writes the
HTML/JSON/CSV report. It exercises the whole pipeline — discovery →
enumeration → fingerprint → assessment → report — without touching a real
network and without any external tooling.

Everything here is synthetic and in scope: the scope is 127.0.0.1/32, the
authorization reference is literally "SYNTHETIC-DEMO", and the gated modules
(credentials, capture) are deliberately left OFF. Run it as a normal user:

    python3 demo.py
"""
from __future__ import annotations

import socket
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from holly import netutil
from holly.engine import run_assessment
from holly.profile import NORMAL
from holly.scope import Scope

REDIS_PORT = 6379          # an open datastore → should surface as HIGH
ADMIN_PORT = 8080          # an exposed admin login page → should surface as MEDIUM


class _AdminHandler(BaseHTTPRequestHandler):
    """A stand-in for a router/appliance admin interface left on the network."""

    _BODY = (b"<!doctype html><html><head><title>EdgeRouter Admin Login</title>"
             b"</head><body><h1>Sign in</h1>"
             b"<form><input name=user><input type=password></form>"
             b"</body></html>")

    def do_GET(self):  # noqa: N802 (http.server API)
        self.send_response(200)
        self.send_header("Server", "lighttpd/1.4.55")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(self._BODY)))
        self.end_headers()
        self.wfile.write(self._BODY)

    def do_HEAD(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Server", "lighttpd/1.4.55")
        self.end_headers()

    def log_message(self, *_a):  # silence the default stderr logging
        pass


def _fake_redis(stop: threading.Event) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", REDIS_PORT))
    srv.listen(16)
    srv.settimeout(0.3)
    while not stop.is_set():
        try:
            conn, _ = srv.accept()
            conn.close()
        except OSError:
            pass
    srv.close()


def _port_free(port: int) -> bool:
    # Use the same SO_REUSEADDR the real listeners use, so a harmless TIME_WAIT
    # socket left by a previous run doesn't make this falsely report "busy".
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def main() -> int:
    for port in (REDIS_PORT, ADMIN_PORT):
        if not _port_free(port):
            print(f"Port {port} is already in use; free it (or stop that service) and rerun.")
            return 1

    stop = threading.Event()
    redis_thread = threading.Thread(target=_fake_redis, args=(stop,), daemon=True)
    httpd = ThreadingHTTPServer(("127.0.0.1", ADMIN_PORT), _AdminHandler)
    http_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    redis_thread.start()
    http_thread.start()
    time.sleep(0.2)

    print("Holly Field 2.0 — synthetic demo (loopback only, authorized, gated modules off).\n")
    try:
        scope = Scope.build(
            ["127.0.0.1/32"], operator="demo", reference="SYNTHETIC-DEMO",
            authorized=True,
            modules=["discover", "enumerate", "fingerprint", "assess"],
            local_nets=netutil.local_networks())
        out_dir = Path(tempfile.mkdtemp(prefix="holly-demo-"))
        run = run_assessment(
            scope, profile=NORMAL,
            port_list=[22, 443, ADMIN_PORT, REDIS_PORT],
            out_dir=out_dir, write_report=True)
    finally:
        stop.set()
        httpd.shutdown()

    counts = run.counts()
    print(f"\n  {counts['hosts']} host · {counts['services']} services · "
          f"{counts['findings']} findings "
          f"({counts.get('sev_high', 0)} high, {counts.get('sev_medium', 0)} medium)")
    for finding in run.findings():
        if finding.severity in ("critical", "high", "medium"):
            print(f"    [{finding.severity.upper():>8}] {finding.title}  —  {finding.target()}")

    paths = getattr(run, "report_paths", {})
    if paths.get("html"):
        print(f"\n  Open the report:  {paths['html']}")

    # The demo must always surface the open datastore and the admin web surface;
    # if it doesn't, the pipeline regressed.
    titles = " ".join(f.title.lower() for f in run.findings())
    assert "redis" in titles or "datastore" in titles, "expected an open-datastore finding"
    assert "administrative" in titles or "admin" in titles, "expected an admin-surface finding"
    print("\n  Demo OK — synthetic report generated and findings verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
