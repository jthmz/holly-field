"""The command deck — a localhost web console with a live event stream.

A hardened little server: it binds to 127.0.0.1 only, gates its API behind a
per-session token, sets a strict CSP, and streams scan events over SSE to the
browser deck. It starts and watches exactly one run at a time.
"""
from __future__ import annotations

import json
import secrets
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import netutil, tools
from .engine import default_report_dir, run_assessment
from .model import Run, iter_events
from .profile import PROFILES, get as get_profile
from .ports import parse_port_spec
from .scope import Scope, ScopeError
from .version import VERSION

WEB_DIR = Path(__file__).resolve().parent / "web"
STATIC = {
    "deck.css": "text/css; charset=utf-8",
    "deck.js": "application/javascript; charset=utf-8",
    "mark.svg": "image/svg+xml",
}


class Deck:
    """Shared console state: the live run, its bus, and the worker thread."""

    def __init__(self, out_dir: Path | None = None) -> None:
        self.token = secrets.token_urlsafe(18)
        self.out_dir = Path(out_dir) if out_dir else default_report_dir()
        self.lock = threading.Lock()
        self.run: Run | None = None
        self.worker: threading.Thread | None = None

    def busy(self) -> bool:
        if self.run is not None and self.run.finished is None and not self.run.cancelled.is_set():
            return True
        return self.worker is not None and self.worker.is_alive()

    def start(self, params: dict) -> dict:
        with self.lock:
            if self.busy():
                return {"ok": False, "error": "A run is already in progress."}
            try:
                scope = _scope_from_params(params)
                profile = get_profile(params.get("intensity"))
                port_list = parse_port_spec(params.get("ports"))
            except (ScopeError, ValueError) as exc:
                return {"ok": False, "error": str(exc)}

            run = Run(scope)
            self.run = run

            def job() -> None:
                # Drive the engine on our shared Run so SSE clients see every event.
                run_assessment(run=run, profile=profile, port_list=port_list,
                               out_dir=self.out_dir, write_report=True)

            self.worker = threading.Thread(target=job, name="holly-run", daemon=True)
            self.worker.start()
            return {"ok": True, "scope": scope.to_dict(), "profile": profile.name}

    def cancel(self) -> dict:
        with self.lock:
            if self.run and self.busy():
                self.run.cancelled.set()
                self.run.note("Cancellation requested by operator.")
                return {"ok": True}
        return {"ok": False, "error": "No run in progress."}

    def snapshot(self) -> dict:
        with self.lock:
            if not self.run:
                return {"idle": True, "busy": False}
            snap = self.run.snapshot()
            snap["busy"] = self.busy()
            snap["idle"] = False
            paths = getattr(self.run, "report_paths", None)
            if paths:
                snap["report"] = {k: str(v) for k, v in paths.items()}
            cap = getattr(self.run, "capture_summary", None)
            if cap:
                snap["capture"] = cap
            return snap


# --- scope from browser params --------------------------------------------
def _scope_from_params(p: dict) -> Scope:
    targets = p.get("targets") or []
    if isinstance(targets, str):
        targets = [t for t in targets.replace(",", " ").split() if t]
    excludes = p.get("excludes") or []
    if isinstance(excludes, str):
        excludes = [t for t in excludes.replace(",", " ").split() if t]
    modules = p.get("modules") or list(("discover", "enumerate", "fingerprint", "assess"))
    return Scope.build(
        targets, operator=p.get("operator", ""), reference=p.get("reference", ""),
        authorized=bool(p.get("authorized")), allow_public=bool(p.get("allow_public")),
        allow_large=bool(p.get("allow_large")), excludes=excludes, modules=modules,
        local_nets=netutil.local_networks(), note=p.get("note", ""))


# --- HTTP handler ----------------------------------------------------------
def make_handler(deck: Deck):
    class Handler(BaseHTTPRequestHandler):
        server_version = f"HollyField/{VERSION}"
        protocol_version = "HTTP/1.1"

        def _auth_ok(self, qs: dict) -> bool:
            tok = (qs.get("t", [""])[0] or self.headers.get("X-Holly-Token", ""))
            return secrets.compare_digest(tok, deck.token)

        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, obj, code: int = 200) -> None:
            self._send(code, json.dumps(obj).encode(), "application/json; charset=utf-8")

        def log_message(self, *a) -> None:  # keep the terminal clean
            pass

        def do_GET(self) -> None:
            u = urlparse(self.path)
            qs = parse_qs(u.query)
            path = u.path
            if path == "/" or path == "/index.html":
                return self._page()
            if path.startswith("/static/"):
                return self._static(path[len("/static/"):])
            if path == "/api/tools":
                return self._guard(qs, lambda: self._json(
                    {"tools": tools.summary(), "privileged": tools.privileged(),
                     "profiles": {k: {"blurb": v.blurb, "warn": v.warn} for k, v in PROFILES.items()}}))
            if path == "/api/localnets":
                return self._guard(qs, lambda: self._json(
                    {"networks": netutil.local_networks()}))
            if path == "/api/state":
                return self._guard(qs, lambda: self._json(deck.snapshot()))
            if path == "/api/stream":
                return self._stream(qs)
            if path == "/api/report":
                return self._guard(qs, self._report)
            return self._send(404, b"not found", "text/plain; charset=utf-8")

        def do_HEAD(self) -> None:
            self.do_GET()

        def do_POST(self) -> None:
            u = urlparse(self.path)
            qs = parse_qs(u.query)
            if not self._auth_ok(qs):
                return self._json({"ok": False, "error": "unauthorized"}, 403)
            length = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(min(length, 1_000_000)) if length else b"{}"
            try:
                params = json.loads(raw or b"{}")
            except ValueError:
                return self._json({"ok": False, "error": "bad JSON"}, 400)
            if u.path == "/api/start":
                return self._json(deck.start(params))
            if u.path == "/api/cancel":
                return self._json(deck.cancel())
            return self._json({"ok": False, "error": "not found"}, 404)

        # -- helpers --
        def _guard(self, qs, fn) -> None:
            if not self._auth_ok(qs):
                return self._json({"error": "unauthorized"}, 403)
            fn()

        def _page(self) -> None:
            html = (WEB_DIR / "deck.html").read_text(encoding="utf-8")
            html = html.replace("__TOKEN__", deck.token).replace("__VERSION__", VERSION)
            csp = ("default-src 'none'; img-src 'self' data:; style-src 'self'; "
                   "script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'")
            self._send(200, html.encode(), "text/html; charset=utf-8",
                       {"Content-Security-Policy": csp})

        def _static(self, name: str) -> None:
            if name not in STATIC:
                return self._send(404, b"no", "text/plain")
            data = (WEB_DIR / name).read_bytes()
            self._send(200, data, STATIC[name])

        def _report(self) -> None:
            snap = deck.snapshot()
            rep = snap.get("report", {})
            html_path = rep.get("html")
            if not html_path or not Path(html_path).exists():
                return self._send(404, b"no report yet", "text/plain; charset=utf-8")
            data = Path(html_path).read_bytes()
            self._send(200, data, "text/html; charset=utf-8")

        def _stream(self, qs) -> None:
            if not self._auth_ok(qs):
                return self._json({"error": "unauthorized"}, 403)
            run = deck.run
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            if run is None:
                try:
                    self.wfile.write(b": idle\n\n")
                except OSError:
                    pass
                return
            stop = threading.Event()
            try:
                for ev in iter_events(run.bus, stop, replay=True, idle=2):
                    if ev is None:
                        # Idle: close a finished run's stream, else keep alive.
                        if run.finished and not deck.busy():
                            break
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                        continue
                    payload = json.dumps(ev.to_dict())
                    self.wfile.write(f"data: {payload}\n\n".encode())
                    self.wfile.flush()
                    if ev.kind == "report":
                        break
            except (OSError, BrokenPipeError):
                pass
            finally:
                stop.set()

    return Handler


def serve(deck: Deck, host: str = "127.0.0.1", port: int = 7272,
          open_page: bool = True) -> tuple[ThreadingHTTPServer, str]:
    httpd = ThreadingHTTPServer((host, port), make_handler(deck))
    httpd.daemon_threads = True
    url = f"http://{host}:{httpd.server_address[1]}/?t={deck.token}"
    if open_page:
        threading.Timer(0.6, lambda: _open(url)).start()
    return httpd, url


def _open(url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:
        pass
