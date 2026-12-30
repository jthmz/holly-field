"""Tests for web screenshotting. Target-selection and thumbnail embedding run
always; the real capture is guarded on a Chrome/Chromium binary being present.
"""
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from holly import screenshots
from holly.model import Host, Run, Service
from holly.profile import NORMAL
from holly.scope import Scope


def scope():
    return Scope.build(["127.0.0.1/32"], operator="J", reference="SHOT",
                       authorized=True, modules=["all"])


class _Page(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<title>Test Admin</title><h1>Portal</h1>"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_a):
        pass


class TestTargetSelection(unittest.TestCase):
    def test_http_targets_in_scope_only(self):
        run = Run(scope())
        run.add_host(Host(ip="127.0.0.1"))
        run.add_service(Service(ip="127.0.0.1", port=8080, name="http"))
        run.add_service(Service(ip="127.0.0.1", port=22, name="ssh"))
        targets = screenshots._http_targets(run)
        self.assertIn(("127.0.0.1", 8080, False), targets)
        self.assertFalse(any(p == 22 for _ip, p, _tls in targets))


class TestThumbnails(unittest.TestCase):
    def test_thumbnails_embed_data_uri(self):
        run = Run(scope())
        d = Path(tempfile.mkdtemp())
        png = d / "shot.png"
        png.write_bytes(b"\x89PNG\r\n\x1a\nfake")
        run.screenshots = {"127.0.0.1:8080": str(png)}
        thumbs = screenshots.thumbnails(run)
        self.assertEqual(len(thumbs), 1)
        self.assertTrue(thumbs[0]["data_uri"].startswith("data:image/png;base64,"))
        self.assertEqual(thumbs[0]["label"], "127.0.0.1:8080")

    def test_no_screenshots_is_empty(self):
        self.assertEqual(screenshots.thumbnails(Run(scope())), [])


@unittest.skipUnless(screenshots.find_chrome(), "no chrome/chromium binary")
class TestRealCapture(unittest.TestCase):
    def test_capture_produces_png(self):
        # Free port, name="http" so it's selected regardless of port number.
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        httpd = ThreadingHTTPServer(("127.0.0.1", port), _Page)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        time.sleep(0.2)
        try:
            run = Run(scope())
            run.add_host(Host(ip="127.0.0.1"))
            run.add_service(Service(ip="127.0.0.1", port=port, name="http"))
            out = screenshots.capture(run, Path(tempfile.mkdtemp()), NORMAL)
        finally:
            httpd.shutdown()
        self.assertEqual(len(out), 1)
        png = Path(next(iter(out.values())))
        self.assertTrue(png.exists() and png.stat().st_size > 0)
        self.assertTrue(screenshots.thumbnails(run)[0]["data_uri"].startswith("data:image/png"))


if __name__ == "__main__":
    unittest.main()
