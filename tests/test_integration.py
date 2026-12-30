import socket, sys, tempfile, threading, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from holly import services, engine
from holly.model import Run
from holly.profile import NORMAL
from holly.scope import Scope


class Listener:
    """A tiny TCP listener on an ephemeral port for connect-scan tests."""

    def __init__(self, banner=b""):
        self.banner = banner
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(16)
        self._stop = False
        self.t = threading.Thread(target=self._serve, daemon=True)
        self.t.start()

    def _serve(self):
        while not self._stop:
            try:
                c, _ = self.sock.accept()
                if self.banner:
                    c.sendall(self.banner)
                time.sleep(0.05)
                c.close()
            except OSError:
                break

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def scope():
    return Scope.build(["127.0.0.1/32"], operator="J", reference="R",
                       authorized=True, modules=["discover", "enumerate", "fingerprint", "assess"])


class TestConnectScan(unittest.TestCase):
    def test_enumerate_finds_listener(self):
        lis = Listener(banner=b"SSH-2.0-OpenSSH_9.6\r\n")
        try:
            run = Run(scope())
            svcs = services.enumerate_host(run, "127.0.0.1", [lis.port], NORMAL)
            ports = [s.port for s in svcs]
            self.assertIn(lis.port, ports)
        finally:
            lis.close()

    def test_closed_port_not_reported(self):
        # Bind then immediately free a port so it is almost certainly closed.
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        run = Run(scope())
        svcs = services.enumerate_host(run, "127.0.0.1", [port], NORMAL)
        self.assertNotIn(port, [x.port for x in svcs])


class TestFullRun(unittest.TestCase):
    def test_run_completes_and_reports(self):
        with tempfile.TemporaryDirectory() as d:
            run = engine.run_assessment(scope(), profile=NORMAL, port_list=[22, 80, 443],
                                        out_dir=Path(d), write_report=True)
            self.assertIsNotNone(run.finished)
            self.assertIn("hosts", run.counts())
            paths = getattr(run, "report_paths", {})
            self.assertTrue(paths and paths["html"].exists())
            # scope is in scope-only: a public target is never touched
            self.assertFalse(run.scope.contains("8.8.8.8"))


if __name__ == "__main__":
    unittest.main()
