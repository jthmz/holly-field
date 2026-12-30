"""Tests for the fragile-host safety layer and the --exclude-file control."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from holly import cli, fragile
from holly.model import Run, Service
from holly.profile import INSANE, STEALTH
from holly.scope import Scope, ScopeError


def scope(cidr="10.0.0.0/29"):
    return Scope.build([cidr], operator="J", reference="R", authorized=True, modules=["all"])


class TestFragileDetection(unittest.TestCase):
    def test_detect_by_port(self):
        run = Run(scope())
        run.add_service(Service(ip="10.0.0.1", port=502, name="modbus"))
        self.assertEqual(fragile.looks_fragile_services(run, "10.0.0.1"), [502])

    def test_detect_by_vendor_hint(self):
        run = Run(scope())
        run.add_service(Service(ip="10.0.0.1", port=80, name="http",
                                product="Siemens SIMATIC HMI"))
        self.assertEqual(fragile.looks_fragile_services(run, "10.0.0.1"), [80])

    def test_ordinary_host_not_fragile(self):
        run = Run(scope())
        run.add_service(Service(ip="10.0.0.1", port=22, name="ssh", product="OpenSSH"))
        self.assertEqual(fragile.looks_fragile_services(run, "10.0.0.1"), [])


class TestGentle(unittest.TestCase):
    def test_softens_intensity(self):
        g = fragile.gentle(INSANE)
        self.assertLessEqual(g.port_concurrency, 16)
        self.assertLessEqual(g.nmap_timing, 2)
        self.assertGreaterEqual(g.connect_timeout, 2.0)
        self.assertIn("fragile", g.name)
        # original is untouched (frozen dataclass copied, not mutated)
        self.assertEqual(INSANE.port_concurrency, 1024)


class TestNoteFragile(unittest.TestCase):
    def test_adds_info_finding(self):
        run = Run(scope())
        fragile.note_fragile(run, "10.0.0.1", [502])
        findings = run.findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "info")
        self.assertEqual(findings[0].category, "fragile")
        self.assertIn("Modbus", findings[0].detail)
        self.assertTrue(any("Fragile/OT device" in n for n in run.audit))


class TestProbe(unittest.TestCase):
    def test_probe_closed_host_returns_empty(self):
        # No ICS ports listen on loopback; probe should come back clean and fast.
        self.assertEqual(fragile.probe("127.0.0.1", STEALTH), [])


class TestExcludeFile(unittest.TestCase):
    def test_reads_and_strips_comments(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("# do not scan\n10.0.0.5\n\n192.168.1.0/30  # the PLC vlan\n")
            path = fh.name
        try:
            self.assertEqual(cli._read_exclude_file(path), ["10.0.0.5", "192.168.1.0/30"])
        finally:
            Path(path).unlink()

    def test_missing_file_raises_scopeerror(self):
        with self.assertRaises(ScopeError):
            cli._read_exclude_file("/no/such/exclude/file.txt")

    def test_none_is_empty(self):
        self.assertEqual(cli._read_exclude_file(None), [])


if __name__ == "__main__":
    unittest.main()
