"""Tests for the nuclei integration: severity/field mapping, matched-at
parsing, the single-pass scan, and the self-gating no-op when nuclei is absent.

nuclei is not installed in CI, so the scan is driven with a fake tools.run that
returns synthetic JSONL — the parsing and gating are what we verify.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from holly import fingerprint
from holly.model import Host, Run, Service
from holly.profile import NORMAL
from holly.scope import Scope


def scope():
    return Scope.build(["127.0.0.1/32"], operator="J", reference="R",
                       authorized=True, modules=["all"])


class TestNucleiMapping(unittest.TestCase):
    def test_split_hostport_url(self):
        self.assertEqual(fingerprint._split_hostport("http://127.0.0.1:8080/x"),
                         ("127.0.0.1", 8080))
        self.assertEqual(fingerprint._split_hostport("https://10.0.0.5/admin"),
                         ("10.0.0.5", 443))
        self.assertEqual(fingerprint._split_hostport("10.0.0.5:9000"),
                         ("10.0.0.5", 9000))
        self.assertEqual(fingerprint._split_hostport(""), ("", None))

    def test_finding_from_nuclei(self):
        data = {
            "template-id": "exposed-panel",
            "matched-at": "http://127.0.0.1:8080/admin",
            "info": {"name": "Admin Panel Exposed", "severity": "high",
                     "description": "An administrative panel is reachable.",
                     "reference": ["https://ref.example/1"]},
        }
        f = fingerprint._finding_from_nuclei(data)
        self.assertEqual(f.severity, "high")
        self.assertEqual(f.title, "nuclei: Admin Panel Exposed")
        self.assertEqual(f.ip, "127.0.0.1")
        self.assertEqual(f.port, 8080)
        self.assertIn("template=exposed-panel", f.evidence)
        self.assertIn("https://ref.example/1", f.refs)
        self.assertEqual(f.category, "nuclei")

    def test_unknown_severity_collapses_to_info(self):
        f = fingerprint._finding_from_nuclei({"template-id": "t", "info": {}})
        self.assertEqual(f.severity, "info")


class TestNucleiScan(unittest.TestCase):
    def setUp(self):
        self._have = fingerprint.tools.have
        self._run = fingerprint.tools.run

    def tearDown(self):
        fingerprint.tools.have = self._have
        fingerprint.tools.run = self._run

    def _run_with_http(self):
        run = Run(scope())
        run.add_host(Host(ip="127.0.0.1"))
        run.add_service(Service(ip="127.0.0.1", port=8080, name="http"))
        return run

    def test_noop_without_nuclei(self):
        fingerprint.tools.have = lambda name: False
        run = self._run_with_http()
        self.assertEqual(fingerprint.nuclei_scan(run, NORMAL), 0)
        self.assertEqual(len(run.findings()), 0)

    def test_parses_jsonl_into_findings(self):
        jsonl = (
            '{"template-id":"exposed-panel","matched-at":"http://127.0.0.1:8080/admin",'
            '"info":{"name":"Admin Panel","severity":"high"}}\n'
            'garbage line that is not json\n'
            '{"template-id":"weak-tls","matched-at":"127.0.0.1:8080",'
            '"info":{"name":"Weak TLS","severity":"medium"}}\n'
        )
        fingerprint.tools.have = lambda name: name == "nuclei"
        fingerprint.tools.run = lambda *a, **k: (0, jsonl, "")
        run = self._run_with_http()
        added = fingerprint.nuclei_scan(run, NORMAL)
        self.assertEqual(added, 2)                       # the garbage line is skipped
        sevs = sorted(f.severity for f in run.findings())
        self.assertEqual(sevs, ["high", "medium"])

    def test_no_targets_is_noop(self):
        fingerprint.tools.have = lambda name: name == "nuclei"
        run = Run(scope())                               # no http services
        self.assertEqual(fingerprint.nuclei_scan(run, NORMAL), 0)


if __name__ == "__main__":
    unittest.main()
