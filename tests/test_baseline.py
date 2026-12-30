"""Tests for run-to-run diffing and the baseline store."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from holly import baseline
from holly.model import Finding, Host, Run, Service
from holly.scope import Scope


def make_run(ref="ENGAGE-1", services=(), findings=(), hosts=("127.0.0.1",)):
    run = Run(Scope.build(["127.0.0.1/32"], operator="J", reference=ref,
                          authorized=True, modules=["all"]))
    for ip in hosts:
        run.add_host(Host(ip=ip))
    for svc in services:
        run.add_service(svc)
    for f in findings:
        run.add_finding(f)
    return run


class TestIndexAndDiff(unittest.TestCase):
    def test_index_shape(self):
        run = make_run(services=[Service(ip="127.0.0.1", port=22, name="ssh")])
        idx = baseline.index(run)
        self.assertIn("127.0.0.1", idx["hosts"])
        self.assertIn("127.0.0.1/tcp/22", idx["services"])
        self.assertEqual(idx["reference"], "ENGAGE-1")

    def test_added_removed_changed(self):
        old = baseline.index(make_run(
            services=[Service(ip="127.0.0.1", port=22, name="ssh", version="8.9")]))
        new = baseline.index(make_run(
            services=[Service(ip="127.0.0.1", port=22, name="ssh", version="9.6"),
                      Service(ip="127.0.0.1", port=80, name="http")]))
        d = baseline.diff(old, new)
        self.assertIn("127.0.0.1/tcp/80", d["services"]["added"])
        self.assertIn("127.0.0.1/tcp/22", d["services"]["changed"])   # version moved
        self.assertEqual(d["services"]["removed"], [])

    def test_identical_is_empty(self):
        svc = [Service(ip="127.0.0.1", port=22, name="ssh", version="8.9")]
        d = baseline.diff(baseline.index(make_run(services=svc)),
                          baseline.index(make_run(services=svc)))
        self.assertTrue(baseline.is_empty(d))

    def test_new_finding_detected(self):
        old = baseline.index(make_run())
        new = baseline.index(make_run(findings=[
            Finding("high", "Open Redis", "127.0.0.1", 6379, "d", "r", "e", category="datastore")]))
        d = baseline.diff(old, new)
        keys = [a["key"] for a in d["findings"]["added"]]
        self.assertTrue(any("Open Redis" in k for k in keys))
        self.assertEqual(d["findings"]["added"][0]["severity"], "high")


class TestStore(unittest.TestCase):
    def test_save_and_load_roundtrip(self):
        root = Path(tempfile.mkdtemp())
        idx = baseline.index(make_run(ref="Client/Q4-2026"))
        baseline.save_baseline(root, idx)
        loaded = baseline.load_latest(root, "Client/Q4-2026", ["127.0.0.1/32"])
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["reference"], "Client/Q4-2026")

    def test_load_missing_returns_none(self):
        root = Path(tempfile.mkdtemp())
        self.assertIsNone(baseline.load_latest(root, "nope", ["10.0.0.0/30"]))


class TestApplyAndCompare(unittest.TestCase):
    def test_apply_surfaces_new_high_finding(self):
        run = make_run()
        d = {"baseline_run": "r0", "current_run": "r1",
             "hosts": {"added": ["10.0.0.9"], "removed": []},
             "services": {"added": [], "removed": [], "changed": []},
             "findings": {"added": [{"key": "127.0.0.1|6379|Open Redis", "severity": "high"}],
                          "removed": []}}
        baseline.apply_diff(run, d)
        titles = [f.title for f in run.findings()]
        self.assertTrue(any("New since last baseline: Open Redis" in t for t in titles))
        self.assertTrue(any(t == "Change since last baseline" for t in titles))

    def test_compare_and_record_first_run_then_diff(self):
        root = Path(tempfile.mkdtemp())
        out = Path(tempfile.mkdtemp())

        run1 = make_run(services=[Service(ip="127.0.0.1", port=22, name="ssh")])
        first = baseline.compare_and_record(run1, root, out, "stem1")
        self.assertIsNone(first)                       # no prior baseline

        run2 = make_run(services=[Service(ip="127.0.0.1", port=22, name="ssh"),
                                  Service(ip="127.0.0.1", port=6379, name="redis")],
                        findings=[Finding("high", "Open Redis", "127.0.0.1", 6379,
                                          "d", "r", "e", category="datastore")])
        d = baseline.compare_and_record(run2, root, out, "stem2")
        self.assertIsNotNone(d)
        self.assertIn("127.0.0.1/tcp/6379", d["services"]["added"])
        self.assertTrue((out / "stem2.diff.json").exists())
        self.assertTrue(any("New since last baseline" in f.title for f in run2.findings()))


if __name__ == "__main__":
    unittest.main()
