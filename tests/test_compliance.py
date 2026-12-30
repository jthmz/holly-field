"""Tests for the compliance control mapping and its report integration."""
import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from holly import compliance, report
from holly.model import Finding, Run
from holly.scope import Scope


def run_obj():
    return Run(Scope.build(["127.0.0.1/32"], operator="J", reference="R",
                           authorized=True, modules=["all"]))


class TestCatalog(unittest.TestCase):
    def test_frameworks(self):
        fw = compliance.frameworks()
        self.assertEqual(set(fw), {"pci", "nist", "cis"})

    def test_every_category_maps_all_frameworks(self):
        cat = compliance.catalog()["by_category"]
        for category, m in cat.items():
            self.assertEqual(set(m), {"pci", "nist", "cis"},
                             f"{category} is missing a framework")
            for fw, ids in m.items():
                self.assertTrue(ids, f"{category}/{fw} is empty")

    def test_controls_for_known_and_unknown(self):
        self.assertIn("pci", compliance.controls_for("datastore"))
        self.assertEqual(compliance.controls_for("nope"), {})

    def test_flat_controls(self):
        flat = compliance.flat_controls("cleartext")
        self.assertTrue(all(":" in c for c in flat))
        self.assertTrue(any(c.startswith("pci:") for c in flat))


class TestSummary(unittest.TestCase):
    def test_counts_per_control(self):
        run = run_obj()
        run.add_finding(Finding("high", "A", "127.0.0.1", 23, "d", "r", "e", category="cleartext"))
        run.add_finding(Finding("high", "B", "127.0.0.1", 21, "d", "r", "e", category="cleartext"))
        run.add_finding(Finding("high", "C", "127.0.0.1", 6379, "d", "r", "e", category="datastore"))
        s = compliance.summary(run)
        # Two cleartext findings both map to PCI 4.2.1 -> count 2.
        self.assertEqual(s["coverage"]["pci"].get("4.2.1"), 2)
        self.assertIn("1.3.1", s["coverage"]["pci"])     # from datastore


class TestReportIntegration(unittest.TestCase):
    def test_csv_and_json_carry_controls(self):
        run = run_obj()
        run.add_finding(Finding("high", "Redis open", "127.0.0.1", 6379,
                                "d", "r", "e", category="datastore"))
        d = Path(tempfile.mkdtemp())
        paths = report.write_all(run, d)

        rows = list(csv.DictReader(io.StringIO(Path(paths["csv"]).read_text())))
        self.assertIn("pci_dss", rows[0])
        self.assertTrue(rows[0]["pci_dss"])              # non-empty mapping

        snap = json.loads(Path(paths["json"]).read_text())
        self.assertIn("compliance", snap)
        self.assertIn("coverage", snap["compliance"])

        html = Path(paths["html"]).read_text()
        self.assertIn("Compliance coverage", html)
        self.assertIn("PCI", html)


if __name__ == "__main__":
    unittest.main()
