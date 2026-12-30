"""Tests for report provenance: manifest hashes, SBOM shape, and signing gate."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from holly import provenance, report
from holly.model import Finding, Run
from holly.scope import Scope


def run_obj():
    sc = Scope.build(["127.0.0.1/32"], operator="J", reference="REF-9",
                     authorized=True, modules=["assess"])
    return Run(sc)


class TestManifest(unittest.TestCase):
    def test_hashes_match_files(self):
        run = run_obj()
        d = Path(tempfile.mkdtemp())
        f = d / "x.json"
        f.write_text('{"a":1}', encoding="utf-8")
        m = provenance.build_manifest(run, {"json": f})
        self.assertEqual(m["operator"], "J")
        self.assertEqual(m["authorization_reference"], "REF-9")
        self.assertEqual(m["scope"], ["127.0.0.1/32"])
        self.assertIn("signature_catalog", m)
        self.assertEqual(len(m["artifacts"]), 1)
        expect = hashlib.sha256(b'{"a":1}').hexdigest()
        self.assertEqual(m["artifacts"][0]["sha256"], expect)
        self.assertIsInstance(m["external_tools"], dict)

    def test_catalog_fingerprint_present(self):
        fp = provenance._catalog_fingerprint()
        self.assertEqual(fp["name"], "risk.json")
        self.assertTrue(fp["sha256"])          # the bundled catalog is hashable


class TestSbom(unittest.TestCase):
    def test_cyclonedx_shape(self):
        sbom = provenance.build_sbom(run_obj())
        self.assertEqual(sbom["bomFormat"], "CycloneDX")
        self.assertEqual(sbom["specVersion"], "1.5")
        self.assertTrue(sbom["serialNumber"].startswith("urn:uuid:"))
        names = [c["name"] for c in sbom["components"]]
        self.assertIn("python", names)
        self.assertIn("risk.json", names)


class TestSigningGate(unittest.TestCase):
    def test_sign_without_key_returns_none(self):
        d = Path(tempfile.mkdtemp())
        mani = d / "m.json"
        mani.write_text("{}", encoding="utf-8")
        # No such key -> None, and no stray .sig left behind.
        self.assertIsNone(provenance.sign_manifest(mani, d / "nope.pem"))
        self.assertFalse((Path(str(mani) + ".sig")).exists())

    def test_write_provenance_note_when_unsigned(self):
        run = run_obj()
        d = Path(tempfile.mkdtemp())
        f = d / "r.json"
        f.write_text("{}", encoding="utf-8")
        paths = provenance.write_provenance(run, d, "holly-test", {"json": f},
                                            sign_key=str(d / "missing.pem"))
        self.assertIn("manifest", paths)
        self.assertIn("sbom", paths)
        self.assertNotIn("signature", paths)
        self.assertTrue(any("NOT signed" in n for n in run.audit))


@unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
class TestRealSigning(unittest.TestCase):
    def test_ec_sign_verifies(self):
        d = Path(tempfile.mkdtemp())
        key, pub = d / "k.pem", d / "k.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-out", str(key)],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub)],
                       check=True, capture_output=True)
        mani = d / "m.json"
        mani.write_text('{"run":"x"}', encoding="utf-8")
        result = provenance.sign_manifest(mani, key)
        self.assertIsNotNone(result)
        sig, method = result
        self.assertEqual(method, "dgst-sha256")
        v = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(pub),
                            "-signature", str(sig), str(mani)], capture_output=True)
        self.assertEqual(v.returncode, 0)


class TestReportEmitsProvenance(unittest.TestCase):
    def test_write_all_includes_manifest_and_sbom(self):
        run = run_obj()
        run.add_finding(Finding("low", "t", "127.0.0.1", 80, "d", "r", "e", category="x"))
        d = Path(tempfile.mkdtemp())
        paths = report.write_all(run, d)
        for key in ("html", "json", "csv", "manifest", "sbom"):
            self.assertIn(key, paths)
            self.assertTrue(Path(paths[key]).exists())
        # The manifest's recorded hash of the JSON report must match the file.
        manifest = json.loads(Path(paths["manifest"]).read_text())
        by_kind = {a["kind"]: a for a in manifest["artifacts"]}
        self.assertIn("json", by_kind)
        actual = hashlib.sha256(Path(paths["json"]).read_bytes()).hexdigest()
        self.assertEqual(by_kind["json"]["sha256"], actual)


if __name__ == "__main__":
    unittest.main()
