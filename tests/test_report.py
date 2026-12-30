import json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from holly import report
from holly.model import Run, Host, Service, Finding
from holly.scope import Scope


def make_run():
    scope = Scope.build(["127.0.0.1/32"], operator="Joe", reference="REF-9",
                        authorized=True, modules=["all"])
    run = Run(scope)
    run.add_host(Host(ip="127.0.0.1", hostname="localhost", via="tcp-sweep"))
    run.add_service(Service(ip="127.0.0.1", port=6379, name="redis", banner="-ERR"))
    run.add_finding(Finding("high", "Data store reachable", "127.0.0.1", 6379,
                            "Redis open", "Firewall it", "redis", ("CVE-0000-0000",)))
    run.finished = "2026-01-01T00:00:00+00:00"
    return run


class TestReport(unittest.TestCase):
    def test_writes_all_formats(self):
        run = make_run()
        with tempfile.TemporaryDirectory() as d:
            paths = report.write_all(run, Path(d))
            for key in ("html", "json", "csv"):
                self.assertTrue(paths[key].exists())
            # JSON round-trips and carries scope + findings
            data = json.loads(paths["json"].read_text())
            self.assertEqual(data["scope"]["operator"], "Joe")
            self.assertEqual(data["counts"]["findings"], 1)
            # HTML contains the finding and is self-contained (no external src)
            html = paths["html"].read_text()
            self.assertIn("Data store reachable", html)
            self.assertIn("REF-9", html)
            self.assertNotIn("http://", html.split("Homepage")[0] if "Homepage" in html else html)
            # CSV has a header + one finding row
            csv = paths["csv"].read_text().strip().splitlines()
            self.assertEqual(len(csv), 2)
            self.assertIn("Data store reachable", csv[1])

    def test_html_escapes(self):
        scope = Scope.build(["127.0.0.1/32"], operator="<b>x</b>", reference="R",
                            authorized=True)
        run = Run(scope)
        run.add_finding(Finding("low", "<script>bad</script>", "127.0.0.1", 1, "d", "r"))
        with tempfile.TemporaryDirectory() as d:
            paths = report.write_all(run, Path(d))
            html = paths["html"].read_text()
            self.assertNotIn("<script>bad</script>", html)
            self.assertIn("&lt;script&gt;", html)


if __name__ == "__main__":
    unittest.main()
