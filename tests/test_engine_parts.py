import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from holly import ports, services, discover, assess
from holly.model import Run, Service, Finding
from holly.scope import Scope


def scope(cidr="127.0.0.1/32", **kw):
    base = dict(operator="J", reference="R", authorized=True, modules=["all"])
    base.update(kw)
    return Scope.build([cidr], **base)


class TestPorts(unittest.TestCase):
    def test_named_sets(self):
        self.assertGreater(len(ports.parse_port_spec("top")), 100)
        self.assertEqual(ports.parse_port_spec("quick"), list(ports.QUICK_PORTS))
        self.assertEqual(len(ports.parse_port_spec("all")), 65535)

    def test_ranges_and_dedup(self):
        self.assertEqual(ports.parse_port_spec("80,80,22,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_bad(self):
        for bad in ("70000", "0", "100-50"):
            with self.assertRaises(ValueError):
                ports.parse_port_spec(bad)

    def test_default(self):
        self.assertEqual(ports.parse_port_spec(None), list(ports.TOP_PORTS))


class TestPortCompression(unittest.TestCase):
    def test_collapse(self):
        self.assertEqual(services._compress_ports([22, 80, 81, 82, 443]), "22,80-82,443")
        self.assertEqual(services._compress_ports([1, 2, 3]), "1-3")


class TestBannerGuess(unittest.TestCase):
    def test_ssh(self):
        s = Service(ip="x", port=22, banner="SSH-2.0-OpenSSH_8.9p1 Ubuntu")
        services._guess_from_banner(s)
        self.assertEqual(s.name, "ssh")
        self.assertEqual(s.product, "OpenSSH")
        self.assertTrue(s.version.startswith("8.9"))

    def test_http_server_header(self):
        s = Service(ip="x", port=8080, banner="HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n")
        services._guess_from_banner(s)
        self.assertIn("http", s.name)
        self.assertEqual(s.product, "nginx")
        self.assertEqual(s.version, "1.18.0")


NMAP_XML = """<?xml version="1.0"?><nmaprun><host><status state="up"/>
<address addr="10.0.0.5" addrtype="ipv4"/>
<address addr="aa:bb:cc:dd:ee:ff" addrtype="mac" vendor="Acme"/>
<hostnames><hostname name="box.local"/></hostnames>
<ports><port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" product="OpenSSH" version="7.4" extrainfo="protocol 2.0"><cpe>cpe:/a:openbsd:openssh:7.4</cpe></service></port>
<port protocol="tcp" portid="443"><state state="closed"/></port></ports></host></nmaprun>"""


class TestNmapParsing(unittest.TestCase):
    def test_discover_hosts(self):
        hosts = list(discover._iter_nmap_hosts(NMAP_XML))
        self.assertEqual(len(hosts), 1)
        h = hosts[0]
        self.assertEqual(h.ip, "10.0.0.5")
        self.assertEqual(h.mac, "aa:bb:cc:dd:ee:ff")
        self.assertEqual(h.vendor, "Acme")
        self.assertEqual(h.hostname, "box.local")

    def test_service_parse_open_only(self):
        svcs = list(services._parse_nmap_services(NMAP_XML, "10.0.0.5"))
        self.assertEqual(len(svcs), 1)             # closed port skipped
        self.assertEqual(svcs[0].port, 22)
        self.assertEqual(svcs[0].product, "OpenSSH")
        self.assertIn("openssh", svcs[0].cpe)


class TestAssess(unittest.TestCase):
    def _run_with(self, *svcs, intel=None):
        run = Run(scope())
        for s in svcs:
            run.add_service(s)
        if intel:
            for (ip, port, kind), val in intel.items():
                run.set_intel(ip, port, kind, val)
        return run, assess.assess_host(run, "127.0.0.1")

    def test_cleartext_telnet(self):
        _run, f = self._run_with(Service(ip="127.0.0.1", port=23, name="telnet"))
        self.assertTrue(any(x.severity == "high" and "Cleartext" in x.title for x in f))

    def test_open_datastore(self):
        _run, f = self._run_with(Service(ip="127.0.0.1", port=6379, name="redis"))
        self.assertTrue(any("Redis" in x.title and x.severity == "high" for x in f))

    def test_version_advisory(self):
        _run, f = self._run_with(
            Service(ip="127.0.0.1", port=21, name="ftp", product="vsftpd", version="2.3.4"))
        self.assertTrue(any(x.severity == "critical" and "advisory" in x.title.lower() for x in f))

    def test_tls_expired_and_selfsigned(self):
        svc = Service(ip="127.0.0.1", port=443, name="https", tunnel="ssl")
        intel = {("127.0.0.1", 443, "tls"): {
            "expired": True, "self_signed": True, "weak_protocol": False,
            "subject": "box", "issuer": "box", "not_after": "Jan 1 00:00:00 2000 GMT"}}
        _run, f = self._run_with(svc, intel=intel)
        titles = [x.title for x in f]
        self.assertTrue(any("Expired" in t for t in titles))
        self.assertTrue(any("Self-signed" in t for t in titles))

    def test_web_admin_hint(self):
        svc = Service(ip="127.0.0.1", port=8080, name="http")
        intel = {("127.0.0.1", 8080, "web"): {"title": "pfSense Login", "server": "", "powered_by": ""}}
        _run, f = self._run_with(svc, intel=intel)
        self.assertTrue(any("Administrative web interface" in x.title for x in f))

    def test_clean_host_no_findings(self):
        _run, f = self._run_with(Service(ip="127.0.0.1", port=22, name="ssh"))
        # SSH alone is info-level admin surface, not high/critical
        self.assertFalse(any(x.severity in ("high", "critical") for x in f))


if __name__ == "__main__":
    unittest.main()
