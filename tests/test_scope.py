import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from holly.scope import Scope, ScopeError, parse_targets


def ok(**kw):
    base = dict(operator="Joe", reference="REF-1", authorized=True)
    base.update(kw)
    return base


class TestParse(unittest.TestCase):
    def test_cidr_ip_range(self):
        nets = parse_targets(["192.168.1.0/24", "10.0.0.5", "10.0.0.10-10.0.0.12"])
        strs = [str(n) for n in nets]
        self.assertIn("192.168.1.0/24", strs)
        self.assertIn("10.0.0.5/32", strs)
        # range expands to covering networks
        self.assertTrue(any("10.0.0" in s for s in strs))

    def test_short_range(self):
        nets = parse_targets(["10.0.0.5-8"])
        total = sum(n.num_addresses for n in nets)
        self.assertEqual(total, 4)

    def test_auto_requires_localnet(self):
        with self.assertRaises(ScopeError):
            parse_targets(["auto"])
        nets = parse_targets(["auto"], local_nets=["192.168.1.0/24"])
        self.assertEqual(str(nets[0]), "192.168.1.0/24")

    def test_bad_range(self):
        with self.assertRaises(ScopeError):
            parse_targets(["10.0.0.9-10.0.0.1"])


class TestGuardrails(unittest.TestCase):
    def test_requires_authorization(self):
        with self.assertRaises(ScopeError):
            Scope.build(["10.0.0.0/30"], operator="J", reference="R", authorized=False)

    def test_requires_operator_and_reference(self):
        with self.assertRaises(ScopeError):
            Scope.build(["10.0.0.0/30"], operator="", reference="", authorized=True)

    def test_refuses_public_by_default(self):
        with self.assertRaises(ScopeError):
            Scope.build(["8.8.8.0/30"], **ok())
        s = Scope.build(["8.8.8.0/30"], **ok(allow_public=True))
        self.assertTrue(any("Public" in w for w in s.warnings))

    def test_refuses_multicast(self):
        with self.assertRaises(ScopeError):
            Scope.build(["224.0.0.0/24"], **ok())

    def test_host_cap(self):
        with self.assertRaises(ScopeError):
            Scope.build(["10.0.0.0/8"], **ok())           # millions of hosts
        # allow_large still bounded by hard cap
        with self.assertRaises(ScopeError):
            Scope.build(["10.0.0.0/8"], **ok(allow_large=True))

    def test_private_ranges_ok(self):
        for cidr in ("192.168.0.0/24", "10.1.2.0/24", "172.16.5.0/24", "100.64.0.0/24", "127.0.0.0/30"):
            s = Scope.build([cidr], **ok())
            self.assertTrue(s.size() >= 1)


class TestContainsAndIter(unittest.TestCase):
    def setUp(self):
        self.s = Scope.build(["192.168.1.0/29"], excludes=["192.168.1.3"], **ok())

    def test_contains_respects_exclude(self):
        self.assertTrue(self.s.contains("192.168.1.2"))
        self.assertFalse(self.s.contains("192.168.1.3"))
        self.assertFalse(self.s.contains("192.168.2.2"))
        self.assertFalse(self.s.contains("not-an-ip"))

    def test_iter_skips_network_broadcast_and_excludes(self):
        hosts = list(self.s.iter_hosts())
        self.assertNotIn("192.168.1.0", hosts)   # network
        self.assertNotIn("192.168.1.7", hosts)   # broadcast
        self.assertNotIn("192.168.1.3", hosts)   # excluded
        self.assertIn("192.168.1.1", hosts)

    def test_single_host_scope(self):
        s = Scope.build(["127.0.0.1/32"], **ok())
        self.assertEqual(list(s.iter_hosts()), ["127.0.0.1"])


class TestModules(unittest.TestCase):
    def test_discover_always_present(self):
        s = Scope.build(["10.0.0.0/30"], modules=["assess"], **ok())
        self.assertIn("discover", s.modules)

    def test_all_expands(self):
        s = Scope.build(["10.0.0.0/30"], modules=["all"], **ok())
        for m in ("discover", "enumerate", "fingerprint", "assess", "credentials", "capture"):
            self.assertIn(m, s.modules)

    def test_gated_modules_warn(self):
        s = Scope.build(["10.0.0.0/30"], modules=["credentials", "capture"], **ok())
        self.assertTrue(any("credentials" in w for w in s.warnings))

    def test_unknown_module(self):
        with self.assertRaises(ScopeError):
            Scope.build(["10.0.0.0/30"], modules=["sqlmap"], **ok())


if __name__ == "__main__":
    unittest.main()
