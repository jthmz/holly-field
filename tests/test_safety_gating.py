"""Safety-contract tests: gated modules stay OFF unless explicitly armed, and
the HTTP-Basic default-credential check only reports a genuine 2xx acceptance.

These cover the audit's two highest-trust concerns: that `credentials` and
`capture` never run without opt-in, and that the Basic-auth check does not raise
a false "default credentials accepted" finding on a redirect or error response.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from holly import capture, credentials
from holly.model import Run, Service
from holly.profile import NORMAL
from holly.scope import Scope


def scope(modules, cidr="127.0.0.1/32"):
    return Scope.build([cidr], operator="J", reference="R", authorized=True, modules=modules)


class TestGatedModulesOff(unittest.TestCase):
    """The core promise: these never fire unless the operator asked for them."""

    def test_credentials_off_without_optin(self):
        run = Run(scope(["assess"]))                       # credentials NOT requested
        run.add_service(Service(ip="127.0.0.1", port=8080, name="http"))
        self.assertEqual(credentials.check_host(run, "127.0.0.1", NORMAL), [])

    def test_credentials_off_for_out_of_scope_host(self):
        run = Run(scope(["credentials"]))
        run.add_service(Service(ip="10.9.9.9", port=8080, name="http"))
        # Even armed, a host outside scope is never touched.
        self.assertEqual(credentials.check_host(run, "10.9.9.9", NORMAL), [])

    def test_capture_off_without_optin(self, ):
        run = Run(scope(["assess"]))                       # capture NOT requested
        out = capture.capture(run, Path("/tmp"))
        self.assertIsNone(out)


class TestHttpBasicNoFalsePositive(unittest.TestCase):
    """_http_basic must treat only a real 2xx as acceptance."""

    def _run(self):
        run = Run(scope(["credentials"]))
        run.add_service(Service(ip="127.0.0.1", port=8080, name="http"))
        return run

    def _patch(self, status):
        # The endpoint demands Basic (realm present); _basic_try returns `status`.
        credentials._basic_realm = lambda ip, port, tls: "admin"
        credentials._basic_try = lambda ip, port, tls, u, p: status

    def setUp(self):
        self._orig_realm = credentials._basic_realm
        self._orig_try = credentials._basic_try

    def tearDown(self):
        credentials._basic_realm = self._orig_realm
        credentials._basic_try = self._orig_try

    def test_redirect_is_not_acceptance(self):
        self._patch(302)
        out = credentials._http_basic(self._run(), "127.0.0.1", 8080, False, 0.0)
        self.assertEqual(out, [])

    def test_server_error_is_not_acceptance(self):
        self._patch(500)
        out = credentials._http_basic(self._run(), "127.0.0.1", 8080, False, 0.0)
        self.assertEqual(out, [])

    def test_still_401_is_not_acceptance(self):
        self._patch(401)
        out = credentials._http_basic(self._run(), "127.0.0.1", 8080, False, 0.0)
        self.assertEqual(out, [])

    def test_genuine_200_is_reported(self):
        self._patch(200)
        out = credentials._http_basic(self._run(), "127.0.0.1", 8080, False, 0.0)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].severity, "high")
        self.assertIn("Default credentials", out[0].title)


if __name__ == "__main__":
    unittest.main()
