"""No-Docker Phase 20 invariant tests; real proxy smoke is a separate command."""
from __future__ import annotations

import importlib.util
import ast
import os
import tempfile
import unittest
from pathlib import Path

from prooflayer.phase20_demo_backend import create_demo_server
from prooflayer.foundation.auth_http import AuthHTTPAPI
from prooflayer.foundation.http_security import BrowserOriginPolicy
from prooflayer.foundation.login_throttle import LoginThrottle

ROOT = Path(__file__).resolve().parents[1]


class Phase20ProxyConfigTests(unittest.TestCase):
    def test_docker_compose_never_exposes_backend_port(self):
        config = (ROOT / 'milestones/phase20/compose.phase20.yml').read_text()
        backend, proxy = config.split('  proxy:', 1)
        self.assertNotIn('    ports:', backend)
        self.assertIn('expose:', backend)
        self.assertIn('127.0.0.1:18443:8443', proxy)
        self.assertIn('internal: true', config)
        self.assertIn('networks: [isolated, ingress]', proxy)
        self.assertIn('  ingress:\n    driver: bridge', config)
        self.assertIn('networks: [isolated]', backend)
        backend_service = backend.split('  backend:', 1)[-1]
        self.assertNotIn('ingress', backend_service)
        self.assertNotIn('privileged: true', config)

    def test_compose_has_no_persistent_volume_and_restricts_writes(self):
        config = (ROOT / 'milestones/phase20/compose.phase20.yml').read_text()
        self.assertIn('read_only: true', config)
        self.assertIn('no-new-privileges:true', config)
        self.assertIn('../src:/work/src:ro', config)
        self.assertNotIn('down -v', config)

    def test_proxy_uses_explicit_certificate_and_private_backend(self):
        cfg = (ROOT / 'milestones/phase20/Caddyfile').read_text()
        self.assertIn('tls /etc/caddy/certs/cert.pem /etc/caddy/certs/key.pem', cfg)
        self.assertIn('reverse_proxy backend:8090', cfg)
        self.assertNotIn('tls internal', cfg)

    def test_demo_server_has_secure_cookie_and_strict_origin_and_throttle(self):
        server = create_demo_server('127.0.0.1', 0)
        try:
            self.assertIsInstance(server.auth_api, AuthHTTPAPI)
            self.assertTrue(server.auth_api.cookie_secure)
            self.assertIsInstance(server.origin_policy, BrowserOriginPolicy)
            self.assertEqual(server.origin_policy.public_origin, 'https://localhost:18443')
            self.assertIsInstance(server.login_throttle, LoginThrottle)
            self.assertFalse(server.origin_policy.allows('POST', {'Origin': 'https://wrong.test'}))
        finally:
            server.server_close()

    def test_smoke_throttle_checks_sixth_attempt_after_five_allowed(self):
        # One login precedes the throttle block; 4 more must pass before 429.
        tree = ast.parse((ROOT / 'scripts/run-phase20-https.py').read_text())
        smoke = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'smoke')
        throttle = next(n for n in ast.walk(smoke) if isinstance(n, ast.If)
                        and isinstance(n.test, ast.Name) and n.test.id == 'test_throttle')
        loop = next(n for n in throttle.body if isinstance(n, ast.For))
        self.assertEqual(ast.literal_eval(loop.iter.args[0]), 4)
        self.assertTrue(any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                            and n.func.id == 'check_equal' and len(n.args) > 1
                            and isinstance(n.args[1], ast.Constant) and n.args[1].value == 200
                            for n in ast.walk(loop)))
        self.assertTrue(any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                            and n.func.id == 'check_equal' and len(n.args) > 1
                            and isinstance(n.args[1], ast.Constant) and n.args[1].value == 429
                            for statement in throttle.body for n in ast.walk(statement)))

    def test_certificate_generation_is_ephemeral_and_localhost_only(self):
        try:
            from cryptography import x509
        except ImportError:
            self.skipTest('cryptography needed for test cert')
        path = ROOT / 'scripts/run-phase20-https.py'
        spec = importlib.util.spec_from_file_location('prooflayer_phase20_runner', path)
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            mod.make_certificate(folder)
            certificate = x509.load_pem_x509_certificate((folder/'cert.pem').read_bytes())
            names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            self.assertEqual(names.get_values_for_type(x509.DNSName), ['localhost'])
            self.assertTrue((folder/'key.pem').exists())


if __name__ == '__main__':
    unittest.main()
