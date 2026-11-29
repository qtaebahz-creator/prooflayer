from __future__ import annotations

import json
import ssl
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from datetime import datetime, timedelta, timezone
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

from prooflayer.foundation.auth import AuthService, InMemoryAuthStore
from prooflayer.foundation.auth_http import AuthHTTPAPI
from prooflayer.foundation.http_security import BrowserOriginPolicy
from prooflayer.foundation.login_throttle import LoginThrottle
from prooflayer.foundation.tenant import TenantContext
from prooflayer.foundation_runtime import FoundationHTTPServer

TENANT = TenantContext('11111111-1111-4111-8111-111111111111')


class Directory:
    def resolve_active_tenant(self, slug):
        return TENANT if slug == 'alpha' else None


class ThrottleTests(unittest.TestCase):
    def test_window_and_peer_isolation(self):
        now = [100.0]
        limiter = LoginThrottle(limit=2, window_seconds=10, clock=lambda: now[0])
        self.assertEqual((True, 0), limiter.allow('peer-A'))
        self.assertEqual((True, 0), limiter.allow('peer-A'))
        self.assertEqual((False, 10), limiter.allow('peer-A'))
        self.assertEqual((True, 0), limiter.allow('peer-B'))
        now[0] += 10
        self.assertEqual((True, 0), limiter.allow('peer-A'))

    def test_invalid_settings(self):
        for settings in ({'limit': 0}, {'window_seconds': 0}, {'max_clients': 0}):
            with self.assertRaises(ValueError):
                LoginThrottle(**settings)

    def test_atomic_concurrent_limit(self):
        throttle = LoginThrottle(limit=3)
        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(throttle.allow, ['same-peer'] * 40))
        self.assertEqual(3, sum(ok for ok, _ in results))

    def test_bounded_clients_fails_closed_and_expires(self):
        now = [1.0]
        throttle = LoginThrottle(limit=1, window_seconds=5, max_clients=1, clock=lambda: now[0])
        self.assertTrue(throttle.allow('first')[0])
        self.assertFalse(throttle.allow('second')[0])
        now[0] = 7
        self.assertTrue(throttle.allow('second')[0])


@unittest.skipUnless(CRYPTO_AVAILABLE, 'cryptography package required for disposable TLS certificate')
class LoopbackTLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix='prooflayer-phase19-tls-')
        directory = Path(cls.tmp.name)
        cls.cert = directory / 'cert.pem'
        key = directory / 'key.pem'
        try:
            private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'localhost')])
            now = datetime.now(timezone.utc)
            cert = (x509.CertificateBuilder()
                    .subject_name(name).issuer_name(name)
                    .public_key(private_key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=5))
                    .not_valid_after(now + timedelta(days=1))
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]), critical=False)
                    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                    .sign(private_key, hashes.SHA256()))
            key.write_bytes(private_key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            cls.cert.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            service = AuthService(InMemoryAuthStore())
            service.register_local_user(TENANT, 'owner@example.test', 'test-password-very-long')
            cls.auth = AuthHTTPAPI(service, Directory(), cookie_secure=True)
            cls.server = FoundationHTTPServer(('127.0.0.1', 0), cls.auth,
                                             login_throttle=LoginThrottle(limit=3, window_seconds=60))
            cls.port = cls.server.server_address[1]
            cls.origin = f'https://localhost:{cls.port}'
            cls.server.origin_policy = BrowserOriginPolicy(cls.origin)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(str(cls.cert), str(key))
            cls.server.socket = ctx.wrap_socket(cls.server.socket, server_side=True)
            cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
            cls.thread.start()
            cls.client_ctx = ssl.create_default_context(cafile=str(cls.cert))
        except Exception:
            cls.tmp.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, 'server'):
            cls.server.shutdown()
            cls.server.server_close()
            cls.thread.join(timeout=3)
        cls.tmp.cleanup()

    def request(self, path='/v1/auth/login', *, origin=True, headers=None, payload=None):
        body = json.dumps(payload if payload is not None else {
            'tenant_slug': 'alpha', 'email': 'owner@example.test',
            'password': 'test-password-very-long'
        }).encode()
        req_headers = {'Content-Type': 'application/json'}
        if origin:
            req_headers['Origin'] = self.origin
            req_headers['Sec-Fetch-Site'] = 'same-origin'
        req_headers.update(headers or {})
        req = urllib.request.Request(self.origin + path, body, req_headers, method='POST')
        try:
            with urllib.request.urlopen(req, context=self.client_ctx, timeout=5) as resp:
                return resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, exc.read(), exc.headers

    def test_01_https_certificate_verified_and_cookie_flags(self):
        status, body, headers = self.request()
        self.assertEqual(200, status, body)
        cookie = headers.get('Set-Cookie', '')
        for flag in ('Secure', 'HttpOnly', 'SameSite=Strict', 'Path=/'):
            self.assertIn(flag, cookie)
        self.assertEqual('max-age=31536000', headers.get('Strict-Transport-Security'))
        self.assertEqual('DENY', headers.get('X-Frame-Options'))
        self.assertEqual('no-referrer', headers.get('Referrer-Policy'))

    def test_02_cross_origin_refused_before_auth(self):
        status, body, _ = self.request(headers={'Origin': 'https://attacker.test'})
        self.assertEqual(403, status, body)

    def test_03_untrusted_forwarded_headers_do_not_bypass(self):
        status, body, _ = self.request(headers={
            'Origin': 'https://attacker.test',
            'X-Forwarded-Host': 'localhost', 'X-Forwarded-Proto': 'https'})
        self.assertEqual(403, status, body)

    def test_04_no_origin_refused(self):
        status, body, _ = self.request(origin=False)
        self.assertEqual(403, status, body)

    def test_05_login_throttled_before_password_hashing(self):
        # Reset independently: other tests must not alter this scenario.
        self.server.login_throttle = LoginThrottle(limit=3, window_seconds=60)
        results = [self.request() for _ in range(4)]
        self.assertEqual([200, 200, 200, 429], [r[0] for r in results])
        self.assertIn(b'too_many_login_attempts', results[-1][1])
        self.assertGreaterEqual(int(results[-1][2]['Retry-After']), 1)

    def test_06_tls_verification_refuses_untrusted_cert(self):
        req = urllib.request.Request(self.origin + '/login')
        with self.assertRaises(urllib.error.URLError) as exc:
            urllib.request.urlopen(req, context=ssl.create_default_context(), timeout=5)
        self.assertIsInstance(exc.exception.reason, ssl.SSLCertVerificationError)


if __name__ == '__main__':
    unittest.main()
