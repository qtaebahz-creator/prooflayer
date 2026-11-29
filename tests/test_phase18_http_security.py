from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request

from prooflayer.foundation.auth import AuthService, InMemoryAuthStore
from prooflayer.foundation.auth_http import AuthHTTPAPI
from prooflayer.foundation.http_security import BrowserOriginPolicy, SecurityConfigurationError
from prooflayer.foundation.tenant import TenantContext
from prooflayer.foundation_runtime import FoundationHTTPServer


TENANT = TenantContext('11111111-1111-4111-8111-111111111111')


class Directory:
    def resolve_active_tenant(self, slug):
        return TENANT if slug == 'alpha' else None


class OriginConfigTests(unittest.TestCase):
    def test_rejects_untrusted_or_malformed_origins(self):
        for value in ('', 'https://example.test/', 'https://example.test/path',
                      'https://example.test?x=1', 'https://example.test#frag',
                      'http://example.test', 'https://user@example.test',
                      'https://*.example.test', 'HTTPS://example.test',
                      'https://example.test:99999', 'https://example.test\nHost: bad'):
            with self.subTest(value=value), self.assertRaises(SecurityConfigurationError):
                BrowserOriginPolicy(value)

    def test_local_http_and_remote_https_allowed(self):
        for value in ('http://localhost:8090', 'http://127.0.0.1:8090',
                      'https://prooflayer.example.test', 'https://prooflayer.example.test:8443'):
            self.assertEqual(value, BrowserOriginPolicy(value).public_origin)

    def test_unsafe_methods_require_matching_origin(self):
        policy = BrowserOriginPolicy('https://prooflayer.example.test')
        for method in ('POST', 'PUT', 'PATCH', 'DELETE'):
            self.assertTrue(policy.allows(method, {'Origin': policy.public_origin, 'Sec-Fetch-Site': 'same-origin'}))
            for headers in ({}, {'Origin': 'null'}, {'Origin': 'https://evil.test'},
                            {'Origin': policy.public_origin + '.evil.test'},
                            {'Origin': policy.public_origin, 'Sec-Fetch-Site': 'cross-site'},
                            {'Origin': policy.public_origin, 'Sec-Fetch-Site': 'same-site'},
                            {'Origin': policy.public_origin, 'origin': 'https://evil.test'}):
                with self.subTest(method=method, headers=headers):
                    self.assertFalse(policy.allows(method, headers))
        self.assertTrue(policy.allows('GET', {}))


class LiveOriginBoundaryTests(unittest.TestCase):
    def setUp(self):
        auth = AuthService(InMemoryAuthStore())
        auth.register_local_user(TENANT, 'owner@example.test', 'test-password-very-long')
        api = AuthHTTPAPI(auth, Directory(), cookie_secure=False)
        self.origin = 'http://127.0.0.1:8090'
        self.server = FoundationHTTPServer(('127.0.0.1', 0), api,
                                           origin_policy=BrowserOriginPolicy(self.origin))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f'http://127.0.0.1:{self.server.server_address[1]}'

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def post(self, headers):
        body = json.dumps({'tenant_slug': 'alpha', 'email': 'owner@example.test',
                           'password': 'test-password-very-long'}).encode()
        req = urllib.request.Request(self.url + '/v1/auth/login', body,
                                     {'Content-Type': 'application/json', **headers}, method='POST')
        try:
            with urllib.request.urlopen(req, timeout=3) as resp:
                return resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), exc.headers

    def test_missing_and_cross_origin_login_are_denied(self):
        for headers in ({}, {'Origin': 'https://attacker.test'},
                        {'Origin': self.origin, 'Sec-Fetch-Site': 'cross-site'}):
            status, body, _ = self.post(headers)
            self.assertEqual(403, status)
            self.assertIn(b'origin_not_allowed', body)

    def test_forwarded_host_cannot_override_origin_check(self):
        status, body, _ = self.post({'Origin': 'https://attacker.test',
                                    'X-Forwarded-Host': '127.0.0.1',
                                    'X-Forwarded-Proto': 'https'})
        self.assertEqual(403, status)
        self.assertIn(b'origin_not_allowed', body)

    def test_login_get_does_not_require_origin(self):
        with urllib.request.urlopen(self.url + '/login', timeout=3) as resp:
            self.assertEqual(200, resp.status)
            self.assertIn('default-src', resp.headers.get('Content-Security-Policy'))

    def test_matching_origin_login_works_without_changing_cookie_contract(self):
        status, body, headers = self.post({'Origin': self.origin, 'Sec-Fetch-Site': 'same-origin'})
        self.assertEqual(200, status, body)
        self.assertIn('HttpOnly', headers['Set-Cookie'])
        self.assertIn('SameSite=Strict', headers['Set-Cookie'])
        self.assertEqual('DENY', headers['X-Frame-Options'])


if __name__ == '__main__':
    unittest.main()
