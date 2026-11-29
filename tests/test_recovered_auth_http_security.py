from __future__ import annotations

import json
import unittest

from prooflayer.foundation.auth import AuthenticationError, AuthService, InMemoryAuthStore
from prooflayer.foundation.auth_http import AuthHTTPAPI, auth_http_api_from_environment
from prooflayer.foundation.tenant import TenantContext

A = TenantContext('11111111-1111-4111-8111-111111111111')
B = TenantContext('22222222-2222-4222-8222-222222222222')


class Directory:
    def resolve_active_tenant(self, slug):
        return {'a': A, 'b': B}.get(slug)


class LocalAuthSecurityTests(unittest.TestCase):
    def setUp(self):
        self.service = AuthService(InMemoryAuthStore())
        self.service.bootstrap_first_owner(A, 'owner@example.test', 'password-long-enough')
        self.api = AuthHTTPAPI(self.service, Directory(), cookie_secure=True)

    def login(self, slug='a', password='password-long-enough'):
        return self.api.dispatch('POST', '/v1/auth/login', {'Content-Type': 'application/json'},
            json.dumps({'tenant_slug': slug, 'email': 'owner@example.test', 'password': password}).encode())

    def test_secure_cookie_and_revocation(self):
        login = self.login()
        self.assertEqual(login.status, 200)
        cookie = dict(login.headers)['Set-Cookie']
        for flag in ('HttpOnly', 'SameSite=Strict', 'Secure', 'Path=/'):
            self.assertIn(flag, cookie)
        header = {'Cookie': cookie.split(';')[0]}
        self.assertEqual(self.api.dispatch('GET', '/v1/auth/me', header).status, 200)
        self.assertEqual(self.api.dispatch('POST', '/v1/auth/logout', header, b'{}').status, 204)
        self.assertEqual(self.api.dispatch('GET', '/v1/auth/me', header).status, 401)

    def test_invalid_login_and_bootstrap_not_exposed(self):
        self.assertEqual(self.login('b').status, 401)
        self.assertEqual(self.login(password='wrong').status, 401)
        self.assertEqual(self.api.dispatch('POST', '/v1/auth/bootstrap', {}, b'{}').status, 404)
        with self.assertRaises(AuthenticationError):
            self.service.bootstrap_first_owner(A, 'other@example.test', 'password-long-enough')

    def test_tenant_cookie_tampering_rejected(self):
        login = self.login()
        cookie = dict(login.headers)['Set-Cookie'].split(';')[0]
        tampered = cookie.replace(A.tenant_id, B.tenant_id)
        self.assertEqual(self.api.dispatch('GET', '/v1/auth/me', {'Cookie': tampered}).status, 401)

    def test_postgres_path_refuses_unrecovered_backend(self):
        with self.assertRaises(RuntimeError):
            auth_http_api_from_environment(connection_factory=object())


if __name__ == '__main__':
    unittest.main()
