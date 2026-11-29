from __future__ import annotations

import os
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from uuid import uuid4

from prooflayer.foundation.auth import AuthenticationError, hash_password
from prooflayer.foundation.auth_http import auth_http_api_from_environment
from prooflayer.foundation.postgres_auth import PostgresAuthService, PostgresTenantDirectory
from prooflayer.foundation.tenant import TenantContext


class FakeCursor:
    def __init__(self, factory):
        self.factory = factory
        self.result = None
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def execute(self, sql, params=()):
        self.factory.queries.append((sql, params, self.factory.scope))
        scope = self.factory.scope
        if 'FROM tenants WHERE slug' in sql:
            self.result = (self.factory.tenant_id,) if params[0] == 'acme' else None
        elif 'FROM users WHERE tenant_id' in sql:
            self.result = self.factory.user if scope == self.factory.tenant_id and params[0] == scope else None
        elif 'INSERT INTO sessions' in sql:
            assert scope == self.factory.tenant_id
            assert params[1] == scope
            self.factory.session_token_hash = params[3]
            self.factory.session_revoked = False
            self.result = (datetime.now(timezone.utc) + timedelta(hours=8),)
        elif 'FROM sessions s JOIN users' in sql:
            if (scope == self.factory.tenant_id and params[0] == scope
                and params[1] == self.factory.session_token_hash
                and not self.factory.session_revoked):
                self.result = self.factory.user[:4]
            else:
                self.result = None
        elif 'UPDATE sessions SET revoked_at' in sql:
            if scope == self.factory.tenant_id and params[0] == scope and params[1] == self.factory.session_token_hash:
                self.factory.session_revoked = True
            self.result = None
        else:
            raise AssertionError('unexpected SQL: ' + sql)
    def fetchone(self): return self.result


class FakeConnection:
    def __init__(self, factory): self.factory = factory
    def cursor(self): return FakeCursor(self.factory)


class FakeFactory:
    def __init__(self):
        self.tenant_id = str(uuid4())
        self.user = (str(uuid4()), 'owner@example.org', 'owner', 'Local Owner', hash_password('correct password 123'))
        self.scope = None
        self.queries = []
        self.session_token_hash = None
        self.session_revoked = False
    @contextmanager
    def session(self, tenant=None):
        assert self.scope is None, 'nested session'
        self.scope = tenant.tenant_id if tenant is not None else None
        try: yield FakeConnection(self)
        finally: self.scope = None


class DurableAuthContractTests(unittest.TestCase):
    def setUp(self):
        self.factory = FakeFactory()
        self.service = PostgresAuthService(self.factory)
        self.tenant = TenantContext(self.factory.tenant_id)

    def test_tenant_slug_resolution_is_active_and_parameterized(self):
        directory = PostgresTenantDirectory(self.factory)
        self.assertEqual(directory.resolve_active_tenant('acme'), self.tenant)
        self.assertIsNone(directory.resolve_active_tenant('unknown'))
        self.assertIsNone(directory.resolve_active_tenant('x' * 121))
        sql, params, scope = self.factory.queries[0]
        self.assertIn('status =', sql)
        self.assertEqual(params, ('acme',))
        self.assertIsNone(scope)

    def test_persistent_session_uses_digest_and_revocation(self):
        issued = self.service.authenticate(self.tenant, 'OWNER@EXAMPLE.ORG', 'correct password 123')
        self.assertEqual(self.service.authenticate_session(self.tenant, issued.token), issued.principal)
        self.assertFalse(any(issued.token in str(params) for _, params, _ in self.factory.queries))
        self.assertTrue(all(scope == self.factory.tenant_id for sql, params, scope in self.factory.queries))
        self.service.revoke_session(self.tenant, issued.token)
        with self.assertRaises(AuthenticationError): self.service.authenticate_session(self.tenant, issued.token)

    def test_cross_tenant_token_rejected(self):
        issued = self.service.authenticate(self.tenant, 'owner@example.org', 'correct password 123')
        other = TenantContext(str(uuid4()))
        with self.assertRaises(AuthenticationError): self.service.authenticate_session(other, issued.token)

    def test_wrong_password_fails_without_session(self):
        with self.assertRaises(AuthenticationError): self.service.authenticate(self.tenant, 'owner@example.org', 'wrong password')
        self.assertIsNone(self.factory.session_token_hash)

    def test_http_adapter_disabled_unless_explicit_opt_in(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, 'experimental'):
                auth_http_api_from_environment(connection_factory=self.factory)
        with patch.dict(os.environ, {'PROOFLAYER_EXPERIMENTAL_POSTGRES_AUTH':'1'}):
            api = auth_http_api_from_environment(connection_factory=self.factory)
            self.assertTrue(api.cookie_secure)
            self.assertFalse(api.organization_signup_enabled)

    def test_invalid_session_hours_rejected(self):
        for value in (0, 25, True, -1):
            with self.assertRaises(ValueError): PostgresAuthService(self.factory, session_hours=value)


if __name__ == '__main__': unittest.main()

class DurableAuthHTTPRoundTripTests(unittest.TestCase):
    def test_login_me_logout_with_persisted_fake_store(self):
        import json
        from prooflayer.foundation.auth_http import AuthHTTPAPI
        factory = FakeFactory()
        api = AuthHTTPAPI(PostgresAuthService(factory), PostgresTenantDirectory(factory), cookie_secure=True)
        payload = json.dumps({'tenant_slug':'acme', 'email':'owner@example.org', 'password':'correct password 123'}).encode()
        resp = api.dispatch('POST', '/v1/auth/login', {'Content-Type':'application/json'}, payload)
        self.assertEqual(resp.status, 200)
        cookie_header = next(value for key,value in resp.headers if key == 'Set-Cookie')
        self.assertIn('HttpOnly', cookie_header)
        self.assertIn('SameSite=Strict', cookie_header)
        self.assertIn('Secure', cookie_header)
        cookie = cookie_header.split(';',1)[0]
        me = api.dispatch('GET', '/v1/auth/me', {'Cookie':cookie})
        self.assertEqual(me.status,200)
        self.assertEqual(json.loads(me.body)['user']['role'],'owner')
        logout = api.dispatch('POST','/v1/auth/logout',{'Cookie':cookie})
        self.assertEqual(logout.status,204)
        self.assertEqual(api.dispatch('GET','/v1/auth/me',{'Cookie':cookie}).status,401)
        self.assertEqual(api.dispatch('POST', '/v1/auth/login', {'Content-Type':'application/json'},
            json.dumps({'tenant_slug':'unknown','email':'owner@example.org','password':'correct password 123'}).encode()).status, 401)
