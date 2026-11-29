import unittest
from unittest.mock import patch
from uuid import uuid4
from prooflayer.foundation.staging_audit import verify_target, StagingRefused, ACK, audit_connection

class TestGuards(unittest.TestCase):
    def setUp(self):
        self.a, self.b = str(uuid4()), str(uuid4())
        self.url = 'postgresql://test:secret@127.0.0.1:5433/prooflayer_disposable_phase9'

    def test_allows_only_explicit_disposable(self):
        self.assertEqual(verify_target(self.url, ACK, self.a, self.b), (self.a, self.b))

    def test_denies_missing_ack(self):
        with self.assertRaises(StagingRefused): verify_target(self.url, '', self.a, self.b)

    def test_denies_nonlocal_host(self):
        with self.assertRaises(StagingRefused): verify_target(self.url.replace('127.0.0.1', 'prod.example'), ACK, self.a, self.b)

    def test_denies_production_database(self):
        with self.assertRaises(StagingRefused): verify_target(self.url.replace('prooflayer_disposable_phase9', 'prooflayer_prod'), ACK, self.a, self.b)

    def test_denies_same_tenant(self):
        with self.assertRaises(StagingRefused): verify_target(self.url, ACK, self.a, self.a)

    def test_denies_invalid_tenant(self):
        with self.assertRaises(StagingRefused): verify_target(self.url, ACK, self.a, 'invalid')

    def test_denies_embedded_path_separator(self):
        with self.assertRaises(StagingRefused): verify_target(self.url + '/not_disposable', ACK, self.a, self.b)

    def test_denies_non_postgres_scheme(self):
        with self.assertRaises(StagingRefused): verify_target(self.url.replace('postgresql:', 'http:'), ACK, self.a, self.b)

class FakeCursor:
    def __init__(self, version=160002, privileged=False, missing=False, empty=False):
        self.version, self.privileged, self.missing, self.empty = version, privileged, missing, empty
        self.result = None
        self.tenant = None
        self.calls = []
    def execute(self, sql, args=None):
        self.calls.append((sql, args))
        if 'current_database()' in sql: self.result = ('prooflayer_disposable_phase9', 'app_test', self.version)
        elif 'rolsuper' in sql: self.result = (self.privileged, False)
        elif 'FROM pg_class' in sql:
            names = ['users', 'sessions', 'contracts', 'events', 'tenant_subscriptions', 'billing_lifecycle_events']
            if self.missing: names.remove('billing_lifecycle_events')
            self.result = [(n, True, True) for n in names]
        elif 'set_config(' in sql:
            self.tenant = args[0]
            self.result = (self.tenant,)
        elif 'prooflayer_current_tenant_id()' in sql: self.result = (self.tenant,)
        elif 'count(*)' in sql:
            self.result = (0 if self.empty or args[0] != self.tenant else 1,)
        elif sql.startswith('SET TRANSACTION READ ONLY'): self.result = None
        else: raise AssertionError('Unexpected query')
    def fetchone(self): return self.result
    def fetchall(self): return self.result
    def __enter__(self): return self
    def __exit__(self,*args): return False
class FakeConnection:
    def __init__(self, **kwargs): self.cur=FakeCursor(**kwargs)
    def cursor(self): return self.cur
    def transaction(self): return self.cur

class TestReadOnlyAudit(unittest.TestCase):
    def setUp(self): self.a,self.b=str(uuid4()),str(uuid4())
    def test_detects_cross_tenant_isolation_with_fixtures(self):
        conn=FakeConnection()
        result=audit_connection(conn,self.a,self.b)
        self.assertEqual(result['status'],'PASS')
        self.assertEqual(len(result['checks']),8)
        self.assertTrue(all(not any(w in sql.upper() for w in ['INSERT INTO', 'UPDATE ', 'DELETE FROM', 'CREATE TABLE', 'ALTER TABLE']) for sql,_ in conn.cur.calls))
    def test_empty_fixture_is_inconclusive(self):
        self.assertEqual(audit_connection(FakeConnection(empty=True),self.a,self.b)['status'],'FAIL')
    def test_unprivileged_role_required(self):
        with self.assertRaises(StagingRefused): audit_connection(FakeConnection(privileged=True),self.a,self.b)
    def test_missing_table_fails_before_data_scan(self):
        conn=FakeConnection(missing=True)
        self.assertEqual(audit_connection(conn,self.a,self.b)['status'],'FAIL')
        self.assertFalse(any('count(*)' in sql for sql,_ in conn.cur.calls))
    def test_version_guard(self):
        self.assertEqual(audit_connection(FakeConnection(version=150000),self.a,self.b)['status'],'FAIL')

if __name__ == '__main__': unittest.main()
