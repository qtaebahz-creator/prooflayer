"""Safety regression tests for a disposable-only, read-only PostgreSQL audit."""
import unittest
from uuid import uuid4
from prooflayer.foundation.staging_audit import ACK, StagingRefused, verify_target, audit_connection

class GuardTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = str(uuid4()), str(uuid4())
        self.url = 'postgresql://readonly:secret@127.0.0.1:5433/prooflayer_disposable_phase10'

    def test_base_url(self):
        self.assertEqual(verify_target(self.url, ACK, self.a, self.b), (self.a, self.b))

    def test_rejects_libpq_host_override(self):
        for fragment in ('?host=prod.example', '?hostaddr=8.8.8.8', '?service=prod',
                         '?options=-c%20search_path%3Dpublic', '#host=prod'):
            with self.subTest(fragment=fragment), self.assertRaises(StagingRefused):
                verify_target(self.url + fragment, ACK, self.a, self.b)

    def test_rejects_missing_explicit_connection_identity(self):
        for url in ('postgresql://127.0.0.1:5433/prooflayer_disposable_phase10',
                    'postgresql://readonly@127.0.0.1:5433/prooflayer_disposable_phase10',
                    'postgresql://readonly:secret@127.0.0.1/prooflayer_disposable_phase10'):
            with self.subTest(url=url), self.assertRaises(StagingRefused):
                verify_target(url, ACK, self.a, self.b)

    def test_rejects_encoded_path_separator(self):
        with self.assertRaises(StagingRefused):
            verify_target(self.url + '%2Fprod', ACK, self.a, self.b)

class TenantFixtureTests(unittest.TestCase):
    def setUp(self):
        self.a, self.b = str(uuid4()), str(uuid4())

    def test_both_tenants_each_need_fixture_rows(self):
        # Reuse the phase-9 mock harness without requiring PostgreSQL.
        from test_rebuild_phase9_staging_audit import FakeConnection
        for missing_label, missing_table in (('A', 'tenant_subscriptions'),
                                             ('B', 'billing_lifecycle_events')):
            with self.subTest(tenant=missing_label, table=missing_table):
                conn = FakeConnection()
                original = conn.cur.execute
                # Replace only own-count result for the chosen tenant/table.
                def execute(sql, args=None):
                    original(sql, args)
                    if 'count(*)' in sql and missing_table in sql and args[0] == conn.cur.tenant:
                        label = 'A' if conn.cur.tenant == self.a else 'B'
                        if label == missing_label:
                            conn.cur.result = (0,)
                conn.cur.execute = execute
                result = audit_connection(conn, self.a, self.b)
                self.assertEqual(result['status'], 'FAIL')
                self.assertTrue(any('INCONCLUSIVE' in f for f in result['findings']))

if __name__ == '__main__':
    unittest.main()
