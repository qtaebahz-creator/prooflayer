import unittest
from uuid import uuid4
from prooflayer.foundation.staging_boundary import audit_session_boundaries

class Cursor:
    def __init__(self, connection): self.c=connection; self.result=None
    def __enter__(self): return self
    def __exit__(self,*args): return False
    def execute(self, sql, args=None):
        self.c.commands.append(sql)
        if sql.startswith('SET TRANSACTION'): return
        if 'set_config(' in sql:
            self.c.active=args[0]
            self.result=(self.c.active,)
        elif 'prooflayer_current_tenant_id()' in sql:
            self.result=(self.c.active,)
        elif 'count(*)' in sql:
            if self.c.leak_unset and self.c.active is None: self.result=(2,); return
            if self.c.leak_cross and self.c.active is not None: self.result=(2,); return
            if args is None: self.result=(1 if self.c.active is not None else 0,)
            else: self.result=(1 if args[0] == self.c.active else 0,)
        else: raise AssertionError('unknown SQL')
    def fetchone(self): return self.result

class Tx:
    def __init__(self,c): self.c=c
    def __enter__(self):
        if not self.c.leak_context: self.c.active=None
        return self
    def __exit__(self,*args): return False

class Fake:
    def __init__(self,leak_context=False,leak_unset=False,leak_cross=False):
        self.active=None; self.leak_context=leak_context
        self.leak_unset=leak_unset; self.leak_cross=leak_cross
        self.commands=[]
    def transaction(self): return Tx(self)
    def cursor(self): return Cursor(self)

class BoundaryTests(unittest.TestCase):
    def setUp(self): self.a,self.b=str(uuid4()),str(uuid4())
    def test_clean_boundaries(self):
        result=audit_session_boundaries(Fake(),self.a,self.b)
        self.assertEqual(result['status'],'PASS')
        self.assertEqual(len(result['checks']),18)
    def test_context_leak_detected(self):
        self.assertEqual(audit_session_boundaries(Fake(leak_context=True),self.a,self.b)['status'],'FAIL')
    def test_unset_visibility_detected(self):
        self.assertEqual(audit_session_boundaries(Fake(leak_unset=True),self.a,self.b)['status'],'FAIL')
    def test_cross_tenant_visibility_detected(self):
        self.assertEqual(audit_session_boundaries(Fake(leak_cross=True),self.a,self.b)['status'],'FAIL')
    def test_all_queries_read_only(self):
        c=Fake();audit_session_boundaries(c,self.a,self.b)
        self.assertFalse(any(any(word in q.upper() for word in ('INSERT INTO','UPDATE ','DELETE FROM','CREATE TABLE','ALTER TABLE')) for q in c.commands))
    def test_missing_driver_does_not_connect(self):
        from prooflayer.foundation.staging_boundary import run
        from prooflayer.foundation.staging_audit import StagingRefused
        with self.assertRaises(StagingRefused): run('postgresql://localhost/not_disposable','',self.a,self.b)

if __name__ == '__main__': unittest.main()
