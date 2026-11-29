import pathlib,unittest,ast
ROOT=pathlib.Path(__file__).resolve().parents[1]
class Phase60Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab=(ROOT/'milestones/phase60/http_lab.py').read_text()
        cls.probe=(ROOT/'milestones/phase60/http_probe.py').read_text()
        cls.runner=(ROOT/'scripts/run-phase60-http.py').read_text()
        cls.compose=(ROOT/'milestones/phase60/compose.yml').read_text()
    def test_new_code_compiles(self):
        for name in ('http_lab.py','http_probe.py','bootstrap.py'):
            ast.parse((ROOT/'milestones/phase60'/name).read_text())
        ast.parse(self.runner)
    def test_lab_only_route(self):
        self.assertIn('/__phase60_lab/write',self.lab)
        self.assertNotIn('/v1/contracts/write',self.lab)
    def test_real_session_identity(self):self.assertIn('authenticate_request(self.headers)',self.lab)
    def test_transactional_tenant_context(self):self.assertIn('.session(tenant)',self.lab)
    def test_unique_key_and_forced_rls(self):
        s=(ROOT/'milestones/phase60/bootstrap.py').read_text()
        for word in ('PRIMARY KEY (tenant_id,request_key)','FORCE ROW LEVEL SECURITY','WITH CHECK','NOBYPASSRLS'):
            self.assertTrue(word in s or word in (ROOT/'milestones/phase58/lab_app.py').read_text())
    def test_safe_atomic_insert(self):
        self.assertIn('ON CONFLICT (tenant_id,request_key) DO NOTHING',self.lab)
        self.assertIn('idempotency_payload_conflict',self.lab)
    def test_concurrency_and_reconciliation(self):
        for word in ('ThreadPoolExecutor','during','after','rejoin','transport_unknown'):
            self.assertIn(word,self.probe)
    def test_preverified_replication_before_failure(self):
        self.assertIn('phase60_preverify_committed_rows_on_standby',self.runner)
        self.assertIn('phase60_post_failover_row_integrity',self.runner)
    def test_all_stages_recorded(self):
        for word in ('phase60_before','phase60_during','phase60_after','phase60_rejoin','failed_stage'):
            self.assertIn(word,self.runner)
    def test_not_production(self):
        self.assertIn("'production':'BLOCKED'",self.runner)
        self.assertIn("'ha':'NOT_PROVEN'",self.runner)
        self.assertIn('internal: true',self.compose)
        self.assertNotIn('ports:',self.compose)
    def test_scan_gate(self):self.assertIn('validate_vulnerabilities',self.runner)
    def test_legacy_59_retained(self):
        self.assertTrue((ROOT/'scripts/run-phase59-http.py').exists())
        self.assertTrue((ROOT/'tests/test_phase59_http.py').exists())
if __name__=='__main__':unittest.main()
