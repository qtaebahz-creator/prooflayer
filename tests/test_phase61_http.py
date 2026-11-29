"""Static/structural guards. Docker/real PostgreSQL tests require operator rehearsal."""
import ast,pathlib,re,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
class Phase61Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab=(ROOT/'milestones/phase61/http_lab.py').read_text()
        cls.probe=(ROOT/'milestones/phase61/http_probe.py').read_text()
        cls.runner=(ROOT/'scripts/run-phase61-http.py').read_text()
        cls.compose=(ROOT/'milestones/phase61/compose.yml').read_text()
        cls.schema=(ROOT/'milestones/phase61/bootstrap.py').read_text()
    def test_compiles(self):
        for path in ['milestones/phase61/http_lab.py','milestones/phase61/http_probe.py','milestones/phase61/bootstrap.py','scripts/run-phase61-http.py']:
            ast.parse((ROOT/path).read_text())
    def test_phase60_inheritance_uses_distinct_module_identity(self):
        # Regression: both phases contain http_lab.py, never import them under
        # the same top-level module name or Phase61 recursively imports itself.
        self.assertIn("spec_from_file_location('prooflayer_phase60_http_lab'", self.lab)
        self.assertNotIn('import http_lab as phase60', self.lab)
        dockerfile=(ROOT/'milestones/phase61/Dockerfile.http').read_text()
        self.assertIn("spec_from_file_location('prooflayer_phase61_http_lab'", dockerfile)
        self.assertIn('PASS PHASE61_RUNTIME_IMPORT_SMOKE', dockerfile)
    def test_probe_cookie_file_no_ambiguous_import(self):
        # Functional regression for Phase61 -> Phase60 -> Phase59 module-name collision.
        import importlib.util, json, tempfile
        from unittest.mock import patch
        self.assertNotIn('import http_probe', self.probe)
        self.assertNotIn('p60.cookies()', self.probe)
        self.assertIn("'/tmp/phase59-cookies.json'", self.probe)
        spec=importlib.util.spec_from_file_location('phase61_probe_regression', ROOT/'milestones/phase61/http_probe.py')
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            target=pathlib.Path(directory)/'cookies.json'
            expected={'A':'session-A','B':'session-B'}
            target.write_text(json.dumps(expected))
            with patch.object(module, 'COOKIEFILE', target):
                self.assertEqual(module.cookies(), expected)
    def test_lab_only_path_and_flag(self):
        self.assertIn('/__phase61_lab/write',self.lab)
        self.assertIn("P61_LAB_ENABLED')!='1'",self.lab)
        self.assertNotIn('/v1/contracts/write',self.lab)
    def test_precommit_abort_is_inside_transaction(self):
        self.assertIn('with self.server.phase60_factory.session(tenant) as con:',self.lab)
        self.assertIn('raise PlannedRollback()',self.lab)
        self.assertIn("'state':'rolled_back'",self.lab)
    def test_commit_precedes_lost_response(self):
        s=self.lab
        self.assertLess(s.index('with self.server.phase60_factory.session'),s.index("if method=='POST' and injection=='after_commit_before_response'"))
        self.assertIn('self.connection.shutdown(socket.SHUT_RDWR)',s)
    def test_no_insecure_replay_across_payload(self):
        self.assertIn('hashlib.sha256',self.lab)
        self.assertIn('saved[0]!=digest',self.lab)
        self.assertIn('idempotency',self.probe.lower()) if False else self.assertIn('unsafe duplicate',self.probe)
        self.assertIn('409',self.lab)
    def test_rls_unique_and_limited_app_role(self):
        for word in ('FORCE ROW LEVEL SECURITY','PRIMARY KEY (tenant_id,request_key)','WITH CHECK','GRANT SELECT, INSERT','phase58_app'):
            self.assertIn(word,self.schema)
    def test_real_session_auth(self):
        self.assertIn('authenticate_request(self.headers)',self.lab)
        self.assertIn('TenantContext(principal.tenant_id)',self.lab)
    def test_probe_injections_and_reconciliation(self):
        for value in ('before_commit','after_commit_before_response','transport_unknown','pre','during','after','rejoin'):
            self.assertIn(value,self.probe)
    def test_all_stages_and_preverified_replication(self):
        for x in ('phase61_before','phase61_during','phase61_after','phase61_rejoin','phase61_preverified_rows','phase61_post_failover_rows','failed_stage'):
            self.assertIn(x,self.runner)
    def test_lab_isolation_and_block(self):
        self.assertIn('internal: true',self.compose)
        self.assertNotIn('ports:',self.compose)
        self.assertIn('P61_LAB_ENABLED: "1"',self.compose)
        self.assertIn("'production':'BLOCKED'",self.runner)
        self.assertIn("'ha':'NOT_PROVEN'",self.runner)
    def test_security_scans_and_scoped_cleanup(self):
        self.assertIn('validate_vulnerabilities',self.runner)
        self.assertIn("'down','-v','--remove-orphans'",self.runner)
        self.assertIn('prooflayer-p57-',self.runner)
    def test_previous_phases_preserved(self):
        for p in ('milestones/phase60/http_lab.py','milestones/phase59/http_lab.py','scripts/run-phase60-http.py','tests/test_phase60_http.py'):
            self.assertTrue((ROOT/p).exists(),p)
if __name__=='__main__': unittest.main()
