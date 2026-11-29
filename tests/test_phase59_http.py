"""Phase59 static architecture and route tests; Docker rehearsals must be run separately."""
from pathlib import Path
import ast,unittest
ROOT=Path(__file__).resolve().parents[1]
class Phase59Tests(unittest.TestCase):
    def test_new_source_compiles(self):
        for p in (ROOT/'milestones/phase59').glob('*.py'):ast.parse(p.read_text())
        ast.parse((ROOT/'scripts/run-phase59-http.py').read_text())
    def test_actual_backend_not_mock(self):
        text=(ROOT/'milestones/phase59/http_lab.py').read_text()
        for required in ('FoundationHTTPServer','PostgresAuthService','PostgresTenantDirectory','PostgresContractCatalog','BrowserOriginPolicy'):
            self.assertIn(required,text)
        self.assertNotIn('InMemoryAuthStore',text)
    def test_secure_cookie_routes(self):
        s=(ROOT/'milestones/phase59/http_probe.py').read_text()
        for required in ('/v1/auth/login','/v1/auth/me','/v1/auth/logout','/v1/contracts/detail','SameSite=Strict','Secure','HttpOnly','create_default_context','cafile='):
            self.assertIn(required,s)
    def test_no_public_ports(self):
        text=(ROOT/'milestones/phase59/compose.yml').read_text()
        self.assertIn('internal: true',text)
        self.assertNotIn('\n    ports:',text)
    def test_checks_before_after_rejoin(self):
        s=(ROOT/'scripts/run-phase59-http.py').read_text()
        for required in ("'http_before']='PASS'","'http_during']='PASS'","'http_after']='PASS'","'http_rejoin']='PASS'","'application_http_e2e']='PASS'"):
            self.assertIn(required,s)
    def test_production_block_and_limited_claim(self):
        s=(ROOT/'scripts/run-phase59-http.py').read_text()
        self.assertIn("'production':'BLOCKED'",s)
        self.assertIn("'ha':'NOT_PROVEN'",s)
        self.assertIn('HTTP write retries during an in-flight failover and exact-once semantics are NOT proven',s)
    def test_ephemeral_cert(self):
        s=(ROOT/'milestones/phase59/http_lab.py').read_text()
        self.assertIn('create_tls()',s)
        self.assertIn('TLSVersion.TLSv1_2',s)
        self.assertIn('keyfile.chmod(0o600)',s)
    def test_bootstrap_sigkill_diagnostics_and_scoped_cleanup(self):
        text=(ROOT/'scripts/run-phase59-http.py').read_text()
        for required in ('bootstrap_diagnostics','OOMKilled','ExitCode',
                         'prooflayer-p59-bootstrap-',"['docker','rm','-f',bootstrap_container]"):
            self.assertIn(required,text)
        self.assertNotIn("compose('run','--rm','--no-deps','--entrypoint'",text)

    def test_detached_bootstrap_wait_and_stage_tracking(self):
        s=(ROOT/'scripts/run-phase59-http.py').read_text()
        for required in ("'docker','wait',bootstrap_container", "'docker','inspect','--format'", "'oom_killed':state.get('OOMKilled')", "result['failed_stage']=current_stage", "current_stage='http_bootstrap'", "compose('run','-d','--name',bootstrap_container"):
            self.assertIn(required,s)
        self.assertNotIn("compose('run','--name',bootstrap_container",s)

    def test_http_service_password_and_startup_diagnostics(self):
        compose=(ROOT/'milestones/phase59/compose.yml').read_text()
        lab=(ROOT/'milestones/phase59/http_lab.py').read_text()
        runner=(ROOT/'scripts/run-phase59-http.py').read_text()
        self.assertIn('PHASE58_APP_PASSWORD: ${P58_APP_PASSWORD}',compose)
        self.assertNotIn('\n      P58_APP_PASSWORD: ${P58_APP_PASSWORD}\n      P59_LOGIN_PASSWORD',compose)
        self.assertIn("os.environ['PHASE58_APP_PASSWORD']",lab)
        for fragment in ('http_service_health','http_service_diagnostics','http_container_state()',
                         'HTTP service exited before probe','HTTP pre-probe failed'):
            self.assertIn(fragment,runner)

    def test_original_phase58_retained(self):
        self.assertTrue((ROOT/'scripts/run-phase58-application.py').exists())
        self.assertTrue((ROOT/'milestones/phase58/lab_app.py').exists())
    def test_nonroot_build_compiles_in_writable_temp_dir(self):
        dockerfile=(ROOT/'milestones/phase59/Dockerfile.http').read_text()
        self.assertIn('PYTHONPYCACHEPREFIX=/tmp/phase59-build-pycache',dockerfile)
        self.assertIn('USER postgres',dockerfile)
        self.assertNotIn('USER root',dockerfile)
    def test_scanned_dependencies(self):
        s=(ROOT/'scripts/run-phase59-http.py').read_text()
        self.assertIn("'prooflayer-phase59-http:lab-v1'",s)
        self.assertIn('validate_vulnerabilities',s)
if __name__=='__main__':unittest.main()
