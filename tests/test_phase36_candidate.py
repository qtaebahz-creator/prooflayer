import importlib.util
from pathlib import Path
import unittest
from unittest import mock
R=Path(__file__).resolve().parents[1]
sp=importlib.util.spec_from_file_location('phase36_candidate',R/'scripts/run-phase36-candidate.py')
m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
class Phase36Tests(unittest.TestCase):
    def test_report_always_blocks_production(self):
        d=m.decision(image_id='sha256:'+'a'*64,static='PASS',runtime='PASS')
        self.assertEqual(d['production'],'BLOCKED');self.assertFalse(d['production_ready'])
    def test_report_has_distinct_static_and_runtime(self):
        d=m.decision(static='PASS',runtime='NOT_RUN')
        self.assertEqual(d['static_candidate_gate'],'PASS');self.assertEqual(d['disposable_runtime'],'NOT_RUN')
    def test_no_run_without_acks(self):
        with self.assertRaises(SystemExit):m.main(['--source-revision','a'*40])
    def test_revision_must_be_full_commit(self):
        with self.assertRaises(SystemExit):m.main(['--ack-disposable','--ack-local-scan','--source-revision','v2.11.9'])
    def test_dockerfile_has_linked_v3_guard(self):
        s=(R/'milestones/phase36/Dockerfile.caddy-minimal-candidate').read_text()
        self.assertIn('go list -deps .',s)
        self.assertIn('go-jose/go-jose/v3',s)
        self.assertIn('git rev-parse HEAD',s)
    def test_dockerfile_does_not_disable_scanning(self):
        s=(R/'milestones/phase36/Dockerfile.caddy-minimal-candidate').read_text()
        self.assertNotIn('--ignorefile',s)
    def test_candidate_go_imports_omit_standard_pki(self):
        s=(R/'milestones/phase36/caddy-minimal-main.go').read_text()
        self.assertNotIn('"github.com/caddyserver/caddy/v2/modules/standard"',s)
        self.assertIn('modules/caddyhttp/reverseproxy',s)
    def test_original_runner_default_unchanged(self):
        s=(R/'scripts/run-phase32-staging-rehearsal.py').read_text()
        self.assertIn("'prooflayer-phase32-caddy:test'",s)
        self.assertIn('args.phase36_caddy_candidate',s)
    def test_candidate_override_is_image_only(self):
        s=(R/'scripts/run-phase32-staging-rehearsal.py').read_text()
        self.assertIn('image: prooflayer-phase36-caddy:test',s)
        self.assertIn('phase36-proxy-override.yml',s)
        self.assertNotIn("override.write_text('services:\\n  proxy:\\n    ports:",s)
    def test_wrapper_calls_gate_before_runtime(self):
        s=(R/'scripts/run-phase36-candidate.py').read_text()
        self.assertLess(s.index('static_gate=run('),s.index('fixture=run('))
    def test_wrapper_uses_known_tag(self):
        self.assertEqual(m.TAG,'prooflayer-phase36-caddy:test')
    def test_image_missing_fails_closed(self):
        with mock.patch.object(m.subprocess,'run') as f:
            f.return_value.returncode=1
            f.return_value.stdout=''
            with mock.patch.object(m,'OUT',R/'milestones/phase36/local-reports/unittest-phase36.json'):
                code=m.main(['--ack-disposable','--ack-local-scan','--source-revision','a'*40])
        self.assertEqual(code,2)
        (R/'milestones/phase36/local-reports/unittest-phase36.json').unlink(missing_ok=True)
if __name__=='__main__':unittest.main()
