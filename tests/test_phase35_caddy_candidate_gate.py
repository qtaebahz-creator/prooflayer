import importlib.util
from pathlib import Path
import unittest
R=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('phase35_caddy',R/'scripts/phase35_caddy_candidate_gate.py')
g=importlib.util.module_from_spec(s);s.loader.exec_module(g)
ID='sha256:'+'a'*64
REV='b'*40
BI='go: github.com/caddyserver/caddy/v2 v2.11.9\ndep github.com/go-jose/go-jose/v4 v4.1.9\n'
MOD='\n'.join(g.MODS)
TR={'ArtifactID':ID,'Results':[{'Target':'caddy','Vulnerabilities':[]}]}

class TestPhase35Gate(unittest.TestCase):
    def assess(self,report=None,build_info=BI,modules=MOD,image_id=ID,revision=REV):
        return g.evaluate(TR if report is None else report,build_info,modules,image_id,revision)
    def test_empty_candidate_is_staging_eligible_not_production(self):
        d=self.assess();self.assertEqual(d['candidate_staging_gate'],'PASS');self.assertFalse(d['production_ready'])
    def test_still_requires_runtime_tests(self):
        self.assertEqual(self.assess()['runtime_validation'],'NOT_PERFORMED_BY_THIS_GATE')
    def test_high_fails(self):
        r={'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-X','Severity':'HIGH'}]}]}
        self.assertEqual(self.assess(r)['candidate_staging_gate'],'BLOCKED')
    def test_unknown_fails(self):
        r={'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-X','Severity':'UNKNOWN'}]}]}
        self.assertEqual(self.assess(r)['candidate_staging_gate'],'BLOCKED')
    def test_medium_can_enter_review(self):
        r={'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-M','Severity':'MEDIUM'}]}]}
        self.assertEqual(self.assess(r)['candidate_staging_gate'],'PASS')
    def test_specific_cve_even_if_low_blocks(self):
        r={'Results':[{'Vulnerabilities':[{'VulnerabilityID':g.RISK,'Severity':'LOW'}]}]}
        self.assertEqual(self.assess(r)['candidate_staging_gate'],'BLOCKED')
    def test_v3_dependency_blocks_even_no_findings(self):
        bi=BI+'dep github.com/go-jose/go-jose/v3 v3.0.5\n'
        self.assertEqual(self.assess(build_info=bi)['candidate_staging_gate'],'BLOCKED')
    def test_missing_reverse_proxy_module_blocks(self):
        self.assertEqual(self.assess(modules='http.handlers.headers\ntls.certificates.load_files')['candidate_staging_gate'],'BLOCKED')
    def test_missing_build_info_blocks(self):
        self.assertEqual(self.assess(build_info='')['candidate_staging_gate'],'BLOCKED')
    def test_missing_revision_blocks(self):
        self.assertEqual(self.assess(revision=None)['candidate_staging_gate'],'BLOCKED')
    def test_malformed_revision_blocks(self):
        self.assertEqual(self.assess(revision='latest')['candidate_staging_gate'],'BLOCKED')
    def test_invalid_image_id_blocks(self):
        self.assertEqual(self.assess(image_id='latest')['candidate_staging_gate'],'BLOCKED')
    def test_empty_results_fail(self):
        self.assertEqual(self.assess({'Results':[]})['candidate_staging_gate'],'BLOCKED')
    def test_truncated_vulnerability_blocks(self):
        self.assertEqual(self.assess({'Results':[{'Vulnerabilities':[{}]}]})['candidate_staging_gate'],'BLOCKED')

if __name__=='__main__':unittest.main()
