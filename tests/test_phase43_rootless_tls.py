"""Static and pure-function Phase43 tests; these do not substitute for Docker integration."""
from pathlib import Path
import importlib.util
import json
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('phase43_security',ROOT/'milestones/phase43/security.py')
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
spec2=importlib.util.spec_from_file_location('phase43_gate',ROOT/'milestones/phase43/phase43_gate.py')
import sys
sys.path.insert(0,str(ROOT/'milestones/phase43'))
gate=importlib.util.module_from_spec(spec2);spec2.loader.exec_module(gate)

class Phase43SecurityTests(unittest.TestCase):
    def fixture(self,**updates):
        d={'Id':'sha256:'+'a'*64,'Config':{'User':'101:101','Labels':{
           'org.prooflayer.phase43.base-ref':'nginx:stable-alpine@sha256:'+'b'*64,
           'org.prooflayer.phase43.scope':'disposable-rootless-https-only'}}}
        d.update(updates);return [d]
    def test_source_policy(self):self.assertTrue(mod.require_source(ROOT))
    def test_image_valid(self):self.assertEqual(mod.require_image(self.fixture())[0],'sha256:'+'a'*64)
    def test_image_missing(self):
        with self.assertRaises(ValueError):mod.require_image([])
    def test_image_bad_id(self):
        with self.assertRaises(ValueError):mod.require_image(self.fixture(Id='wrong'))
    def test_image_root(self):
        x=self.fixture();x[0]['Config']['User']='0:0'
        with self.assertRaisesRegex(ValueError,'101:101'):mod.require_image(x)
    def test_image_blank_user(self):
        x=self.fixture();x[0]['Config']['User']=''
        with self.assertRaises(ValueError):mod.require_image(x)
    def test_image_missing_scope(self):
        x=self.fixture();x[0]['Config']['Labels'].pop('org.prooflayer.phase43.scope')
        with self.assertRaises(ValueError):mod.require_image(x)
    def test_image_mutable_base(self):
        x=self.fixture();x[0]['Config']['Labels']['org.prooflayer.phase43.base-ref']='nginx:stable-alpine'
        with self.assertRaises(ValueError):mod.require_image(x)
    def test_bad_result_sets(self):
        with self.assertRaises(ValueError):gate.validate_trivy({'Results':[]})
    def test_clean_trivy(self):self.assertEqual(gate.validate_trivy({'Results':[{'Vulnerabilities':[]}]}),[])
    def test_medium_trivy(self):
        r=gate.validate_trivy({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-TEST','Severity':'MEDIUM'}]}]})
        self.assertEqual(r[0]['severity'],'MEDIUM')
    def test_high_rejected(self):
        with self.assertRaises(ValueError):gate.validate_trivy({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-TEST','Severity':'HIGH'}]}]})
    def test_unknown_rejected(self):
        with self.assertRaises(ValueError):gate.validate_trivy({'Results':[{'Vulnerabilities':[{'VulnerabilityID':'CVE-TEST'}]}]})
    def test_malformed_rejected(self):
        with self.assertRaises(ValueError):gate.validate_trivy({'Results':[{'Vulnerabilities':'bad'}]})
    def test_not_production(self):
        text=(ROOT/'milestones/phase43/phase43_gate.py').read_text()
        self.assertIn("'production':'BLOCKED'",text)
    def test_exact_cert_mount(self):
        runner=(ROOT/'scripts/run-phase43-rootless-regression.py').read_text()
        self.assertIn("'Type']!='volume'",runner)
        self.assertIn("mounts[0]['RW']",runner)
    def test_no_host_database_ports(self):
        source=(ROOT/'milestones/phase32/compose.phase32.yml').read_text()
        self.assertIn('127.0.0.1:18443:8443',source)
        self.assertIn('internal: true',source)
    def test_no_docker_image_key(self):
        docker=(ROOT/'milestones/phase43/Dockerfile.nginx-rootless-https').read_text()
        self.assertNotIn('COPY cert.pem',docker)
        self.assertNotIn('COPY key.pem',docker)

if __name__=='__main__':unittest.main()
