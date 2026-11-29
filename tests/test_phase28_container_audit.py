"""Phase28 controls: offline installs, image fingerprints, and scanner fail-closed."""
from __future__ import annotations
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT=Path(__file__).resolve().parents[1]/'scripts'/'phase28_container_audit.py'
spec=importlib.util.spec_from_file_location('phase28_container_audit',SCRIPT)
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class Phase28Tests(unittest.TestCase):
    def test_expected_images(self):
        self.assertEqual(len(module.IMAGES),3)
        self.assertIn('postgres:16.15-alpine',module.IMAGES)

    def test_missing_real_artifacts_blocked(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaisesRegex(ValueError,'REAL Windows'):
                module.verify_artifacts(Path(td)/'missing')

    def test_no_scan_without_explicit_consent(self):
        self.assertEqual(module.main(['--scan-images']),2)

    def test_no_ack_on_offline_check(self):
        self.assertEqual(module.main(['--verify-artifacts','--ack-network']),2)

    def test_bad_digest_rejected(self):
        with self.assertRaises(ValueError):
            module.extract_repo_digests('python:3.12-slim',[{'RepoDigests':['python@sha256:bad']}])

    def test_real_formatted_digest_accepted(self):
        val='docker.io/library/python@sha256:'+('a'*64)
        self.assertEqual(module.extract_repo_digests('python:3.12-slim',[{'RepoDigests':[val]}]),[val])

    def test_empty_repo_digest_blocked(self):
        with self.assertRaises(ValueError):
            module.extract_repo_digests('python:3.12-slim',[{'RepoDigests':[]}])

    def test_malformed_image_json_blocked(self):
        with self.assertRaises(ValueError):
            module.extract_repo_digests('python:3.12-slim',{})

    def test_inventory_reads_only_docker_metadata(self):
        calls=[]
        def runner(cmd,**kwargs):
            calls.append(cmd)
            tag=cmd[-1].split(':')[0]
            return subprocess.CompletedProcess(cmd,0,json.dumps([{'RepoDigests':[tag+'@sha256:'+'a'*64], 'Id':'sha256:'+'b'*64, 'Architecture':'amd64','Os':'linux'}]),'')
        out=module.image_inventory(runner=runner)
        self.assertEqual(len(out['images']),3)
        self.assertTrue(all(x[:3]==['docker','image','inspect'] for x in calls))
        self.assertFalse(out['production_ready'])

    def test_scanner_summarizes_severity(self):
        result=module.summarize_trivy({'Results':[{'Vulnerabilities':[{'Severity':'HIGH','VulnerabilityID':'CVE-1'},{'Severity':'LOW','VulnerabilityID':'CVE-2'}]}]})
        self.assertEqual(result['severity_counts']['HIGH'],1)
        self.assertEqual(result['unique_advisory_ids'],2)

    def test_malformed_scanner_results_fail_closed(self):
        with self.assertRaises(ValueError): module.summarize_trivy({'Results':None})

    def test_scanner_findings_not_green(self):
        def runner(cmd,**kwargs):
            return subprocess.CompletedProcess(cmd,0,json.dumps({'Results':[{'Vulnerabilities':[{'Severity':'CRITICAL','VulnerabilityID':'CVE-1'}]}]}),'')
        x=module.scan_images(runner=runner)
        self.assertEqual(x['status'],'IMAGE_SCAN_FINDINGS_REVIEW_REQUIRED')
        self.assertEqual(x['reported_findings'],3)
        self.assertFalse(x['production_ready'])

    def test_scanner_clear_still_not_production_ready(self):
        def runner(cmd,**kwargs):
            return subprocess.CompletedProcess(cmd,0,json.dumps({'Results':[]}),'')
        x=module.scan_images(runner=runner)
        self.assertEqual(x['reported_findings'],0)
        self.assertFalse(x['production_ready'])

    def test_no_embedded_fake_wheelhouse(self):
        # Packaging invariant is checked against the ZIP build, not the user's
        # legitimate post-extraction artifacts. A user can populate ARTIFACTS.
        self.assertEqual(module.ARTIFACTS, Path(__file__).resolve().parents[1]/'milestones/phase27'/'artifacts')

if __name__=='__main__':unittest.main()
