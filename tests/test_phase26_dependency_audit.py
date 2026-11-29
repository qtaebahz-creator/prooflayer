"""Offline safety regression tests for the Phase26 dependency audit."""
import importlib.util
import json
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('p26',ROOT/'scripts'/'phase26_dependency_audit.py')
p26=importlib.util.module_from_spec(spec);spec.loader.exec_module(p26)

class TestPhase26DependencyAudit(unittest.TestCase):
    def setUp(self):
        self.req=p26.DIRECT.read_text(encoding='utf-8')
        self.docker=p26.DOCKER.read_text(encoding='utf-8')
        self.candidate=p26.CANDIDATE.read_text(encoding='utf-8')
    def evaluate(self,req=None,docker=None,candidate=None):
        return p26.evaluate_inventory(req if req is not None else self.req,
                                      docker if docker is not None else self.docker,
                                      candidate if candidate is not None else self.candidate)
    def test_good_inventory_is_not_production_ready(self):
        r=self.evaluate();self.assertEqual(r['blockers'],[]);self.assertIn('SCAN_PENDING',r['status'])
    def test_unpinned_direct_dep_rejected(self):
        r=self.evaluate(req=self.req.replace('cryptography==50.0.2','cryptography>=42'))
        self.assertIn('expected_direct_packages_pinned',r['blockers'])
    def test_missing_package_rejected(self):
        r=self.evaluate(req=self.req.replace('psycopg==3.3.8',''))
        self.assertIn('expected_direct_packages_pinned',r['blockers'])
    def test_duplicate_package_rejected(self):
        r=self.evaluate(req=self.req+'\ncryptography==50.0.2\n')
        self.assertIn('expected_direct_packages_pinned',r['blockers'])
    def test_network_url_rejected(self):
        r=self.evaluate(req=self.req+'\nhttps://example.org/wheel.whl\n')
        self.assertIn('no_mutable_git_or_http_references',r['blockers'])
    def test_fabricated_digest_rejected(self):
        r=self.evaluate(candidate=self.candidate.replace('FROM python:3.12-slim','FROM python:3.12-slim@sha256:deadbeef'))
        self.assertIn('candidate_base_digest_not_fabricated',r['blockers'])
    def test_skip_pip_check_rejected(self):
        r=self.evaluate(candidate=self.candidate.replace('python -m pip check','true'))
        self.assertIn('candidate_pip_check',r['blockers'])
    def test_tls_bypass_rejected(self):
        r=self.evaluate(candidate=self.candidate+'\nRUN pip --trusted-host example.org install x\n')
        self.assertIn('candidate_does_not_disable_tls_validation',r['blockers'])
    def test_audit_json_with_findings(self):
        r=p26.parse_audit_json(json.dumps({'dependencies':[{'name':'x','version':'1','vulns':[{'id':'CVE-TEST-1','fix_versions':['2']}]}]}))
        self.assertEqual(r['known_vulnerabilities'][0]['id'],'CVE-TEST-1')
    def test_audit_empty_json_rejected(self):
        with self.assertRaises(ValueError):p26.parse_audit_json('{}')
    def test_audit_clean_json_parses(self):
        r=p26.parse_audit_json(json.dumps({'dependencies':[{'name':'x','version':'1','vulns':[]}]}))
        self.assertEqual(r['packages_examined'],1);self.assertEqual(r['known_vulnerabilities'],[])
    def test_bad_python_dockerfile_must_be_reported(self):
        r=self.evaluate(docker='FROM python:3.12-slim')
        self.assertIn('production_compose_dockerfile_unchanged',r['blockers'])
