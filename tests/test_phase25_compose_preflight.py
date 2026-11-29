"""No-Docker mutation tests for parsed Compose Phase25 safety checks."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('p25', ROOT/'scripts/phase25_compose_preflight.py')
p25 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p25)


def fixture():
    return {
        'networks': {'isolated': {'internal':True}, 'ingress':{'driver':'bridge'}},
        'services': {
            'postgres': {'networks':{'isolated':{}},'security_opt':['no-new-privileges:true'],
                         'tmpfs':[{'type':'tmpfs','target':'/var/lib/postgresql/data'}],
                         'volumes':[{'type':'bind','source':'/a','target':'/docker-entrypoint-initdb.d/001_foundation.sql','read_only':True}]},
            'seed': {'networks':{'isolated':{}},'security_opt':['no-new-privileges:true'], 'read_only':True,
                     'volumes':[{'type':'bind','source':'/b','target':'/work/src','read_only':True}]},
            'backend': {'networks':{'isolated':{}},'security_opt':['no-new-privileges:true'], 'read_only':True,
                        'healthcheck': {'test':['CMD','python','-c','GET /livez']},
                        'volumes':[{'type':'bind','source':'/c','target':'/work/src','read_only':True}]},
            'proxy': {'networks':{'isolated':{},'ingress':{}},'security_opt':['no-new-privileges:true'], 'read_only':True,
                      'ports':[{'host_ip':'127.0.0.1','published':'18443','target':8443,'protocol':'tcp'}],
                      'volumes':[{'type':'bind','source':'/d','target':'/etc/caddy/Caddyfile','read_only':True}]}
        }
    }

class Phase25PreflightTests(unittest.TestCase):
    def check_bad(self, mutation, name):
        doc = fixture()
        mutation(doc)
        self.assertIn(name, p25.evaluate_config(doc)['blockers'])

    def test_safe_document(self):
        report = p25.evaluate_config(fixture())
        self.assertFalse(report['blockers'], report)
        self.assertEqual(report['status'], 'STAGING_COMPOSE_PREFLIGHT_PASS_NOT_PRODUCTION_READY')
    def test_public_https_rejected(self):
        self.check_bad(lambda d: d['services']['proxy']['ports'][0].update(host_ip='0.0.0.0'), 'https_loopback_only')
    def test_public_db_rejected(self):
        self.check_bad(lambda d: d['services']['postgres'].update(ports=[{'published':'5432','target':5432}]), 'no_database_or_backend_host_ports')
    def test_removed_pg_tmpfs_rejected(self):
        self.check_bad(lambda d: d['services']['postgres'].update(tmpfs=[]), 'postgres_ephemeral_tmpfs')
    def test_persistent_pg_mount_rejected(self):
        self.check_bad(lambda d: d['services']['postgres']['volumes'].append({'type':'volume','target':'/var/lib/postgresql/data'}), 'database_no_persistent_data_mount')
    def test_privileged_rejected(self):
        self.check_bad(lambda d: d['services']['backend'].update(privileged=True), 'no_privileged_services')
    def test_missing_no_new_privileges_rejected(self):
        self.check_bad(lambda d: d['services']['proxy'].update(security_opt=[]), 'no_new_privileges')
    def test_writable_source_rejected(self):
        self.check_bad(lambda d: d['services']['backend']['volumes'][0].update(read_only=False), 'no_writable_source_mounts')
    def test_backend_network_exposure_rejected(self):
        self.check_bad(lambda d: d['services']['backend']['networks'].update(ingress={}), 'backend_database_isolated')
    def test_wrong_healthcheck_rejected(self):
        self.check_bad(lambda d: d['services']['backend']['healthcheck'].update(test=['CMD','GET /readyz']), 'app_liveness_healthcheck')
    def test_migration_draft_rejected(self):
        self.check_bad(lambda d: d['services']['postgres']['volumes'][0].update(source='/tmp/0003_billing_lifecycle.sql'), 'billing_draft_not_mounted')
    def test_extra_service_rejected(self):
        self.check_bad(lambda d: d['services'].update(unexpected={}), 'expected_services_only')
