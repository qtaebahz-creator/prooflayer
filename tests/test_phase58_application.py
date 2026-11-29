"""Safe offline checks for additive phase58, no Docker required."""
import importlib.util
import pathlib
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]

class Phase58Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec=importlib.util.spec_from_file_location('phase58_app',ROOT/'milestones/phase58/lab_app.py')
        # psycopg is optional on host; syntax and contract checks are still possible.
        cls.source=(ROOT/'milestones/phase58/lab_app.py').read_text()
        cls.runner=(ROOT/'scripts/run-phase58-application.py').read_text()
        cls.compose=(ROOT/'milestones/phase58/compose.yml').read_text()


    def test_client_image_has_offline_crypto_dependency_and_import_smoke(self):
        import hashlib
        dockerfile=(ROOT/'milestones/phase58/Dockerfile.client').read_text()
        wheel=ROOT/'milestones/phase28/alpine-wheelhouse/cryptography-50.0.2-cp311-abi3-musllinux_1_2_x86_64.whl'
        self.assertTrue(wheel.is_file(),'pinned wheel missing from complete package')
        self.assertEqual(hashlib.sha256(wheel.read_bytes()).hexdigest(),
                         '85d0d9a31b9098e98534226d5686b47264b95e62ce459dc2e62fdfc809f9fe93')
        self.assertIn('apk add --no-cache py3-cffi',dockerfile)
        self.assertIn('cryptography-50.0.2-cp311-abi3-musllinux_1_2_x86_64.whl',dockerfile)
        self.assertIn('from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey',dockerfile)
        self.assertIn('PASS PHASE58_RUNTIME_IMPORT_SMOKE',dockerfile)
        self.assertIn('USER postgres',dockerfile)

    def test_python_compiles(self):
        compile(self.source,'lab_app.py','exec')
        compile(self.runner,'run-phase58-application.py','exec')

    def test_compose_isolated(self):
        self.assertIn('internal: true',self.compose)
        self.assertNotIn('ports:',self.compose)
        self.assertIn('appclient:',self.compose)
        self.assertIn('image: prooflayer-phase58-client:lab-v1',self.compose)

    def test_uses_real_repositories(self):
        self.assertIn('from prooflayer.foundation.repositories import ContractRepository,EventRepository',self.source)
        self.assertIn('from prooflayer.foundation.db import PostgresConfig,PostgresConnectionFactory',self.source)

    def test_disposable_migration_only(self):
        self.assertIn('0001_foundation.sql',self.source)
        self.assertNotIn('REVIEW_ONLY_0003',self.source)

    def test_rls_without_superuser(self):
        self.assertIn('NOBYPASSRLS NOSUPERUSER',self.source)
        self.assertIn('relforcerowsecurity',self.source)
        self.assertIn('phase58_app',self.source)

    def test_preserves_replay_guard(self):
        self.assertIn('ON CONFLICT (tenant_id,idempotency_key) DO NOTHING',self.source)
        self.assertIn('idempotency replay duplicated',self.source)

    def test_pre_and_post_checks(self):
        self.assertIn("'before',timeout=80",self.runner)
        self.assertIn("'after',timeout=90",self.runner)
        self.assertIn("'rejoin',timeout=90",self.runner)
        self.assertIn('application_rejoin',self.runner)

    def test_production_stays_blocked(self):
        self.assertIn("'production':'BLOCKED'",self.runner)
        self.assertIn("'ha':'NOT_PROVEN'",self.runner)
        self.assertIn('validate_acks(',self.runner)
        self.assertIn('validate_vulnerabilities(',self.runner)
        self.assertIn("'down','-v','--remove-orphans'",self.runner)

    def test_no_fixed_database_credentials(self):
        self.assertIn("os.environ['PHASE58_APP_PASSWORD']",self.source)
        self.assertIn('secrets.token_urlsafe(25)',self.runner)

if __name__=='__main__':unittest.main()
