"""Static and pure-unit security regressions for separate Phase47 PostgreSQL candidate."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from milestones.phase47.sbom import IMAGES, SOURCES, build_manifest, read_manifest

ROOT = Path(__file__).resolve().parents[1]

class Phase47PatchedCandidateTests(unittest.TestCase):
    def test_candidate_image_separate_from_historical(self):
        self.assertEqual(IMAGES['postgres'], 'prooflayer-phase32-postgres:patched')
        historical=(ROOT/'milestones/phase32/compose.phase32.yml').read_text()
        self.assertIn('prooflayer-phase32-postgres:test',historical)
        self.assertNotIn('prooflayer-phase32-postgres:patched',historical)

    def test_rebuilt_gosu_dependency(self):
        s=(ROOT/'milestones/phase47/Dockerfile.postgres-gosu-patched').read_text()
        self.assertIn('golang.org/x/sys@v0.44.0',s)
        self.assertIn('CGO_ENABLED=0',s)
        self.assertIn('gosu postgres id',s)

    def test_critical_sources_include_patched_build_and_runner(self):
        for item in ('milestones/phase47/Dockerfile.postgres-gosu-patched',
                     'scripts/run-phase47-patched-regression.py',
                     'scripts/run-phase47-patched-integration.py'):
            self.assertIn(item,SOURCES)

    def test_candidate_runner_enforces_actual_runtime_identity(self):
        s=(ROOT/'scripts/run-phase47-patched-regression.py').read_text()
        self.assertIn('Phase47 runtime PostgreSQL image identity mismatch',s)
        self.assertIn('PHASE47_PATCHED_POSTGRES_RUNTIME_IMAGE',s)
        self.assertIn("image: prooflayer-phase32-postgres:patched",s)

    def test_candidate_runner_preserves_disposable_isolation(self):
        s=(ROOT/'scripts/run-phase47-patched-regression.py').read_text()
        self.assertIn("if config['services']['postgres'].get('ports'):",s)
        self.assertIn("if not config['services']['postgres'].get('tmpfs'):",s)
        self.assertIn("'--network','none'",s)
        self.assertIn('PHASE32_DISPOSABLE_BACKUP_RESTORE_RLS',s)

    def test_gate_requires_separate_runtime_before_sbom(self):
        s=(ROOT/'milestones/phase47/phase47_gate.py').read_text()
        self.assertIn('verify_patched_runtime(images)',s)
        self.assertIn('Phase47 patched PostgreSQL integration evidence changed',
                      (ROOT/'milestones/phase47/sbom.py').read_text())

    def test_bad_runtime_report_is_rejected(self):
        spec=importlib.util.spec_from_file_location('fix2_phase47_gate',ROOT/'milestones/phase47/phase47_gate.py')
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder); p=root/'milestones/phase47/local-reports/patched-postgres-integration.json'
            p.parent.mkdir(parents=True)
            p.write_text(json.dumps({'phase':47,'integration':'NOT_RUN','production':'BLOCKED',
                  'production_ready':False,'patched_postgres_image_id':'sha256:'+'a'*64,
                  'proxy_image_id':'sha256:'+'b'*64}))
            with patch.object(mod,'ROOT',root):
                with self.assertRaisesRegex(ValueError,'integration failed'):
                    mod.verify_patched_runtime({'postgres':'sha256:'+'a'*64,'proxy':'sha256:'+'b'*64})

    def test_image_identity_drift_rejected_even_with_pass(self):
        spec=importlib.util.spec_from_file_location('fix2_phase47_gate_again',ROOT/'milestones/phase47/phase47_gate.py')
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);p=root/'milestones/phase47/local-reports/patched-postgres-integration.json'
            p.parent.mkdir(parents=True)
            p.write_text(json.dumps({'phase':47,'integration':'PASS','production':'BLOCKED',
                   'production_ready':False,'patched_postgres_image_id':'sha256:'+'a'*64,
                   'proxy_image_id':'sha256:'+'b'*64}))
            with patch.object(mod,'ROOT',root):
                with self.assertRaisesRegex(ValueError,'image changed'):
                    mod.verify_patched_runtime({'postgres':'sha256:'+'c'*64,'proxy':'sha256:'+'b'*64})

if __name__=='__main__': unittest.main()
