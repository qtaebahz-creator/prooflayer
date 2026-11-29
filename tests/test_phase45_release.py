from pathlib import Path
import importlib.util,json,tempfile,unittest,shutil
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('release_p45',ROOT/'milestones/phase45/release.py')
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
class Phase45Tests(unittest.TestCase):
    def test_manifest_valid(self):
        self.assertTrue(mod.check_manifest(ROOT,json.loads((ROOT/'milestones/phase45/source-manifest.json').read_text())))
    def test_missing_critical_file_rejected(self):
        with self.assertRaises(ValueError):mod.check_manifest(ROOT,{'milestones/phase44/lifecycle.py':'0'*64})
    def test_changed_hash_rejected(self):
        m=json.loads((ROOT/'milestones/phase45/source-manifest.json').read_text());m['milestones/phase44/lifecycle.py']='0'*64
        with self.assertRaises(ValueError):mod.check_manifest(ROOT,m)
    def test_malformed_hash_rejected(self):
        m=json.loads((ROOT/'milestones/phase45/source-manifest.json').read_text());m['milestones/phase44/lifecycle.py']='oops'
        with self.assertRaises(ValueError):mod.check_manifest(ROOT,m)
    def test_symlink_rejected_without_requiring_windows_symlink_privilege(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);(p/'a').write_text('hello')
            # On Windows creating symlinks may require developer mode; if unsupported,
            # verify the same rejection using a missing file rather than silently succeeding.
            try:(p/'link').symlink_to(p/'a')
            except (OSError,NotImplementedError):
                with self.assertRaises(ValueError):mod.manifest_for(p,['link'])
            else:
                with self.assertRaises(ValueError):mod.manifest_for(p,['link'])
    def test_image_positive(self):
        d=[{'Id':'sha256:'+'1'*64,'Config':{'User':'101:101','Labels':{
          'org.prooflayer.phase43.scope':'disposable-rootless-https-only',
          'org.prooflayer.phase43.base-ref':'nginx:stable-alpine@sha256:'+'2'*64}}}]
        self.assertEqual(mod.check_image(d)['user'],'101:101')
    def test_root_image_rejected(self):
        d=[{'Id':'sha256:'+'1'*64,'Config':{'User':'0:0','Labels':{
          'org.prooflayer.phase43.scope':'disposable-rootless-https-only',
          'org.prooflayer.phase43.base-ref':'nginx:stable-alpine@sha256:'+'2'*64}}}]
        with self.assertRaises(ValueError):mod.check_image(d)
    def test_unpinned_base_rejected(self):
        d=[{'Id':'sha256:'+'1'*64,'Config':{'User':'101:101','Labels':{
          'org.prooflayer.phase43.scope':'disposable-rootless-https-only',
          'org.prooflayer.phase43.base-ref':'nginx:stable-alpine'}}}]
        with self.assertRaises(ValueError):mod.check_image(d)
    def test_phase44_evidence_valid(self):
        d={'phase':44,'source':'PASS','image':'PASS','scan':'PASS','runtime':'PASS',
           'image_id':'sha256:'+'1'*64,'production_ready':False,'production':'BLOCKED'}
        self.assertTrue(mod.check_phase44_report(d,'sha256:'+'1'*64))
    def test_stale_image_evidence_rejected(self):
        d={'phase':44,'source':'PASS','image':'PASS','scan':'PASS','runtime':'PASS',
           'image_id':'sha256:'+'1'*64,'production_ready':False,'production':'BLOCKED'}
        with self.assertRaises(ValueError):mod.check_phase44_report(d,'sha256:'+'2'*64)
    def test_partial_evidence_rejected(self):
        d={'phase':44,'source':'PASS','image':'PASS','scan':'PASS','runtime':'NOT_RUN',
           'image_id':'sha256:'+'1'*64,'production_ready':False,'production':'BLOCKED'}
        with self.assertRaises(ValueError):mod.check_phase44_report(d,'sha256:'+'1'*64)
    def test_unexpected_approval_rejected(self):
        d={'phase':44,'source':'PASS','image':'PASS','scan':'PASS','runtime':'PASS',
           'image_id':'sha256:'+'1'*64,'production_ready':True,'production':'READY'}
        with self.assertRaises(ValueError):mod.check_phase44_report(d,'sha256:'+'1'*64)
    def test_gate_requires_fresh_run(self):
        src=(ROOT/'milestones/phase45/phase45_gate.py').read_text()
        self.assertIn('if a.run_disposable:',src)
        self.assertIn("'fresh_phase44':'NOT_RUN'",src)
        self.assertIn("'evidence':'BLOCKED'",src)
    def test_production_blocked(self):
        self.assertGreater(len(mod.OPEN_BLOCKERS),0)
        self.assertIn("'production':'BLOCKED'",(ROOT/'milestones/phase45/phase45_gate.py').read_text())
