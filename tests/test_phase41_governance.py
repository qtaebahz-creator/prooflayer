import importlib.util
import json
import pathlib
import tempfile
import unittest
from unittest import mock
R=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('release_controls',R/'milestones/phase41/release_controls.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class Phase41Tests(unittest.TestCase):
 def test_manifest_valid(self):
  manifest=json.loads((R/'milestones/phase41/PHASE41_SOURCE_SHA256.json').read_text())
  self.assertTrue(m.verify_manifest(R,manifest))
 def test_tampering_rejected(self):
  with tempfile.TemporaryDirectory() as t:
   root=pathlib.Path(t)
   for f in m.CRITICAL:
    p=root/f;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('good')
   manifest=m.create_manifest(root,m.CRITICAL)
   (root/m.CRITICAL[0]).write_text('bad')
   with self.assertRaises(ValueError):m.verify_manifest(root,manifest)
 def test_missing_manifest_entry_rejected(self):
  manifest=json.loads((R/'milestones/phase41/PHASE41_SOURCE_SHA256.json').read_text())
  del manifest[m.CRITICAL[0]]
  with self.assertRaises(ValueError):m.verify_manifest(R,manifest)
 def test_traversal_rejected(self):
  with self.assertRaises(ValueError):m.create_manifest(R,['../etc/passwd'])
 def test_symlink_rejected(self):
  with tempfile.TemporaryDirectory() as t:
   a=pathlib.Path(t)
   (a/'base').write_text('good')
   linked=a/'link'
   try:
    linked.symlink_to(a/'base')
   except OSError as exc:
    # Windows without Developer Mode/admin rights cannot create symlinks.
    # Exercise the fail-closed branch instead of treating OS privilege as a failure.
    if getattr(exc, 'winerror', None) != 1314:
     raise
    with mock.patch.object(pathlib.Path, 'is_symlink', return_value=True):
     with self.assertRaises(ValueError):
      m.create_manifest(a,['base'])
   else:
    with self.assertRaises(ValueError):
     m.create_manifest(a,['link'])
 def test_compose_guard(self):
  self.assertTrue(m.compose_controls((R/'milestones/phase32/compose.phase32.yml').read_text()))
 def test_exposed_postgres_rejected(self):
  src=(R/'milestones/phase32/compose.phase32.yml').read_text();src=src.replace('    tmpfs:\n      - /var/lib/postgresql/data', '    ports: ["5432:5432"]\n    tmpfs:\n      - /var/lib/postgresql/data',1)
  with self.assertRaises(ValueError):m.compose_controls(src)
 def test_missing_runtime_proof_rejected(self):
  with self.assertRaises(ValueError):m.check_phase40_report({'phase':40,'scan':'PASS'},'sha256:'+'0'*64)
 def test_image_mismatch_rejected(self):
  report={'phase':40,'scan':'PASS','runtime':'PASS','container_recovery':'PASS','scratch_restore':'PASS','production_ready':False,'production':'BLOCKED','image_id':'sha256:'+'1'*64,'base_ref':'nginx:stable-alpine@sha256:'+'1'*64,'observations':{'snapshot_integrity':'PASS','production_rpo_rto':'NOT_ESTABLISHED','container_recovery_seconds':2,'scratch_restore_seconds':1}}
  with self.assertRaises(ValueError):m.check_phase40_report(report,'sha256:'+'2'*64)
 def test_valid_phase40_report(self):
  img='sha256:'+'1'*64
  report={'phase':40,'scan':'PASS','runtime':'PASS','container_recovery':'PASS','scratch_restore':'PASS','production_ready':False,'production':'BLOCKED','image_id':img,'base_ref':'nginx:stable-alpine@sha256:'+'1'*64,'observations':{'snapshot_integrity':'PASS','production_rpo_rto':'NOT_ESTABLISHED','container_recovery_seconds':2,'scratch_restore_seconds':1}}
  self.assertTrue(m.check_phase40_report(report,img))
 def test_image_root_blocker(self):
  img='sha256:'+'1'*64
  result=m.check_image_inspect([{'Id':img,'Config':{'User':'','Labels':{'org.prooflayer.phase40.base-ref':'nginx:stable-alpine@sha256:'+'1'*64}}}],img)
  self.assertFalse(result['nonroot'])
 def test_production_never_approved(self):
  gate=(R/'milestones/phase41/phase41_gate.py').read_text()
  self.assertIn("'production_ready':False",gate)
  self.assertIn("'production':'BLOCKED'",gate)
