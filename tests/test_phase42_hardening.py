import importlib.util
import pathlib
import unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('hardening',ROOT/'milestones/phase42/hardening.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
ID='sha256:'+'1'*64
BASE='nginx:stable-alpine@sha256:'+'2'*64
def valid_image():
 return [{'Id':ID,'Config':{'User':'101:101','Labels':{'org.prooflayer.phase42.scope':'disposable-rootless-probe-only','org.prooflayer.phase42.base-ref':BASE}}}]
def valid_runtime():
 return [{'Image':ID,'Config':{'User':'101:101'},'HostConfig':{'ReadonlyRootfs':True,'NetworkMode':'none','CapDrop':['ALL'],'SecurityOpt':['no-new-privileges'],'Privileged':False,'Binds':None,'PortBindings':None,'Tmpfs':{'/tmp':'rw,noexec,nosuid'}}}]
class Phase42Tests(unittest.TestCase):
 def test_source(self):self.assertTrue(m.check_source(ROOT))
 def test_probe_temp_directories_use_tmpfs(self):
  probe=(ROOT/'milestones/phase42/probe.conf').read_text()
  for name in ('client_body_temp_path','proxy_temp_path','fastcgi_temp_path','uwsgi_temp_path','scgi_temp_path'):
   self.assertRegex(probe,rf'{name}\s+/tmp/nginx-[a-z-]+;')
 def test_good_image(self):self.assertEqual(m.validate_image(valid_image(),ID),BASE)
 def test_mismatched_id(self):
  with self.assertRaises(ValueError):m.validate_image(valid_image(),'sha256:'+'3'*64)
 def test_root_image_rejected(self):
  v=valid_image();v[0]['Config']['User']='root'
  with self.assertRaises(ValueError):m.validate_image(v,ID)
 def test_empty_user_rejected(self):
  v=valid_image();v[0]['Config']['User']=''
  with self.assertRaises(ValueError):m.validate_image(v,ID)
 def test_mutable_base_rejected(self):
  v=valid_image();v[0]['Config']['Labels']['org.prooflayer.phase42.base-ref']='nginx:stable-alpine'
  with self.assertRaises(ValueError):m.validate_image(v,ID)
 def test_missing_scope_rejected(self):
  v=valid_image();v[0]['Config']['Labels'].pop('org.prooflayer.phase42.scope')
  with self.assertRaises(ValueError):m.validate_image(v,ID)
 def test_good_runtime(self):self.assertTrue(m.validate_runtime(valid_runtime(),ID))
 def test_network_rejected(self):
  v=valid_runtime();v[0]['HostConfig']['NetworkMode']='bridge'
  with self.assertRaises(ValueError):m.validate_runtime(v,ID)
 def test_rootfs_rejected(self):
  v=valid_runtime();v[0]['HostConfig']['ReadonlyRootfs']=False
  with self.assertRaises(ValueError):m.validate_runtime(v,ID)
 def test_capabilities_rejected(self):
  v=valid_runtime();v[0]['HostConfig']['CapDrop']=[]
  with self.assertRaises(ValueError):m.validate_runtime(v,ID)
 def test_real_docker_nnp_value(self):
  v=valid_runtime();v[0]['HostConfig']['SecurityOpt']=['no-new-privileges:true']
  self.assertTrue(m.validate_runtime(v,ID))
 def test_privilege_rejected(self):
  v=valid_runtime();v[0]['HostConfig']['Privileged']=True
  with self.assertRaises(ValueError):m.validate_runtime(v,ID)
 def test_mounts_rejected(self):
  v=valid_runtime();v[0]['HostConfig']['Binds']=['C:/sensitive:/mnt']
  with self.assertRaises(ValueError):m.validate_runtime(v,ID)
 def test_ports_rejected(self):
  v=valid_runtime();v[0]['HostConfig']['PortBindings']={'8080/tcp':[{'HostPort':'8080'}]}
  with self.assertRaises(ValueError):m.validate_runtime(v,ID)
 def test_user_runtime_rejected(self):
  v=valid_runtime();v[0]['Config']['User']='0'
  with self.assertRaises(ValueError):m.validate_runtime(v,ID)
 def test_missing_nnp_rejected(self):
  v=valid_runtime();v[0]['HostConfig']['SecurityOpt']=[]
  with self.assertRaises(ValueError):m.validate_runtime(v,ID)
 def test_tmpfs_rejected(self):
  v=valid_runtime();v[0]['HostConfig']['Tmpfs']={}
  with self.assertRaises(ValueError):m.validate_runtime(v,ID)
 def test_production_blocked(self):
  source=(ROOT/'milestones/phase42/phase42_gate.py').read_text()
  self.assertIn("'production_ready':False",source)
  self.assertIn("'tls_nonroot_integration':'NOT_TESTED'",source)
