import copy,json,pathlib,subprocess,sys,tempfile,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase86 import runtime as r
from milestones.phase82.planning import plan_files
EXAMPLE=ROOT/'milestones/phase80/topology.example.json'
class Phase86Tests(unittest.TestCase):
 def setUp(self):self.topo=r.topology_check(EXAMPLE)
 def test_01_topology(self):self.assertEqual(len(self.topo['members']),3)
 def test_02_expected(self):self.assertEqual(len(r.expected_urls(self.topo)),3)
 def test_03_https(self):self.assertTrue(all(s.startswith('https://') for s in r.expected_urls(self.topo)))
 def test_04_private(self):self.assertTrue(all('.' in m['advertise_ip'] for m in self.topo['members']))
 def test_05_commands_two(self):self.assertEqual(len(r.commands('etcdctl',r.expected_urls(self.topo),'a','b','c')),2)
 def test_06_commands_readonly(self):
  arr=r.commands('etcdctl',r.expected_urls(self.topo),'a','b','c')
  self.assertTrue(arr[0][-2:]==['endpoint','status'] and arr[1][-2:]==['member','list'])
 def test_07_no_mutation(self):
  self.assertNotIn('put',str(r.commands('etcdctl',r.expected_urls(self.topo),'a','b','c')))
 def test_08_report_blocked(self):self.assertEqual(r.report_stub()['production'],'BLOCKED')
 def test_09_not_proven(self):self.assertFalse(r.report_stub()['independent_physical_hosts_proven'])
 def test_10_example_status_not_live(self):self.assertFalse(r.report_stub()['real_three_host_quorum_executed'])
 def test_11_tls_files_missing(self):
  with self.assertRaises(ValueError):r.ensure_files('no','no','no')
 def test_12_bad_timeout(self):
  with self.assertRaises(ValueError):r.tls_probe(self.topo,'x','y','z',connect_timeout=0)
 def test_13_empty_status(self):
  with self.assertRaises(ValueError):r.assess_status([],{},self.topo)
 def test_14_bad_members(self):
  with self.assertRaises(ValueError):r.assess_status([{}]*3,{},self.topo)
 def test_15_duplicate_ip(self):
  t=copy.deepcopy(self.topo);t['members'][1]['advertise_ip']=t['members'][0]['advertise_ip']
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)/'x.json';p.write_text(json.dumps(t))
   with self.assertRaises(ValueError):r.topology_check(p)
 def test_16_duplicate_domain(self):
  t=copy.deepcopy(self.topo);t['members'][1]['fault_domain']=t['members'][0]['fault_domain']
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)/'x.json';p.write_text(json.dumps(t))
   with self.assertRaises(ValueError):r.topology_check(p)
 def test_17_valid_cli(self):
  p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase86-lab.py'),'validate'],capture_output=True,text=True,cwd=ROOT)
  self.assertEqual(p.returncode,0);self.assertIn('OFFLINE_PASS',p.stdout)
 def test_18_rehearse_cli(self):
  p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase86-lab.py'),'rehearse','--ack-disposable'],capture_output=True,text=True,cwd=ROOT)
  self.assertEqual(p.returncode,0);self.assertIn('PASS PHASE86',p.stdout)
 def test_19_ack_cli(self):
  p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase86-lab.py'),'rehearse'],capture_output=True,text=True,cwd=ROOT)
  self.assertNotEqual(p.returncode,0)
 def test_20_live_ack(self):
  p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase86-lab.py'),'tls-probe','--topology',str(EXAMPLE),'--ca','x','--cert','x','--key','x','--output','x'],capture_output=True,text=True,cwd=ROOT)
  self.assertNotEqual(p.returncode,0)
 def test_21_no_fencing_in_runner(self):
  s=(ROOT/'scripts/run-phase86-lab.py').read_text();self.assertNotIn('docker stop',s);self.assertNotIn('etcdctl put',s)
 def test_22_phase85_retained(self):self.assertTrue((ROOT/'milestones/phase85/baseline.py').is_file())
 def test_23_phase84_retained(self):self.assertTrue((ROOT/'milestones/phase84/baseline.py').is_file())
 def test_24_phase82_retained(self):self.assertTrue((ROOT/'milestones/phase82/planning.py').is_file())
 def test_25_no_production(self):self.assertFalse(r.report_stub()['production_ready'])
 def test_26_no_fencing(self):self.assertFalse(r.report_stub()['external_fencing_executed'])
 def test_27_no_promotion(self):self.assertFalse(r.report_stub()['promotion_authorized'])
 def test_28_no_ha(self):self.assertEqual(r.report_stub()['ha'],'NOT_PROVEN')
 def test_29_sanitized_claim(self):
  self.assertNotIn('private_key',str(r.report_stub()))
 def test_30_docs(self):self.assertIn('Manual deployment only',(ROOT/'docs/history/PHASE86_START_HERE.md').read_text())
