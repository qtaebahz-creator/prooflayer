import copy,hashlib,json,pathlib,tempfile,unittest
from unittest.mock import patch
from milestones.phase91 import evidence as E
from milestones.phase90 import integrity as I

class Phase91Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)
        self.base=self.root/'baseline.json';self.follow=self.root/'follow.json';self.source=self.root/'phase90.json'
        self.report={'phase':90,'status':'SCOPED_KV_INTEGRITY_AND_FOLLOWER_RESTART_PASS','scoped_kv_integrity_verified':True,'recovered':True,'disposable_test_key':I.PREFIX+'abc123','test_value_sha256':hashlib.sha256(b'phase90-test-xyz').hexdigest(),'baseline':{n:{'cluster_id':7,'member_id':i+10} for i,n in enumerate(E.NODES)}}
        self.source.write_text(json.dumps(self.report),encoding='utf-8')
        self.states={n:{'cluster_id':7,'member_id':i+10,'leader_id':12,'raft_term':3,'linearizable_read':True} for i,n in enumerate(E.NODES)}
    def mocked(self):
        p1=patch.object(E.L,'verify',return_value={})
        p2=patch.object(E.P,'verify_baseline',return_value=self.states)
        p3=patch.object(E.I,'get_value',return_value='phase90-test-xyz')
        for p in [p1,p2,p3]:p.start();self.addCleanup(p.stop)
    def capture(self):
        self.mocked();return E.record_first(self.root,self.source,self.base)
    def followup(self):return E.record_followup(self.root,self.source,self.base,self.follow)
    def test_01_policy(self):self.assertEqual(E.policy()['production'],'BLOCKED')
    def test_02_no_ha(self):self.assertEqual(E.policy()['ha'],'NOT_PROVEN')
    def test_03_no_fencing(self):self.assertFalse(E.policy()['external_fencing_executed'])
    def test_04_no_independent_attestation(self):self.assertFalse(E.policy()['cryptographic_independent_attestation_proven'])
    def test_05_capture(self):self.assertEqual(E.verify_seal(self.capture())['kind'],'baseline')
    def test_06_no_secret(self):
        self.capture();self.assertNotIn('phase90-test-xyz',self.base.read_text())
    def test_07_three_checks(self):
        self.capture();self.assertEqual(E.load(self.base)['snapshot']['kv_verified_nodes'],list(E.NODES))
    def test_08_capture_no_overwrite(self):
        self.capture()
        with self.assertRaises(ValueError):E.record_first(self.root,self.source,self.base)
    def test_09_followup(self):
        self.capture();self.followup();self.assertEqual(E.offline_verify(self.base,self.follow)['checked'],2)
    def test_10_offline_single(self):
        self.capture();self.assertEqual(E.offline_verify(self.base)['checked'],1)
    def test_11_changed_value_in_evidence(self):
        self.capture();a=E.load(self.base);a['snapshot']['kv_value_sha256']='1'*64
        with self.assertRaisesRegex(ValueError,'evidence_tampered'):E.verify_seal(a)
    def test_12_changed_claim(self):
        self.capture();a=E.load(self.base);a['production']='READY'
        with self.assertRaises(ValueError):E.verify_seal(a)
    def test_13_remove_member(self):
        self.capture();a=E.load(self.base);a['snapshot']['members'].pop('etcd-c');a['seal_sha256']=E.sha({k:v for k,v in a.items() if k!='seal_sha256'})
        with self.assertRaisesRegex(ValueError,'invalid_snapshot'):E.verify_seal(a)
    def test_14_bad_phase90_status(self):
        a=copy.deepcopy(self.report);a['status']='FAILED'
        with self.assertRaises(ValueError):E.validate_phase90(a)
    def test_15_wrong_prefix(self):
        a=copy.deepcopy(self.report);a['disposable_test_key']='/production/secret'
        with self.assertRaises(ValueError):E.validate_phase90(a)
    def test_16_bad_digest(self):
        a=copy.deepcopy(self.report);a['test_value_sha256']='xyz'
        with self.assertRaises(ValueError):E.validate_phase90(a)
    def test_17_missing_baseline(self):
        a=copy.deepcopy(self.report);a.pop('baseline')
        with self.assertRaises(ValueError):E.validate_phase90(a)
    def test_18_cluster_change(self):
        self.mocked();self.states['etcd-b']['cluster_id']=8
        with self.assertRaises(ValueError):E.record_first(self.root,self.source,self.base)
    def test_19_missing_live_key(self):
        self.mocked()
        with patch.object(E.I,'get_value',return_value=None):
            with self.assertRaisesRegex(ValueError,'retained_kv_mismatch'):E.record_first(self.root,self.source,self.base)
    def test_20_wrong_live_value(self):
        self.mocked()
        with patch.object(E.I,'get_value',return_value='wrong'):
            with self.assertRaisesRegex(ValueError,'retained_kv_mismatch'):E.record_first(self.root,self.source,self.base)
    def test_21_changed_source_report(self):
        self.capture();self.report['baseline']['etcd-a']['cluster_id']=9
        self.source.write_text(json.dumps(self.report))
        with self.assertRaises(ValueError):self.followup()
    def test_22_changed_followup_member(self):
        self.capture();self.states['etcd-b']['member_id']=93
        with self.assertRaises(ValueError):self.followup()
    def test_23_followup_no_overwrite(self):
        self.capture();self.followup()
        with self.assertRaises(ValueError):self.followup()
    def test_24_relink_wrong(self):
        self.capture();self.followup();a=E.load(self.follow);a['previous_seal_sha256']='f'*64;a['seal_sha256']=E.sha({k:v for k,v in a.items() if k!='seal_sha256'});self.follow.write_text(json.dumps(a))
        with self.assertRaisesRegex(ValueError,'chain_link_mismatch'):E.offline_verify(self.base,self.follow)
    def test_25_relabel_wrong(self):
        self.capture();self.followup();a=E.load(self.follow);a['baseline_capture_id']='forged';a['seal_sha256']=E.sha({k:v for k,v in a.items() if k!='seal_sha256'});self.follow.write_text(json.dumps(a))
        with self.assertRaisesRegex(ValueError,'chain_link_mismatch'):E.offline_verify(self.base,self.follow)
    def test_26_reversed_time(self):
        self.capture();self.followup();a=E.load(self.follow);a['captured_utc']='2001-01-01';a['seal_sha256']=E.sha({k:v for k,v in a.items() if k!='seal_sha256'});self.follow.write_text(json.dumps(a))
        with self.assertRaisesRegex(ValueError,'invalid_capture_order'):E.offline_verify(self.base,self.follow)
    def test_27_source_report_digest(self):
        self.capture();self.assertEqual(E.load(self.base)['snapshot']['source_phase90_report_sha256'],hashlib.sha256(self.source.read_bytes()).hexdigest())
    def test_28_no_docker_stop(self):
        import inspect
        for obj in (E.record_first,E.record_followup,E.offline_verify):
            src=inspect.getsource(obj)
            self.assertNotIn('compose_argv',src)
            self.assertNotIn('docker stop',src)
    def test_29_source_unreadable(self):
        with self.assertRaises(ValueError):E.load(self.root/'missing')
    def test_30_bad_json(self):
        self.source.write_text('[')
        with self.assertRaisesRegex(ValueError,'invalid_json'):E.load(self.source)
    def test_31_rehearse(self):
        from scripts.run_phase91_wrapper import main
        self.assertEqual(main(['rehearse','--ack-disposable']),0)
    def test_32_validate(self):
        from scripts.run_phase91_wrapper import main
        self.assertEqual(main(['validate']),0)
    def test_33_ack(self):
        from scripts.run_phase91_wrapper import main
        self.assertEqual(main(['rehearse']),1)
    def test_34_live_ack(self):
        from scripts.run_phase91_wrapper import main
        self.assertEqual(main(['capture','--lab-dir',str(self.root),'--phase90-report',str(self.source),'--output',str(self.base)]),1)
    def test_35_no_new_key(self):
        import inspect
        self.assertNotIn('put_test_value',inspect.getsource(E.live_snapshot))
    def test_36_failure_no_evidence(self):
        self.mocked();self.states['etcd-a']['leader_id']=77
        with self.assertRaises(ValueError):E.record_first(self.root,self.source,self.base)
        self.assertFalse(self.base.exists())

if __name__=='__main__':unittest.main()
