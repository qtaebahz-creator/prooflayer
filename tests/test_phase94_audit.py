import json,hashlib,pathlib,subprocess,sys,tempfile,unittest
from unittest.mock import patch
from milestones.phase94 import audit as A
from milestones.phase93 import portability as Q
from milestones.phase92 import restore as P
ROOT=pathlib.Path(__file__).resolve().parents[1]

def fixture(root):
    s=root/'phase92-old';s.mkdir()
    payload=b'ETCD_BACKUP_EXAMPLE'*100
    digest=hashlib.sha256(payload).hexdigest()
    (s/'snapshot.db').write_bytes(payload)
    key='/prooflayer/disposable/phase90/abc'
    vh='f'*64
    snap={'schema':P.SCHEMA,'stage':'snapshot','snapshot_sha256':digest,'snapshot_size':len(payload),
          'source_cluster_id':123,'disposable_key':key,'test_value_sha256':vh,'image':'example'}
    v92={'schema':P.SCHEMA,'stage':'restored_key_verified','status':'PASS','snapshot_sha256':digest,
         'source_cluster_id':123,'restored_cluster_id':456,'restored_container':'phase92-old-container',
         'disposable_key':key,'test_value_sha256':vh}
    rst={'schema':P.SCHEMA,'stage':'restored_started','source_snapshot_sha256':digest}
    for n,obj in [('snapshot-evidence.json',snap),('verification-evidence.json',v92),('restore-evidence.json',rst)]:
        (s/n).write_text(json.dumps(obj),encoding='utf8')
    d=root/'phase93-new';Q.transfer(s,d)
    v93={'schema':P.SCHEMA,'stage':'restored_key_verified','status':'PASS',
         'snapshot_sha256':digest,'source_cluster_id':123,'restored_cluster_id':789,
         'restored_container':'phase93-new-container','disposable_key':key,'test_value_sha256':vh}
    (d/'verification-evidence.json').write_text(json.dumps(v93),encoding='utf8')
    summary={'schema':Q.SCHEMA,'stage':'second_restore_verified','status':'PASS','snapshot_sha256':digest,
             'source_cluster_id':123,'new_restored_cluster_id':789,'new_restored_container':'phase93-new-container',
             'test_value_sha256':vh,'verification_evidence_sha256':P.digest(d/'verification-evidence.json'),
             'phase92_workspace_modified_by_phase93':False,'source_cluster_modified_by_phase93':False}
    (d/'phase93-verification-evidence.json').write_text(json.dumps(summary),encoding='utf8')
    (d/'restore-evidence.json').write_text(json.dumps(rst),encoding='utf8')
    return s,d

class Phase94Tests(unittest.TestCase):
    def test_01_policy_blocked(self):self.assertEqual(A.policy()['production'],'BLOCKED')
    def test_02_no_offhost(self):self.assertEqual(A.policy()['off_host'],'NOT_PROVEN')
    def test_03_no_rto(self):self.assertEqual(A.policy()['rto'],'NOT_PROVEN')
    def test_04_no_rpo(self):self.assertEqual(A.policy()['rpo'],'NOT_PROVEN')
    def test_05_no_fencing(self):self.assertFalse(A.policy()['external_fencing_executed'])
    def test_06_no_mutation(self):self.assertFalse(A.policy()['source_cluster_modified_by_phase94'])
    def test_07_retention_non_destructive(self):self.assertFalse(A.RETENTION['automatic_delete'])
    def test_08_retention_proposal_only(self):self.assertEqual(A.RETENTION['status'],'PROPOSAL_ONLY')
    def test_09_dry_no_docker(self):self.assertTrue(A.rehearse()['no_docker_calls'])
    def test_10_all_gates_explicit(self):self.assertEqual(len(A.GATE_DESCRIPTIONS),10)
    def test_11_audit_pass(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t));r=A.make_report(s,d)
            self.assertEqual(r['status'],'AUDIT_PASS_DR_NOT_READY')
            self.assertEqual(r['recovery_evidence']['phase93_restored_cluster_id'],789)
    def test_12_gates_do_not_overclaim(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t));r=A.make_report(s,d)
            self.assertEqual(r['gates']['independent_off_host_copy']['status'],'NOT_PROVEN')
    def test_13_snapshot_inventory(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t));r=A.make_report(s,d)
            self.assertEqual(len(r['inventory']),2)
            self.assertEqual(r['inventory'][0]['sha256'],r['inventory'][1]['sha256'])
    def test_14_no_value_exposed(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t));r=A.make_report(s,d)
            self.assertNotIn('/prooflayer/disposable/phase90/abc',json.dumps(r))
    def test_15_write_new(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d=fixture(p);r=A.write_report(s,d,p/'audit.json')
            self.assertEqual(A.verify_report(p/'audit.json')['report_sha256'],r['report_sha256'])
    def test_16_no_report_overwrite(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d=fixture(p);A.write_report(s,d,p/'audit.json')
            with self.assertRaises(ValueError):A.write_report(s,d,p/'audit.json')
    def test_17_refuse_audit_in_source(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t))
            with self.assertRaises(ValueError):A.write_report(s,d,s/'audit.json')
    def test_18_refuse_audit_in_dest(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t))
            with self.assertRaises(ValueError):A.write_report(s,d,d/'audit.json')
    def test_19_report_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d=fixture(p);f=p/'audit.json';A.write_report(s,d,f)
            j=P.load(f);j['production']='READY';f.write_text(json.dumps(j))
            with self.assertRaises(ValueError):A.verify_report(f)
    def test_20_reaudit_pass(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d=fixture(p);f=p/'audit.json';A.write_report(s,d,f)
            self.assertEqual(A.verify_report(f,s,d)['status'],'AUDIT_PASS_DR_NOT_READY')
    def test_21_reaudit_detect_tampered_snapshot(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d=fixture(p);f=p/'audit.json';A.write_report(s,d,f)
            (d/'snapshot.db').write_bytes(b'changed')
            with self.assertRaises(ValueError):A.verify_report(f,s,d)
    def test_22_wrong_phase93_verdict(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t));f=d/'phase93-verification-evidence.json';j=P.load(f);j['status']='FAIL';f.write_text(json.dumps(j))
            with self.assertRaises(ValueError):A.make_report(s,d)
    def test_23_wrong_value_hash(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t));f=d/'phase93-verification-evidence.json';j=P.load(f);j['test_value_sha256']='a'*64;f.write_text(json.dumps(j))
            with self.assertRaises(ValueError):A.make_report(s,d)
    def test_24_bad_live_verification_evidence(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t));(d/'verification-evidence.json').write_text('{}')
            with self.assertRaises(ValueError):A.make_report(s,d)
    def test_25_wrong_source(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t));f=d/'phase93-verification-evidence.json';j=P.load(f);j['source_cluster_id']=555;f.write_text(json.dumps(j))
            with self.assertRaises(ValueError):A.make_report(s,d)
    def test_26_same_workspace(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t))
            with self.assertRaises(ValueError):A.make_report(s,s)
    def test_27_source_snapshot_modified(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t));(s/'snapshot.db').write_bytes(b'x')
            with self.assertRaises(ValueError):A.make_report(s,d)
    def test_28_transfer_modified(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t));(d/'transfer-evidence.json').write_text('{}')
            with self.assertRaises(ValueError):A.make_report(s,d)
    def test_29_refuse_symlink(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d=fixture(p);(d/'snapshot.db').unlink();
            try:
                (d/'snapshot.db').symlink_to(s/'snapshot.db')
            except OSError as exc:
                # Windows may not grant SeCreateSymbolicLinkPrivilege and
                # Developer Mode may be disabled; this isn't an audit failure.
                if getattr(exc, 'winerror', None)==1314:
                    self.skipTest('Windows symlink privilege unavailable (WinError 1314)')
                raise
            with self.assertRaises(ValueError):A.make_report(s,d)
    def test_30_never_change_data(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d=fixture(p);before=P.digest(s/'snapshot.db');A.write_report(s,d,p/'out.json')
            self.assertEqual(before,P.digest(s/'snapshot.db'))
    def test_31_cli_validate(self):
        r=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase94-audit.py'),'validate'],capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
    def test_32_cli_rehearse(self):
        r=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase94-audit.py'),'rehearse','--ack-disposable'],capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
    def test_33_cli_rehearse_ack(self):
        r=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase94-audit.py'),'rehearse'],capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)
    def test_34_cli_audit_ack(self):
        r=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase94-audit.py'),'audit','--phase92-workspace','a','--phase93-workspace','b','--output','c'],capture_output=True,text=True)
        self.assertNotEqual(r.returncode,0)
    def test_35_cli_audit_success(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d=fixture(p);f=p/'audit.json'
            r=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase94-audit.py'),'audit','--phase92-workspace',str(s),'--phase93-workspace',str(d),'--output',str(f),'--ack-sensitive-snapshots'],capture_output=True,text=True)
            self.assertEqual(r.returncode,0,r.stderr)
    def test_36_cli_verify_success(self):
        with tempfile.TemporaryDirectory() as t:
            p=pathlib.Path(t);s,d=fixture(p);f=p/'audit.json';A.write_report(s,d,f)
            r=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase94-audit.py'),'verify-offline','--report',str(f),'--phase92-workspace',str(s),'--phase93-workspace',str(d)],capture_output=True,text=True)
            self.assertEqual(r.returncode,0,r.stderr)
    def test_37_no_docker_or_delete(self):
        import inspect
        source=inspect.getsource(A)
        self.assertNotIn('subprocess.',source)
        self.assertNotIn('unlink(',source)
        self.assertNotIn('rmtree(',source)
    def test_38_no_automatic_cleanup(self):self.assertFalse(A.RETENTION['automatic_prune'])
    def test_39_gate_count(self):
        with tempfile.TemporaryDirectory() as t:
            s,d=fixture(pathlib.Path(t));r=A.make_report(s,d)
            self.assertEqual(sum(x['status']=='PASS' for x in r['gates'].values()),4)
    def test_40_old_phase_kept(self):
        self.assertTrue((ROOT/'milestones/phase93/portability.py').exists())
        self.assertTrue((ROOT/'milestones/phase92/restore.py').exists())

if __name__=='__main__':unittest.main()
