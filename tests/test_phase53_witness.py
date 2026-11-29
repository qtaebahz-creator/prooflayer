import datetime as dt
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from milestones.phase53.guard import LocalWitnessEmulator, validate_acks, assert_no_second_primary, canonical

P=Path(__file__).resolve().parents[1]/'scripts/run-phase53-witness.py'
spec=importlib.util.spec_from_file_location('p53runner',P)
p53=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p53)
ID='a'*64

def state(running=False,id=ID,name='one',policy='no'):
    return {'Id':id,'Name':'/'+name,'State':{'Running':running,'Restarting':False},
            'HostConfig':{'RestartPolicy':{'Name':policy}}}

class WitnessTests(unittest.TestCase):
    def setUp(self):self.w=LocalWitnessEmulator('one','two',ID)
    def test_good_grant(self):
        grant=self.w.request(state(), 'two'); self.w.consume(grant,'two',state())
    def test_live_primary_no_grant(self):
        with self.assertRaises(RuntimeError):self.w.request(state(True),'two')
    def test_partition_is_not_fence(self):
        with self.assertRaises(RuntimeError):self.w.request(state(True),'two')
    def test_unknown_candidate(self):
        with self.assertRaises(RuntimeError):self.w.request(state(),'unknown')
    def test_mismatched_primary_id(self):
        with self.assertRaises(RuntimeError):self.w.request(state(id='b'*64),'two')
    def test_bad_primary_name(self):
        with self.assertRaises(RuntimeError):self.w.request(state(name='other'),'two')
    def test_restart_policy(self):
        with self.assertRaises(RuntimeError):self.w.request(state(policy='always'),'two')
    def test_double_grant_refused(self):
        self.w.request(state(),'two')
        with self.assertRaises(RuntimeError):self.w.request(state(),'two')
    def test_replay_refused(self):
        g=self.w.request(state(),'two');self.w.consume(g,'two',state())
        with self.assertRaises(RuntimeError):self.w.consume(g,'two',state())
    def test_tamper_refused(self):
        g=self.w.request(state(),'two');g['body']['nonce']='f'*32
        with self.assertRaises(RuntimeError):self.w.consume(g,'two',state())
    def test_bad_signature(self):
        g=self.w.request(state(),'two');g['signature']='00'*64
        with self.assertRaises(RuntimeError):self.w.consume(g,'two',state())
    def test_missing_signature(self):
        g=self.w.request(state(),'two');del g['signature']
        with self.assertRaises(RuntimeError):self.w.consume(g,'two',state())
    def test_changed_candidate(self):
        g=self.w.request(state(),'two')
        with self.assertRaises(RuntimeError):self.w.consume(g,'other',state())
    def test_grant_expiry(self):
        now=dt.datetime(2026,11,11,tzinfo=dt.timezone.utc)
        g=self.w.request(state(),'two',now=now)
        with self.assertRaises(RuntimeError):self.w.consume(g,'two',state(),now=now+dt.timedelta(seconds=61))
    def test_grant_same_epoch(self):
        g=self.w.request(state(),'two');g['body']['epoch']+=1
        with self.assertRaises(RuntimeError):self.w.consume(g,'two',state())
    def test_verification_checks_live_state_again(self):
        g=self.w.request(state(),'two')
        with self.assertRaises(RuntimeError):self.w.consume(g,'two',state(True))
    def test_verification_checks_id_again(self):
        g=self.w.request(state(),'two')
        with self.assertRaises(RuntimeError):self.w.consume(g,'two',state(id='b'*64))
    def test_other_witness_cannot_validate(self):
        g=self.w.request(state(),'two'); other=LocalWitnessEmulator('one','two',ID)
        with self.assertRaises(RuntimeError):other.consume(g,'two',state())
    def test_empty_id_refused(self):
        with self.assertRaises(ValueError):LocalWitnessEmulator('one','two','')
    def test_equal_names_refused(self):
        with self.assertRaises(ValueError):LocalWitnessEmulator('one','one',ID)
    def test_acks_true(self):validate_acks(True,True,True,True)
    def test_acks_refuse_missing(self):
        for idx in range(4):
            x=[True]*4;x[idx]=False
            with self.subTest(idx=idx),self.assertRaises(ValueError):validate_acks(*x)
    def test_fenced_and_promoted(self):assert_no_second_primary(state(),'f')
    def test_live_refused_after_promotion(self):
        with self.assertRaises(RuntimeError):assert_no_second_primary(state(True),'f')
    def test_standby_not_promoted(self):
        with self.assertRaises(RuntimeError):assert_no_second_primary(state(),'t')
    def test_canonical_keys(self):self.assertEqual(canonical({'b':2,'a':1}),canonical({'a':1,'b':2}))
    def test_no_production_claim(self):
        text=P.read_text(); self.assertIn('PHASE53_HA: NOT_PROVEN',text)
        self.assertIn('PRODUCTION: BLOCKED',text)
        self.assertIn('--internal',text)
    def test_no_old_image(self):self.assertIn('prooflayer-phase32-postgres:patched',P.read_text() + __import__('milestones.phase52.ha').phase52.ha.IMAGE)
    def test_no_ack_no_docker(self):
        with tempfile.TemporaryDirectory() as t:
            with patch.object(p53,'docker',side_effect=AssertionError('should not access docker')):
                with patch.object(p53,'REPORT',Path(t)/'decision.json'):
                    rc=p53.main(['rehearse'])
                    obj=json.loads((Path(t)/'decision.json').read_text())
        self.assertEqual(rc,2);self.assertEqual(obj['production'],'BLOCKED')
    def test_invalid_budget_no_docker(self):
        with tempfile.TemporaryDirectory() as t:
            with patch.object(p53,'docker',side_effect=AssertionError('should not access docker')):
                with patch.object(p53,'REPORT',Path(t)/'decision.json'):
                    rc=p53.main(['rehearse','--ack-disposable','--ack-local-scan','--ack-fence-primary','--ack-network-partition','--rto-budget-seconds','0'])
        self.assertEqual(rc,2)

if __name__=='__main__':unittest.main()
