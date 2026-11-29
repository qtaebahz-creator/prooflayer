import datetime as dt
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from milestones.phase54.quorum import SimulatedQuorum, validate_acks, canonical

ID='a'*64
P=Path(__file__).resolve().parents[1]/'scripts/run-phase54-quorum.py'
spec=importlib.util.spec_from_file_location('p54runner',P)
runner=importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

def state(running=False,ident=ID, name='primary', policy='no', restarting=False):
    return {'Id':ident,'Name':'/'+name,'State':{'Running':running,'Restarting':restarting},'HostConfig':{'RestartPolicy':{'Name':policy}}}

class Phase54Tests(unittest.TestCase):
    def setUp(self):self.q=SimulatedQuorum('primary','standby',ID)
    def test_majority_two(self):
        g=self.q.authorize(state(),available=('voter-a','voter-b'));self.q.verify_and_consume(g,state())
    def test_majority_three(self):
        g=self.q.authorize(state());self.q.verify_and_consume(g,state())
    def test_single_refused(self):
        with self.assertRaises(RuntimeError):self.q.authorize(state(),available=('voter-a',))
    def test_zero_refused(self):
        with self.assertRaises(RuntimeError):self.q.authorize(state(),available=())
    def test_duplicate_votes_refused(self):
        with self.assertRaises(RuntimeError):self.q.authorize(state(),available=('voter-a','voter-a'))
    def test_unknown_voter_refused(self):
        with self.assertRaises(RuntimeError):self.q.authorize(state(),available=('voter-a','unknown'))
    def test_live_primary_refused(self):
        with self.assertRaises(RuntimeError):self.q.authorize(state(running=True))
    def test_network_partition_not_fencing(self):
        with self.assertRaises(RuntimeError):self.q.authorize(state(running=True),available=('voter-a','voter-b'))
    def test_restart_policy_refused(self):
        with self.assertRaises(RuntimeError):self.q.authorize(state(policy='always'))
    def test_primary_identity_refused(self):
        with self.assertRaises(RuntimeError):self.q.authorize(state(ident='b'*64))
    def test_no_repeat_authorization(self):
        self.q.authorize(state())
        with self.assertRaises(RuntimeError):self.q.authorize(state())
    def test_no_replay(self):
        g=self.q.authorize(state());self.q.verify_and_consume(g,state())
        with self.assertRaises(RuntimeError):self.q.verify_and_consume(g,state())
    def test_tamper_body(self):
        g=self.q.authorize(state());g['body']['candidate']='attacker'
        with self.assertRaises(RuntimeError):self.q.verify_and_consume(g,state())
    def test_tamper_signature(self):
        g=self.q.authorize(state());g['votes']['voter-a']='00'*64
        with self.assertRaises(RuntimeError):self.q.verify_and_consume(g,state())
    def test_one_vote_after_issue_fails(self):
        g=self.q.authorize(state());del g['votes']['voter-b'];del g['votes']['voter-c']
        with self.assertRaises(RuntimeError):self.q.verify_and_consume(g,state())
    def test_changed_primary_after_signing(self):
        g=self.q.authorize(state())
        with self.assertRaises(RuntimeError):self.q.verify_and_consume(g,state(running=True))
    def test_changed_container_after_signing(self):
        g=self.q.authorize(state())
        with self.assertRaises(RuntimeError):self.q.verify_and_consume(g,state(ident='b'*64))
    def test_expiry(self):
        start=dt.datetime(2026,11,11,tzinfo=dt.timezone.utc)
        g=self.q.authorize(state(),now=start)
        with self.assertRaises(RuntimeError):self.q.verify_and_consume(g,state(),now=start+dt.timedelta(seconds=31))
    def test_naive_clock_refused(self):
        with self.assertRaises(ValueError):self.q.authorize(state(),now=dt.datetime(2026,11,11))
    def test_different_quorum_refused(self):
        g=self.q.authorize(state())
        with self.assertRaises(RuntimeError):SimulatedQuorum('primary','standby',ID).verify_and_consume(g,state())
    def test_invalid_id(self):
        with self.assertRaises(ValueError):SimulatedQuorum('primary','standby','bad')
    def test_equal_names(self):
        with self.assertRaises(ValueError):SimulatedQuorum('primary','primary',ID)
    def test_canonical(self):self.assertEqual(canonical({'b':2,'a':1}),canonical({'a':1,'b':2}))
    def test_required_ack(self):validate_acks(True,True,True,True,True)
    def test_refuse_missing_ack(self):
        for i in range(5):
            flags=[True]*5;flags[i]=False
            with self.assertRaises(ValueError):validate_acks(*flags)
    def test_runner_no_docker_without_ack(self):
        with tempfile.TemporaryDirectory() as t:
            with patch.object(runner,'docker',side_effect=AssertionError('must not use docker')):
                with patch.object(runner,'REPORT',Path(t)/'result.json'):
                    self.assertEqual(runner.main(['rehearse']),2)
                    obj=json.loads((Path(t)/'result.json').read_text())
                    self.assertEqual(obj['production'],'BLOCKED')
    def test_no_ha_claim(self):
        self.assertIn('PHASE54_HA: NOT_PROVEN',P.read_text())
        self.assertIn('PRODUCTION: BLOCKED',P.read_text())
        self.assertIn('--internal',P.read_text())
    def test_no_unconditional_promote(self):
        code=P.read_text()
        self.assertLess(code.index('witness.verify_and_consume'),code.index("pg_promote(true,30)"))
    def test_one_voter_fail_closed_before_vote(self):
        with self.assertRaises(RuntimeError):self.q.authorize(state(),available=('voter-c',))
        g=self.q.authorize(state(),available=('voter-b','voter-c'))
        self.q.verify_and_consume(g,state())
