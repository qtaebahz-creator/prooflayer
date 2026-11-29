"""Phase73 offline security tests; real etcd requires opt-in Docker rehearsal."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase73 import recovery as r
from milestones.phase71.consensus_registry import ConsensusReplayRegistry, PREFIX, b64, _key
from milestones.phase72.security import SecureUnavailable

def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    obj=importlib.util.module_from_spec(spec);spec.loader.exec_module(obj);return obj
runner=module('phase73_runner',ROOT/'scripts'/'run-phase73-recovery.py')

class FakeTransport:
    def __init__(self):self.store={};self.blocked=False;self.calls=[]
    def call(self,path,body):
        self.calls.append(path)
        if self.blocked:raise SecureUnavailable('secure_connection_unavailable')
        if path=='/v3/kv/range':
            k=body['key'];return {'kvs':[{'value':self.store[k]}]} if k in self.store else {}
        if path=='/v3/kv/txn':
            comparisons=body['compare']
            if all(c['key'] not in self.store for c in comparisons):
                for op in body['success']:
                    item=op['request_put'];self.store[item['key']]=item['value']
                return {'succeeded':True,'header':{'revision':'1'}}
            return {'header':{'revision':'2'}}
        raise AssertionError('forbidden_path')

class Phase73Tests(unittest.TestCase):
    def setUp(self):self.e,self.expected,self.trust=r.scenario('ABC123')
    def test_consistent_evidence_cross_process(self):
        self.assertEqual(r.scenario('ABC123')[0],self.e)
    def test_independent_runs_isolated(self):
        self.assertNotEqual(r.scenario('ABC123')[0],r.scenario('XYZ456')[0])
    def test_invalid_run_empty(self):
        with self.assertRaises(ValueError):r.scenario('')
    def test_invalid_run_punctuation(self):
        with self.assertRaises(ValueError):r.scenario('../../evil')
    def test_invalid_run_unicode(self):
        with self.assertRaises(ValueError):r.scenario('أ')
    def test_invalid_run_long(self):
        with self.assertRaises(ValueError):r.scenario('A'*33)
    def test_first_consumption(self):
        t=FakeTransport();self.assertEqual(ConsensusReplayRegistry(t).consume(self.e,self.expected,self.trust,1000),
             'VERIFIED_AND_CONSUMED_ETCD_LAB_ONLY')
    def test_independent_recovery_read_only(self):
        t=FakeTransport();rg=ConsensusReplayRegistry(t)
        rg.consume(self.e,self.expected,self.trust,1000)
        independent=ConsensusReplayRegistry(t)
        n=len(t.calls)
        self.assertEqual(independent.reconcile(self.e),'CONSUMED_OBSERVED_NO_AUTHORIZATION')
        self.assertEqual(t.calls[n:],['/v3/kv/range','/v3/kv/range'])
    def test_independent_replay_rejected(self):
        t=FakeTransport();rg=ConsensusReplayRegistry(t)
        rg.consume(self.e,self.expected,self.trust,1000)
        self.assertEqual(ConsensusReplayRegistry(t).consume(self.e,self.expected,self.trust,1000),'BLOCK_REPLAY')
    def test_pre_authenticated_quorum_loss_reads_writes_attempted(self):
        t=FakeTransport();t.blocked=True
        result=r.during_with_token(t,'ABC123')
        self.assertTrue(result['kv_read_attempted'])
        self.assertTrue(result['kv_write_attempted'])
        self.assertEqual(t.calls.count('/v3/kv/range'),1)  # first range fails
        self.assertEqual(t.calls.count('/v3/kv/txn'),1)
    def test_no_quorum_never_accepts(self):
        t=FakeTransport();t.blocked=True
        self.assertEqual(r.during_with_token(t,'ABC123')['missing_quorum_write'],'BLOCK_UNAVAILABLE_OR_UNKNOWN')
    def test_available_quorum_must_fail_during(self):
        with self.assertRaises(AssertionError):r.during_with_token(FakeTransport(),'ABC123')
    def test_token_invalid_missing(self):
        with self.assertRaises(ValueError):r.from_existing_token(Path('/missing'),'')
    def test_token_endpoint_restricted(self):
        with self.assertRaises(ValueError):r.from_existing_token(Path('/missing'),'yes','https://example.com')
    def test_token_saved_permissions(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'token.json';r.save_preauth_token('SECRET','RUN123',f)
            if os.name=='nt':
                with self.assertRaisesRegex(ValueError,'windows_token_acl_not_verified'):
                    r.load_preauth_token('RUN123',f)
            else:
                self.assertEqual(r.load_preauth_token('RUN123',f),'SECRET')
                self.assertEqual(f.stat().st_mode & 0o077,0)
    def test_token_wrong_run_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'token.json';r.save_preauth_token('SECRET','RUN123',f)
            with self.assertRaises(ValueError):r.load_preauth_token('DIFFERENT',f)
    def test_token_duplicate_refused(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'token.json';r.save_preauth_token('SECRET','RUN123',f)
            with self.assertRaises(FileExistsError):r.save_preauth_token('SECRET','RUN123',f)
    def test_token_world_readable_rejected(self):
        if os.name=='nt':self.skipTest('POSIX filesystem mode test')
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'token.json';r.save_preauth_token('SECRET','RUN123',f)
            f.chmod(0o644)
            with self.assertRaises(ValueError):r.load_preauth_token('RUN123',f)
    def test_token_symlink_refused(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/'token.json';link=Path(d)/'link'
            r.save_preauth_token('SECRET','RUN123',f)
            try:link.symlink_to(f)
            except (OSError,NotImplementedError):self.skipTest('symlink unavailable')
            with self.assertRaises(ValueError):r.load_preauth_token('RUN123',link)
    def test_no_production(self):
        result=r.decision()
        self.assertEqual(result['production'],'BLOCKED')
        self.assertFalse(result['production_ready'])
        self.assertFalse(result['real_promotion_authorized'])
    def test_no_real_packet_loss_claim(self):
        self.assertFalse(r.decision()['real_network_response_packet_loss_executed'])
    def test_compose_internal_no_ports(self):
        content=(ROOT/'milestones/phase73/compose.yml').read_text()
        self.assertNotIn('\n    ports:',content)
        self.assertIn('internal: true',content)
        self.assertIn('no-new-privileges:true',content)
    def test_session_tmpfs(self):
        content=(ROOT/'milestones/phase73/compose.yml').read_text()
        self.assertIn('  session:',content)
        self.assertIn('tmpfs: ["/tmp"]',content)
        self.assertIn('read_only: true',content)
    def test_mtls_is_required(self):
        content=(ROOT/'milestones/phase73/compose.yml').read_text()
        from milestones.phase72.security import check_compose_policy
        self.assertEqual(check_compose_policy(content),'COMPOSE_TLS_POLICY_PASS_NOT_RUNTIME_PROOF')
    def test_runner_missing_acknowledgements(self):
        with tempfile.TemporaryDirectory() as td:
            # Must refuse dangerous Docker command without consent.
            with patch.object(runner,'REPORT',Path(td)/'decision.json'):
                self.assertEqual(runner.main(['rehearse']),1)
    def test_runner_offline_no_external_programs(self):
        with tempfile.TemporaryDirectory() as td:
            with patch.object(runner,'REPORT',Path(td)/'decision.json'),patch.object(runner,'run',side_effect=AssertionError('external call')):
                self.assertEqual(runner.main(['validate']),0)
                report=json.loads((Path(td)/'decision.json').read_text())
                self.assertEqual(report['status'],'OFFLINE_PASS_RUNTIME_NOT_EXECUTED')
    def test_runner_utf8(self):
        self.assertIn("encoding='utf-8'",(ROOT/'scripts/run-phase73-recovery.py').read_text())
    def test_cleanup_is_scoped(self):
        source=(ROOT/'scripts/run-phase73-recovery.py').read_text()
        self.assertIn("'down','--volumes','--remove-orphans'",source)
        self.assertIn("'prooflayer-p73-'",source)
    def test_old_phase72_preserved(self):
        self.assertTrue((ROOT/'milestones/phase72/security.py').exists())
        self.assertTrue((ROOT/'scripts/run-phase72-security.py').exists())
    def test_no_fencing_or_promote_in_compose(self):
        content=(ROOT/'milestones/phase73/compose.yml').read_text().lower()
        self.assertNotIn('patroni:',content)
        self.assertNotIn('fence-executor',content)
    def test_service_does_not_leak_token_env(self):
        content=(ROOT/'milestones/phase73/compose.yml').read_text()
        self.assertNotIn('PREAUTH_TOKEN',content)
        self.assertNotIn('PHASE73_TOKEN',content)
    def test_session_during_does_not_reauthenticate(self):
        content=(ROOT/'scripts/phase73-session-probe.py').read_text()
        self.assertIn('from_existing_token(certs,token',content)
    def test_fake_quorum_recovery(self):
        t=FakeTransport();reg=ConsensusReplayRegistry(t)
        self.assertEqual(reg.consume(self.e,self.expected,self.trust,1000),'VERIFIED_AND_CONSUMED_ETCD_LAB_ONLY')
        t.blocked=True
        r.during_with_token(t,'ABC123')
        t.blocked=False
        self.assertEqual(ConsensusReplayRegistry(t).reconcile(self.e),'CONSUMED_OBSERVED_NO_AUTHORIZATION')

if __name__=='__main__':unittest.main()
