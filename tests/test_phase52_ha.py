import importlib.util
import json
import unittest
from pathlib import Path
from unittest.mock import patch
from milestones.phase52.ha import (
    PINNED_POSTGRES_IMAGE_ID, IMAGE, validate_image_identity,
    validate_acknowledgements, require_fenced_primary, validate_recovery_state,
    validate_promoted_state, observed_rpo,
)

SCRIPT=Path(__file__).resolve().parents[1]/'scripts/run-phase52-ha.py'
spec=importlib.util.spec_from_file_location('phase52_script',SCRIPT)
p52=importlib.util.module_from_spec(spec)
spec.loader.exec_module(p52)

class TestPhase52Guards(unittest.TestCase):
    def test_pinned_image(self):validate_image_identity(PINNED_POSTGRES_IMAGE_ID)
    def test_malformed_image(self):
        for s in ('','sha256:x','sha256:'+('a'*63),'sha256:'+('A'*64)):
            with self.subTest(s=s),self.assertRaises(ValueError):validate_image_identity(s)
    def test_different_image(self):
        with self.assertRaises(ValueError):validate_image_identity('sha256:'+'0'*64)
    def test_acks_all(self):validate_acknowledgements(True,True,True)
    def test_acks_each_fail(self):
        for v in ((False,True,True),(True,False,True),(True,True,False),(False,False,False)):
            with self.subTest(v=v),self.assertRaises(ValueError):validate_acknowledgements(*v)
    def test_valid_fencing(self):require_fenced_primary(self.state(), 'demo')
    @staticmethod
    def state(**updates):
        o={'Name':'/demo','State':{'Running':False,'Restarting':False},'HostConfig':{'RestartPolicy':{'Name':'no'}}}
        o.update(updates)
        return o
    def test_name_mismatch(self):
        with self.assertRaises(RuntimeError):require_fenced_primary(self.state(Name='/other'),'demo')
    def test_running_refused(self):
        with self.assertRaises(RuntimeError):require_fenced_primary(self.state(State={'Running':True}),'demo')
    def test_restarting_refused(self):
        with self.assertRaises(RuntimeError):require_fenced_primary(self.state(State={'Running':False,'Restarting':True}),'demo')
    def test_unknown_state_refused(self):
        for val in (None,{},'stopped'):
            with self.subTest(val=val),self.assertRaises(RuntimeError):require_fenced_primary(self.state(State=val),'demo')
    def test_restart_policy_always_refused(self):
        for name in ('always','unless-stopped','on-failure'):
            with self.subTest(name=name),self.assertRaises(RuntimeError):
                require_fenced_primary(self.state(HostConfig={'RestartPolicy':{'Name':name}}),'demo')
    def test_primary_standby_valid(self):validate_recovery_state('f','t')
    def test_primary_standby_invalid(self):
        for a,b in (('t','f'),('f','f'),('t','t'),('','t'),('f','')):
            with self.subTest(v=(a,b)),self.assertRaises(RuntimeError):validate_recovery_state(a,b)
    def test_promoted_valid(self):validate_promoted_state('f')
    def test_promoted_invalid(self):
        for s in ('t','','unknown'):
            with self.subTest(s=s),self.assertRaises(RuntimeError):validate_promoted_state(s)
    def test_marker_consistency(self):self.assertEqual('no_loss_for_preverified_marker_only',observed_rpo('a','a'))
    def test_marker_missing(self):
        with self.assertRaises(RuntimeError):observed_rpo('a','')
    def test_marker_mismatch(self):
        with self.assertRaises(RuntimeError):observed_rpo('a','b')
    def test_single_host_no_production(self):
        text=(SCRIPT.parent.parent/'milestones/phase52/README.md').read_text()
        self.assertIn('PRODUCTION: BLOCKED',text)
        self.assertIn('single Docker host',text)
    def test_no_real_db_reference(self):
        text=SCRIPT.read_text()
        self.assertIn('phase52_demo',text)
        self.assertIn('--internal',text)
        self.assertIn("'--network','none'",text)
    def test_report_no_previous_files_needed(self):
        text=SCRIPT.read_text()
        self.assertNotIn('milestones/phase49/local-reports',text)
        self.assertNotIn('milestones/phase51/local-reports',text)
    def test_fail_without_acks_no_docker(self):
        with patch.object(p52,'docker',side_effect=AssertionError('must not call docker')):
            with patch.object(p52,'REPORT',Path('/tmp/phase52_test_noack.json')):
                rc=p52.main(['rehearse'])
        self.assertEqual(2,rc)
        report=json.loads(Path('/tmp/phase52_test_noack.json').read_text())
        self.assertEqual('BLOCKED',report['manual_failover'])
        self.assertEqual('BLOCKED',report['production'])
        Path('/tmp/phase52_test_noack.json').unlink(missing_ok=True)
    def test_reject_bad_rto_early(self):
        with patch.object(p52,'docker',side_effect=AssertionError('must not call docker')):
            with patch.object(p52,'REPORT',Path('/tmp/phase52_test_rto.json')):
                rc=p52.main(['rehearse','--ack-disposable','--ack-local-scan','--ack-fence-primary','--rto-budget-seconds','-1'])
        self.assertEqual(2,rc)
        Path('/tmp/phase52_test_rto.json').unlink(missing_ok=True)

if __name__=='__main__':unittest.main()
