import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from milestones.phase55.dcs import *

class Phase55Tests(unittest.TestCase):
    def test_gate(self):
        validate_acks(True,True,True,True)
        for x in range(4):
            flags=[True]*4; flags[x]=False
            with self.assertRaises(ValueError):validate_acks(*flags)
    def test_image_fixed(self):self.assertEqual(ETCD_IMAGE,'prooflayer-etcd:patched-v2')
    def test_lease(self):
        self.assertEqual(validate_lease_id('ab123'),'ab123')
        for value in ('','0xabc','GG','a'*17,'ab\n'):
            with self.assertRaises(ValueError):validate_lease_id(value)
    def test_txn_cas(self):
        result=transaction_input('/prooflayer/p55/0123456789abcdef/primary','primary-a','2a')
        self.assertIn('version("/prooflayer/p55/0123456789abcdef/primary") = "0"',result)
        self.assertIn('put /prooflayer/p55/0123456789abcdef/primary primary-a --lease=2a',result)
        self.assertNotIn('delete',result)
    def test_txn_invalid(self):
        for key in ('/root','/prooflayer/p55/../primary','/prooflayer/p55/aaaaaaaaaaaaaaaa/other'):
            with self.assertRaises(ValueError):transaction_input(key,'primary-a','2a')
        with self.assertRaises(ValueError):transaction_input('/prooflayer/p55/0123456789abcdef/primary','evil; rm -rf','2a')
    def test_txn_result(self):
        self.assertTrue(transaction_succeeded('SUCCESS\nOK'))
        self.assertFalse(transaction_succeeded('FAILURE'))
        for v in ('','OK','could not contact'):
            with self.assertRaises(ValueError):transaction_succeeded(v)
    def test_owner(self):
        validate_owner('primary-a','primary-a')
        for owner in ('','primary-b','primary-a\nprimary-b'):
            with self.assertRaises(RuntimeError):validate_owner(owner,'primary-a')
    def test_resource_namespace(self):
        for suffix in ('net','etcd1','etcd2','etcd3','data1','data2','data3'):
            validate_scoped_name('prooflayer-p55-0123456789abcdef-'+suffix)
        for value in ('prooflayer-other','prooflayer-p55-0123456789abcdef-container','foo'):
            with self.assertRaises(ValueError):validate_scoped_name(value)
    def test_runner_no_implicit_docker(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location('p55runner',Path(__file__).resolve().parents[1]/'scripts/run-phase55-dcs.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        self.assertEqual(module.main(['rehearse']),1)
    def test_no_ha_overclaim(self):
        script=(Path(__file__).resolve().parents[1]/'scripts/run-phase55-dcs.py').read_text()
        self.assertIn("'postgres_automatic_failover':'NOT_IMPLEMENTED'",script)
        self.assertIn("'external_fencing':False",script)
        self.assertIn("'independent_hosts':False",script)
        self.assertIn('PHASE55_HA: NOT_PROVEN',script)
        self.assertIn('version(',transaction_input('/prooflayer/p55/0123456789abcdef/primary','primary-a','2a'))

class Phase55Fix1RegressionTests(unittest.TestCase):
    def test_scratch_entrypoint_not_repeated(self):
        script=(Path(__file__).resolve().parents[1]/'scripts/run-phase55-dcs.py').read_text()
        self.assertIn("'-v',vol+':/var/lib/etcd',ETCD_IMAGE,",script)
        self.assertNotIn("ETCD_IMAGE,'/usr/local/bin/etcd'",script)
        self.assertIn("'--data-dir=/var/lib/etcd'",script)
    def test_security_scan_mandatory_and_local(self):
        script=(Path(__file__).resolve().parents[1]/'scripts/run-phase55-dcs.py').read_text()
        self.assertIn("if not args.scan_image:",script)
        self.assertIn("--scan-image required for Phase55 rehearsal",script)
        self.assertIn("local patched etcd image missing",script)
        self.assertNotIn("docker('pull',ETCD_IMAGE",script)

class Phase55Fix2StdinTests(unittest.TestCase):
    def test_txn_uses_interactive_docker_exec(self):
        import importlib.util
        from unittest.mock import patch
        spec=importlib.util.spec_from_file_location('p55runner_fix2',Path(__file__).resolve().parents[1]/'scripts/run-phase55-dcs.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        with patch.object(module,'docker',return_value=(True,'SUCCESS\nOK')) as run:
            module.ctl('node1','txn',input=b'version(\"x\") = \"0\"\n\n')
            args=run.call_args.args
            self.assertEqual(args[:4],('exec','-i','node1','/usr/local/bin/etcdctl'))
            self.assertEqual(run.call_args.kwargs['input'],b'version(\"x\") = \"0\"\n\n')

    def test_read_only_commands_do_not_attach_stdin(self):
        import importlib.util
        from unittest.mock import patch
        spec=importlib.util.spec_from_file_location('p55runner_fix2b',Path(__file__).resolve().parents[1]/'scripts/run-phase55-dcs.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        with patch.object(module,'docker',return_value=(True,'ok')) as run:
            module.ctl('node1','endpoint','health')
            args=run.call_args.args
            self.assertEqual(args[:3],('exec','node1','/usr/local/bin/etcdctl'))
            self.assertNotIn('-i',args)


class Phase55Fix3TxnTerminatorTests(unittest.TestCase):
    def test_empty_else_section_has_terminating_blank_line(self):
        txn=transaction_input('/prooflayer/p55/0123456789abcdef/primary','primary-a','2a')
        self.assertTrue(txn.endswith('\n\n\n'))
        self.assertEqual(txn.split('\n\n'), [
            'version("/prooflayer/p55/0123456789abcdef/primary") = "0"',
            'put /prooflayer/p55/0123456789abcdef/primary primary-a --lease=2a',
            '\n',
        ])

    def test_all_three_txn_calls_share_complete_payload(self):
        import ast
        runner=(Path(__file__).resolve().parents[1]/'scripts/run-phase55-dcs.py').read_text()
        tree=ast.parse(runner)
        calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call)
               and isinstance(n.func,ast.Name) and n.func.id=='transaction_input']
        self.assertEqual(len(calls),3)
        for call in calls:
            self.assertEqual(len(call.args),3)
