"""Static and deterministic phase56 controls; live Docker test is separate."""
import importlib.util
import pathlib
import unittest
from milestones.phase56.lab import validate_acks, project_name, validate_roles, ensure_tenant_rows, ETCD_EXPECTED_IMAGE_ID
ROOT=pathlib.Path(__file__).resolve().parents[1]

class Phase56Tests(unittest.TestCase):
    def test_acknowledgements_fail_closed(self):
        with self.assertRaises(ValueError):validate_acks(True,True,True,False)
        validate_acks(True,True,True,True)
    def test_etcd_pin_from_phase55_success(self):
        self.assertTrue(ETCD_EXPECTED_IMAGE_ID.startswith('sha256:cc114d435d1909a5'))
        self.assertIn('image_id!=ETCD_EXPECTED_IMAGE_ID', (ROOT/'scripts/run-phase56-patroni.py').read_text())
    def test_scoped_project(self):
        self.assertEqual(project_name('0123456789abcdef'),'prooflayer-p56-0123456789abcdef')
        with self.assertRaises(ValueError):project_name('../prod')
    def test_exactly_one_primary(self):
        self.assertEqual(validate_roles({'pg1':'leader','pg2':'replica'}),('pg1','pg2'))
        with self.assertRaises(RuntimeError):validate_roles({'pg1':'leader','pg2':'leader'})
    def test_tenant_isolation(self):
        ensure_tenant_rows('contract-a','A')
        with self.assertRaises(RuntimeError):ensure_tenant_rows('contract-a,contract-b','A')
    def test_no_host_ports_and_lab_only_volumes(self):
        content=(ROOT/'milestones/phase56/compose.yml').read_text()
        self.assertNotIn('\n    ports:',content)
        self.assertIn('internal: true',content)
        self.assertIn('prooflayer-etcd:patched-v2',content)
        self.assertIn('prooflayer-patroni:patched-v2',content)
    def test_synthetic_pgdata_no_external_mounts(self):
        content=(ROOT/'milestones/phase56/compose.yml').read_text()
        self.assertNotIn('${PGDATA}',content)
        self.assertIn('pg1-data:/var/lib/postgresql/data',content)
    def test_patroni_three_dcs_and_async_caveat(self):
        config=(ROOT/'milestones/phase56/patroni.yml').read_text()
        for member in ('etcd1:2379','etcd2:2379','etcd3:2379'):
            self.assertIn(member,config)
        runner=(ROOT/'scripts/run-phase56-patroni.py').read_text()
        self.assertIn('PostgreSQL asynchronous replication',runner)
        self.assertIn("'production_ready':False",runner)
    def test_trivy_non_optional(self):
        content=(ROOT/'scripts/run-phase56-patroni.py').read_text()
        self.assertIn('validate_vulnerabilities(json.loads(text))',content)
        self.assertIn('stdout=p.stdout.strip()',content)
        self.assertIn("if not args.scan_images:raise ValueError",content)
    def test_cleanup_project_scoped(self):
        content=(ROOT/'scripts/run-phase56-patroni.py').read_text()
        self.assertIn("'down','-v','--remove-orphans'",content)
        self.assertNotIn('docker system prune',content)
    def test_legacy_phases_unchanged(self):
        self.assertTrue((ROOT/'milestones/phase55/dcs.py').exists())
        self.assertTrue((ROOT/'milestones/phase54/quorum.py').exists())
    def test_runtime_venv_pip_removed_after_install(self):
        dockerfile=(ROOT/'milestones/phase56/Dockerfile.patroni').read_text()
        self.assertIn('python -m pip uninstall -y pip',dockerfile)
        self.assertIn('test ! -d /opt/patroni-venv/lib/python3.14/site-packages/pip',dockerfile)
        self.assertLess(dockerfile.index("'patroni[etcd3]==4.1.5'"),dockerfile.index('python -m pip uninstall -y pip'))
        self.assertIn('&& /opt/patroni-venv/bin/patroni --version',dockerfile)

    def test_trivy_json_does_not_merge_stderr(self):
        from unittest.mock import patch
        from subprocess import CompletedProcess
        import json
        script=ROOT/'scripts/run-phase56-patroni.py'
        spec=importlib.util.spec_from_file_location('phase56_runner',script)
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        response=CompletedProcess(['trivy'],0,stdout=json.dumps({'Results':[]}),stderr='INFO scanner enabled\nWARN advisory\n')
        with patch.object(mod.subprocess,'run',return_value=response):
            ok,out=mod.run(['trivy','image','--format','json','dummy'])
            self.assertTrue(ok)
            self.assertEqual(json.loads(out),{'Results':[]})

    def test_nonzero_cli_stderr_preserved_in_error(self):
        from unittest.mock import patch
        from subprocess import CompletedProcess
        spec=importlib.util.spec_from_file_location('phase56_runner',ROOT/'scripts/run-phase56-patroni.py')
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        response=CompletedProcess(['docker'],1,stdout='',stderr='container unavailable')
        with patch.object(mod.subprocess,'run',return_value=response):
            with self.assertRaisesRegex(RuntimeError,'container unavailable'):
                mod.run(['docker','inspect','dummy'])

    def test_script_compiles(self):
        import py_compile
        py_compile.compile(str(ROOT/'scripts/run-phase56-patroni.py'),doraise=True)

if __name__=='__main__':unittest.main()
