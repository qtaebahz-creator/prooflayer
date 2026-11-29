"""Phase57 deterministic/static regression tests (no implicit Docker)."""
import importlib.util
import pathlib
import unittest
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]
SPEC=importlib.util.spec_from_file_location('phase57_proxy',ROOT/'milestones/phase57/primary_proxy.py')

class Phase57Tests(unittest.TestCase):
    def test_phase56_retained(self):
        self.assertTrue((ROOT/'scripts/run-phase56-patroni.py').exists())
        self.assertTrue((ROOT/'milestones/phase56/compose.yml').exists())
    def test_runner_compiles(self):
        compile((ROOT/'scripts/run-phase57-recovery.py').read_text(),'phase57-runner','exec')
    def test_proxy_compiles(self):
        compile((ROOT/'milestones/phase57/primary_proxy.py').read_text(),'phase57-proxy','exec')
    def test_isolated_internal_network(self):
        text=(ROOT/'milestones/phase57/compose.yml').read_text()
        self.assertIn('internal: true',text)
        self.assertNotIn('\n    ports:',text)
        self.assertNotIn('${PGDATA}',text)
        self.assertIn('pg1-data:/var/lib/postgresql/data',text)
        self.assertIn('pg2-data:/var/lib/postgresql/data',text)
    def test_proxy_build_scanned_and_pinned(self):
        docker=(ROOT/'milestones/phase57/Dockerfile.proxy').read_text()
        self.assertIn('FROM prooflayer-patroni:patched-v2',docker)
        self.assertIn('USER postgres',docker)
        script=(ROOT/'scripts/run-phase57-recovery.py').read_text()
        self.assertIn("'prooflayer-phase57-proxy:patched-v3'",script)
        self.assertIn('validate_vulnerabilities(json.loads(text))',script)
    def test_no_standby_fallback(self):
        text=(ROOT/'milestones/phase57/primary_proxy.py').read_text()
        self.assertIn("/primary'",text)
        self.assertIn('len(winners)==1',text)
        self.assertNotIn('return TARGETS[0]',text)
    def test_real_proxy_not_fake_mock(self):
        script=(ROOT/'scripts/run-phase57-recovery.py').read_text()
        self.assertIn("'127.0.0.1',port=15432",script)
        self.assertIn("compose('exec','-T','proxy'",script)
        self.assertIn('wait_proxy("SELECT pg_is_in_recovery()",\'False\')',script)
    def test_restart_old_primary_and_verify_rejoin(self):
        s=(ROOT/'scripts/run-phase57-recovery.py').read_text()
        self.assertIn("compose('start',primary",s)
        self.assertIn("pg(primary,'SELECT pg_is_in_recovery()')=='t'",s)
        self.assertIn('check_rls(primary)',s)
        self.assertIn("'rejoin']='PASS'",s)
    def test_lab_cleanup_and_ack(self):
        s=(ROOT/'scripts/run-phase57-recovery.py').read_text()
        self.assertIn("'down','-v','--remove-orphans'",s)
        self.assertIn('validate_acks(',s)
        self.assertIn("'production_ready':False",s)
    def test_no_ha_overclaim(self):
        s=(ROOT/'scripts/run-phase57-recovery.py').read_text()
        self.assertIn("'ha':'NOT_PROVEN'",s)
        self.assertIn("'production':'BLOCKED'",s)
        self.assertIn('zero-data-loss not proven',s)
    def test_proxy_fail_closed_with_zero_or_two_leaders(self):
        with patch.dict('os.environ',{'PHASE57_BACKENDS':'pg1:8008,pg2:8008'}):
            spec=importlib.util.spec_from_file_location('p57_proxy_test',ROOT/'milestones/phase57/primary_proxy.py')
            module=importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        from unittest.mock import MagicMock
        import urllib.error
        class Context:
            def __init__(self,status):self.status=status
            def __enter__(self):return self
            def __exit__(self,*args):pass
        with patch.object(module.HTTP,'open',side_effect=urllib.error.URLError('no leader')):
            self.assertIsNone(module.select_primary())
        with patch.object(module.HTTP,'open',side_effect=[Context(200),Context(200)]):
            self.assertIsNone(module.select_primary())
        with patch.object(module.HTTP,'open',side_effect=[Context(200),Context(503)]):
            self.assertEqual(module.select_primary(),'pg1')
    def test_proxy_confined_to_lab_names(self):
        with patch.dict('os.environ',{'PHASE57_BACKENDS':'production.db:8008,pg2:8008'}):
            spec=importlib.util.spec_from_file_location('p57_proxy_invalid',ROOT/'milestones/phase57/primary_proxy.py')
            module=importlib.util.module_from_spec(spec)
            with self.assertRaises(SystemExit):spec.loader.exec_module(module)

if __name__=='__main__':unittest.main()

class Phase57Fix1Tests(unittest.TestCase):
    def test_rejoin_check_runs_before_restart(self):
        s=(ROOT/'scripts/run-phase57-recovery.py').read_text()
        self.assertLess(s.index('old primary unexpectedly running before the rejoin test'), s.index("compose('start',primary"))
        self.assertNotIn('old primary unexpectedly running after fencing',s)
        self.assertIn('validate_roles({n:st[\'role\'] for n,st in restored.items()})',s)

    def test_proxy_diagnostics_preserve_last_error(self):
        s=(ROOT/'scripts/run-phase57-recovery.py').read_text()
        self.assertIn('last_error=str(exc)[-600:]',s)
        self.assertIn('patroni_roles=',s)
        self.assertIn('proxy_logs_tail=',s)

    def test_tcp_relay_does_not_discard_response_after_client_half_close(self):
        import socket,threading
        spec=importlib.util.spec_from_file_location('p57_proxy_bridge',ROOT/'milestones/phase57/primary_proxy.py')
        module=importlib.util.module_from_spec(spec)
        with patch.dict('os.environ',{'PHASE57_BACKENDS':'pg1:8008,pg2:8008'}):
            spec.loader.exec_module(module)
        upstream_listener=socket.socket()
        upstream_listener.bind(('127.0.0.1',0))
        upstream_listener.listen(1)
        upstream_port=upstream_listener.getsockname()[1]
        def server():
            try:
                conn,_=upstream_listener.accept()
                with conn:
                    body=b''
                    while True:
                        part=conn.recv(1024)
                        if not part:break
                        body+=part
                    conn.sendall(b'OK:'+body)
            finally:
                upstream_listener.close()
        upstream_thread=threading.Thread(target=server,daemon=True)
        upstream_thread.start()
        real_connect=socket.create_connection
        def connect_proxy_target(address,timeout=None):
            return real_connect(('127.0.0.1',upstream_port),timeout=timeout)
        with patch.object(module,'select_primary',return_value='pg1'),patch.object(module.socket,'create_connection',side_effect=connect_proxy_target):
            with module.Server(('127.0.0.1',0),module.Handler) as server_socket:
                th=threading.Thread(target=server_socket.serve_forever,daemon=True)
                th.start()
                with real_connect(server_socket.server_address,timeout=3) as client:
                    client.settimeout(4)
                    client.sendall(b'ping')
                    client.shutdown(socket.SHUT_WR)
                    response=client.recv(1024)
                    self.assertEqual(response,b'OK:ping')
                server_socket.shutdown()
                th.join(timeout=3)
        upstream_thread.join(timeout=3)

class Phase57Fix2DnsTests(unittest.TestCase):
    def load_proxy(self):
        with patch.dict('os.environ', {'PHASE57_BACKENDS':'pg1:8008,pg2:8008'}):
            spec=importlib.util.spec_from_file_location('p57_proxy_dns_test',ROOT/'milestones/phase57/primary_proxy.py')
            module=importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module

    def test_cached_ips_no_dns_after_one_member_killed(self):
        proxy=self.load_proxy()
        proxy.BACKEND_IPS.update({'pg1':'172.30.0.11','pg2':'172.30.0.12'})
        class Reply:
            def __init__(self,status):self.status=status
            def __enter__(self):return self
            def __exit__(self,*args):pass
        def respond(url,timeout):
            if '172.30.0.11' in url:return Reply(200)
            raise OSError('pg2 stopped')
        with patch.object(proxy.HTTP,'open',side_effect=respond) as mocked,patch.object(proxy.socket,'gethostbyname',side_effect=AssertionError('must not resolve stopped host')):
            self.assertEqual(proxy.select_primary(),'pg1')
            self.assertEqual(mocked.call_count,2)
            self.assertIn('172.30.0.12',mocked.call_args_list[1].args[0])

    def test_ip_snapshot_resolves_both_members_before_serving(self):
        proxy=self.load_proxy()
        with patch.object(proxy.socket,'gethostbyname',side_effect=['172.30.0.11','172.30.0.12']) as resolver:
            proxy.pin_lab_addresses(timeout=0.1)
            self.assertEqual(resolver.call_count,2)
        self.assertEqual(proxy.BACKEND_IPS,{'pg1':'172.30.0.11','pg2':'172.30.0.12'})
        text=(ROOT/'milestones/phase57/primary_proxy.py').read_text()
        self.assertIn('pin_lab_addresses()\n    with Server',text)
        self.assertIn('BACKEND_IPS.get(leader,leader)',text)

    def test_proxy_fail_closed_if_both_members_claim_primary(self):
        proxy=self.load_proxy()
        proxy.BACKEND_IPS.update({'pg1':'172.30.0.11','pg2':'172.30.0.12'})
        class Reply:
            status=200
            def __enter__(self):return self
            def __exit__(self,*args):pass
        with patch.object(proxy.HTTP,'open',return_value=Reply()):
            self.assertIsNone(proxy.select_primary())
