"""Phase23 pure logic and HTTP tests; no Docker required."""
import ast
import importlib.util
import io
import json
from pathlib import Path
from threading import Thread
from urllib.error import HTTPError
from urllib.request import urlopen
import unittest

from prooflayer.foundation.operations import OperationalStatusTracker
from prooflayer.foundation_runtime import FoundationHTTPServer

ROOT = Path(__file__).resolve().parents[1]


class Phase23OperationsTests(unittest.TestCase):
    def test_transitions_deduplicated_and_structured(self):
        emitted = []
        tracker = OperationalStatusTracker(emitted.append)
        for value in (True, True, False, False, True):
            tracker.observe(value)
        self.assertEqual([json.loads(v)['state'] for v in emitted],
                         ['ready', 'not_ready', 'ready'])
        self.assertTrue(all(set(json.loads(v)) == {'event','state','timestamp'} for v in emitted))

    def test_status_endpoints_do_not_expose_details(self):
        state = {'reachable': True}
        class NoopAuth:
            pass
        tracker = OperationalStatusTracker(lambda x: None)
        server = FoundationHTTPServer(('127.0.0.1', 0), NoopAuth(),
                                      readiness_probe=lambda: {'configured': True, 'reachable': state['reachable'],
                                                               'dsn': 'DO_NOT_EXPOSE'},
                                      status_tracker=tracker)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            root = 'http://127.0.0.1:' + str(server.server_port)
            def get(endpoint):
                try:
                    with urlopen(root + endpoint, timeout=4) as response:
                        return response.status, response.read(), dict(response.headers)
                except HTTPError as exc:
                    return exc.code, exc.read(), dict(exc.headers)
            status, data, headers = get('/readyz')
            self.assertEqual((status, json.loads(data)), (200, {'status': 'ready'}))
            self.assertEqual(headers['Cache-Control'], 'no-store')
            state['reachable'] = False
            status, data, _ = get('/readyz')
            self.assertEqual((status, json.loads(data)), (503, {'status': 'not_ready'}))
            self.assertNotIn(b'DO_NOT_EXPOSE', data)
            status, data, _ = get('/livez')
            self.assertEqual((status, json.loads(data)), (200, {'status': 'alive'}))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_readiness_exception_fails_closed(self):
        class NoopAuth:
            pass
        def broken_probe():
            raise RuntimeError('secret-db-password-do-not-log')
        server = FoundationHTTPServer(('127.0.0.1', 0), NoopAuth(),
                                      readiness_probe=broken_probe)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            from urllib.request import urlopen
            try:
                with urlopen('http://127.0.0.1:' + str(server.server_port) + '/readyz', timeout=3) as response:
                    status, body = response.status, response.read()
            except HTTPError as exc:
                status, body = exc.code, exc.read()
            self.assertEqual(status, 503)
            self.assertEqual(json.loads(body), {'status': 'not_ready'})
            self.assertNotIn(b'secret', body)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_monitoring_runner_does_not_decode_login_html_as_json(self):
        runner = ROOT/'scripts/run-phase23-monitoring.py'
        spec = importlib.util.spec_from_file_location('phase23_runner_html', runner)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        html = b'<!doctype html><html><body>Login</body></html>'
        self.assertEqual(module.decode_probe_body('/login', html), html)
        self.assertEqual(module.decode_probe_body('/livez', b'{"status":"alive"}'),
                         {'status': 'alive'})
        self.assertEqual(module.decode_probe_body('/readyz', b'{"status":"not_ready"}'),
                         {'status': 'not_ready'})
        with self.assertRaises(json.JSONDecodeError):
            module.decode_probe_body('/readyz', html)

    def test_runner_syntax_and_disposable_ack(self):
        source = (ROOT/'scripts/run-phase23-monitoring.py').read_text()
        ast.parse(source)
        self.assertIn("'--ack-disposable'", source)
        self.assertIn("'prooflayer-phase23-' + secrets.token_hex(5)", source)
        self.assertNotIn("'down', '-v'", source)

    def test_compose_postgres_is_in_memory_and_private(self):
        source = (ROOT/'milestones/phase23/compose.phase23.yml').read_text()
        block = source.split('  postgres:', 1)[1].split('  seed:', 1)[0]
        self.assertIn('/var/lib/postgresql/data', block)
        self.assertNotIn('ports:', block)
        self.assertIn('127.0.0.1:18443:8443', source)
        self.assertIn('internal: true', source)
        self.assertIn('http://127.0.0.1:8090/livez', source)
        self.assertNotIn('REVIEW_ONLY_0003', source)

    def test_guard_refuses_published_postgres(self):
        file = ROOT/'scripts/run-phase23-monitoring.py'
        spec = importlib.util.spec_from_file_location('phase23_runner', file)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        original = (ROOT/'milestones/phase23/compose.phase23.yml').read_text()
        module.guard_compose(original)
        with self.assertRaises(RuntimeError):
            module.guard_compose(original.replace('    tmpfs:\n      - /var/lib/postgresql/data',
                                                 '    ports: ["5555:5432"]\n    tmpfs:\n      - /var/lib/postgresql/data'))


if __name__ == '__main__':
    unittest.main()
