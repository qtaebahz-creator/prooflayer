#!/usr/bin/env python3
"""Disposable Phase23 HTTP health/readiness + PostgreSQL fault injection test.

Uses an isolated, random Compose project and tmpfs PostgreSQL; no persistent DB,
no billing migrations, no host PostgreSQL port, no external network binding.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / 'milestones/phase29' / 'compose.phase29.yml'
spec = importlib.util.spec_from_file_location('phase20_tls_helper', ROOT / 'scripts' / 'run-phase20-https.py')
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


def decode_probe_body(path, data):
    """Decode JSON on health endpoints; other pages may return HTML."""
    if path in ('/livez', '/readyz'):
        return json.loads(data)
    return data


def check(actual, expected, label):
    if actual != expected:
        raise AssertionError(f'{label}: expected {expected!r}, got {actual!r}')
    print('PASS', label, flush=True)


def guard_compose(source):
    try:
        postgres = source.split('  postgres:', 1)[1].split('  seed:', 1)[0]
        backend = source.split('  backend:', 1)[1].split('  proxy:', 1)[0]
    except IndexError as exc:
        raise RuntimeError('unexpected disposable compose structure') from exc
    if ('/var/lib/postgresql/data' not in postgres or 'ports:' in postgres or
        'ports:' in backend or '127.0.0.1:18443:8443' not in source or
        'internal: true' not in source or 'REVIEW_ONLY_0003' in source or
        'prooflayer_disposable_phase15' in source):
        raise RuntimeError('unsafe Phase23 Compose configuration')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ack-disposable', action='store_true')
    args = parser.parse_args()
    if not args.ack_disposable:
        parser.error('explicit --ack-disposable required')
    if not shutil.which('docker'):
        parser.error('Docker executable missing')
    import cryptography  # noqa: F401
    guard_compose(COMPOSE.read_text(encoding='utf-8'))
    project = 'prooflayer-phase29-' + secrets.token_hex(5)
    env = os.environ.copy()
    env.update({
        'PROOFLAYER_P21_ADMIN_PASSWORD': secrets.token_hex(24),
        'PROOFLAYER_P21_APP_PASSWORD': secrets.token_hex(24),
        'PROOFLAYER_P21_TENANT_A_PASSWORD': secrets.token_urlsafe(24),
        'PROOFLAYER_P21_TENANT_B_PASSWORD': secrets.token_urlsafe(24),
    })
    with tempfile.TemporaryDirectory(prefix='prooflayer-phase29-') as tmp:
        helper.make_certificate(Path(tmp))
        env['PROOFLAYER_P21_CERT_DIR'] = str(Path(tmp).resolve())
        ctx = ssl.create_default_context(cafile=str(Path(tmp) / 'cert.pem'))
        cmd = ['docker', 'compose', '-f', str(COMPOSE), '-p', project]
        attempted = False
        paused = False

        def compose(*options, **kwargs):
            return subprocess.run(cmd + list(options), cwd=ROOT, env=env, **kwargs)

        def probe(path):
            status, data, headers = helper.request(path, ctx)
            return status, decode_probe_body(path, data), headers

        def until(path, expected, seconds=35):
            deadline = time.monotonic() + seconds
            last = None
            while time.monotonic() < deadline:
                try:
                    value = probe(path)[0]
                    if value == expected:
                        return
                    last = str(value)
                except (URLError, TimeoutError, ConnectionError, OSError) as exc:
                    last = type(exc).__name__
                time.sleep(1)
            raise AssertionError(f'{path} never returned {expected} (last={last})')

        try:
            print('Starting isolated Phase29 Alpine + Caddy readiness fixture', flush=True)
            attempted = True
            compose('up', '-d', '--build', '--remove-orphans', check=True)
            port = compose('port', 'proxy', '8443', check=True, capture_output=True, text=True).stdout.strip()
            check(port, '127.0.0.1:18443', 'HTTPS ingress remains loopback only')
            until('/readyz', 200)
            check(probe('/livez')[0], 200, 'liveness returns 200 when database is healthy')
            ready_status, ready_json, headers = probe('/readyz')
            check(ready_status, 200, 'readiness returns 200 with PostgreSQL')
            check(ready_json, {'status': 'ready'}, 'readiness body omits sensitive information')
            check(headers.get('Cache-Control'), 'no-store', 'readiness response not cached')
            check(probe('/login')[0], 200, 'browser login remains reachable')
            # This fault is applied only to the uniquely named temporary postgres.
            compose('pause', 'postgres', check=True)
            paused = True
            print('PASS disposable PostgreSQL temporarily paused', flush=True)
            check(probe('/livez')[0], 200, 'liveness stays 200 during PostgreSQL outage')
            until('/readyz', 503, seconds=20)
            check(probe('/readyz')[1], {'status': 'not_ready'}, 'readiness fails closed without leaking DB details')
            compose('unpause', 'postgres', check=True)
            paused = False
            until('/readyz', 200)
            check(probe('/readyz')[0], 200, 'readiness recovers when PostgreSQL resumes')
            logs = compose('logs', '--no-color', '--tail', '100', 'backend', check=True,
                           capture_output=True, text=True).stdout
            for state in ('not_ready', 'ready'):
                if '"event":"readiness_transition","state":"' + state + '"' not in logs:
                    raise AssertionError('missing minimal readiness transition: ' + state)
            print('PASS readiness transition logs contain ready and not_ready', flush=True)
            for secret in (env['PROOFLAYER_P21_ADMIN_PASSWORD'], env['PROOFLAYER_P21_APP_PASSWORD']):
                if secret in logs:
                    raise AssertionError('secret appeared in backend operational logs')
            print('PASS backend logs omit disposable database passwords', flush=True)
            print('PASS PHASE29_ALPINE_CADDY_MONITORING_SMOKE', flush=True)
        except Exception as exc:
            print(f'PHASE29 FAILED: {type(exc).__name__}: {exc}', file=sys.stderr, flush=True)
            if attempted:
                compose('ps', '-a', check=False)
                compose('logs', '--tail', '35', check=False)
            sys.exit(1)
        finally:
            if attempted:
                if paused:
                    compose('unpause', 'postgres', check=False)
                compose('down', '--remove-orphans', check=False)


if __name__ == '__main__':
    main()
