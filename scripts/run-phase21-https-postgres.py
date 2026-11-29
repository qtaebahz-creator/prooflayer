#!/usr/bin/env python3
"""Phase21 disposable HTTPS + PostgreSQL end-to-end test.

Requires Docker Desktop and --ack-disposable. Starts a fresh, random Compose
project with PostgreSQL data in tmpfs and no host DB port; never touches the
existing ProofLayer staging or production databases.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import URLError

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / 'milestones/phase21' / 'compose.phase21.yml'
P20 = ROOT / 'scripts' / 'run-phase20-https.py'
spec = importlib.util.spec_from_file_location('phase20_tls_helper', P20)
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)


def check(value, expected, text):
    if value != expected:
        raise AssertionError(f'{text}: expected {expected!r}, got {value!r}')
    print('PASS', text, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ack-disposable', action='store_true', help='explicitly allow fresh disposable fixture')
    args = parser.parse_args()
    if not args.ack_disposable:
        parser.error('requires --ack-disposable; only a new temporary PostgreSQL instance is permitted')
    if shutil.which('docker') is None:
        parser.error('Docker executable missing')
    import cryptography  # noqa: F401
    suffix = secrets.token_hex(5)
    project = 'prooflayer-phase21-' + suffix
    passwd_a = secrets.token_urlsafe(24)
    passwd_b = secrets.token_urlsafe(24)
    env = os.environ.copy()
    env.update({
        'PROOFLAYER_P21_ADMIN_PASSWORD': secrets.token_hex(24),
        'PROOFLAYER_P21_APP_PASSWORD': secrets.token_hex(24),
        'PROOFLAYER_P21_TENANT_A_PASSWORD': passwd_a,
        'PROOFLAYER_P21_TENANT_B_PASSWORD': passwd_b,
    })
    with tempfile.TemporaryDirectory(prefix='prooflayer-phase21-') as temp:
        helper.make_certificate(Path(temp))
        env['PROOFLAYER_P21_CERT_DIR'] = str(Path(temp).resolve())
        cmd = ['docker', 'compose', '-f', str(COMPOSE), '-p', project]
        startup_attempted = False
        def compose(*args, **kwargs):
            return subprocess.run(cmd + list(args), cwd=ROOT, env=env, **kwargs)
        try:
            print('Starting fresh isolated Phase21 PostgreSQL + backend + Caddy', flush=True)
            startup_attempted = True
            compose('up', '-d', '--build', '--remove-orphans', check=True)
            port = compose('port', 'proxy', '8443', capture_output=True, text=True, check=True).stdout.strip()
            if '127.0.0.1:18443' not in port:
                raise RuntimeError('HTTPS ingress must bind only 127.0.0.1:18443; got: ' + port)
            print('HTTPS ingress:', port, flush=True)
            context = ssl.create_default_context(cafile=str(Path(temp) / 'cert.pem'))
            for _ in range(40):
                try:
                    status, _, _ = helper.request('/login', context)
                    if status == 200:
                        break
                except (URLError, TimeoutError, ConnectionError):
                    pass
                time.sleep(1)
            else:
                raise RuntimeError('HTTPS backend did not become available')
            print('PASS PostgreSQL-backed app reachable through HTTPS', flush=True)
            good_headers = {'Origin': helper.ORIGIN, 'Sec-Fetch-Site': 'same-origin',
                            'Content-Type': 'application/json'}
            def login(label, password):
                payload = json.dumps({'tenant_slug': 'phase21-' + label,
                                      'email': f'user@phase21-{label}.test',
                                      'password': password}).encode()
                return helper.request('/v1/auth/login', context, method='POST',
                                      headers=good_headers, data=payload)
            status, _, _ = login('a', 'incorrect-disposable-password')
            check(status, 401, 'invalid credentials rejected')
            status, data, headers = login('a', passwd_a)
            check(status, 200, 'tenant A PostgreSQL login through Caddy')
            cookie_a = headers.get('Set-Cookie', '')
            for flag in ('Secure', 'HttpOnly', 'SameSite=Strict', 'Path=/'):
                if flag not in cookie_a:
                    raise AssertionError('missing cookie flag: ' + flag)
            print('PASS secure persistent session cookie', flush=True)
            check(headers.get('Strict-Transport-Security'), 'max-age=31536000', 'HSTS header')
            status, data, headers = login('b', passwd_b)
            check(status, 200, 'tenant B PostgreSQL login through Caddy')
            cookie_b = headers.get('Set-Cookie', '').split(';', 1)[0]
            cookie_a = cookie_a.split(';', 1)[0]
            def get(path, cookie):
                return helper.request(path, context, headers={'Cookie': cookie})
            status, data, _ = get('/v1/contracts', cookie_a)
            check(status, 200, 'tenant A contract list accessible')
            check([item['contractId'] for item in json.loads(data)['contracts']], ['only-a'],
                  'tenant A sees no B contracts')
            status, data, _ = get('/v1/contracts', cookie_b)
            check(status, 200, 'tenant B contract list accessible')
            check([item['contractId'] for item in json.loads(data)['contracts']], ['only-b'],
                  'tenant B sees no A contracts')
            tenant_a, token_a = cookie_a.split('=', 1)[1].split('.', 1)
            tenant_b, token_b = cookie_b.split('=', 1)[1].split('.', 1)
            mixed_cookie = 'prooflayer_session=' + tenant_b + '.' + token_a
            status, _, _ = get('/v1/auth/me', mixed_cookie)
            check(status, 401, 'cross-tenant session-token substitution refused')
            status, _, _ = helper.request('/v1/auth/login', context, method='POST',
                                          headers={**good_headers, 'Origin': 'https://attacker.example'},
                                          data=b'{}')
            check(status, 403, 'cross-origin POST refused')
            compose('restart', 'backend', check=True)
            for _ in range(30):
                try:
                    status, _, _ = get('/v1/auth/me', cookie_a)
                    if status == 200:
                        break
                except (URLError, TimeoutError, ConnectionError):
                    pass
                time.sleep(1)
            check(status, 200, 'PostgreSQL session survives backend restart')
            status, _, _ = helper.request('/v1/auth/logout', context, method='POST',
                                         headers={'Origin': helper.ORIGIN,
                                                  'Sec-Fetch-Site': 'same-origin', 'Cookie': cookie_b})
            check(status, 204, 'logout revokes persisted tenant B session')
            status, _, _ = get('/v1/auth/me', cookie_b)
            check(status, 401, 'revoked PostgreSQL session refused')
            # Only mutate the generated disposable fixture, never any original DB.
            token_hash = hashlib.sha256(token_a.encode('ascii')).hexdigest()
            sql = "UPDATE sessions SET expires_at = now() - interval '1 second' WHERE token_hash = '" + token_hash + "'"
            result = compose('exec', '-T', 'postgres', 'psql', '-X', '-U', 'phase21_admin',
                             '-d', 'prooflayer_phase21_disposable', '-v', 'ON_ERROR_STOP=1',
                             '-c', sql, capture_output=True, text=True, check=True)
            check(result.stdout.strip(), 'UPDATE 1', 'expire only tenant A disposable session')
            status, _, _ = get('/v1/auth/me', cookie_a)
            check(status, 401, 'expired PostgreSQL session refused through HTTPS')
            print('PASS PHASE21_POSTGRES_HTTPS_SMOKE', flush=True)
        except Exception as exc:
            print(f'PHASE21 FAILED: {type(exc).__name__}: {exc}', file=sys.stderr, flush=True)
            compose('ps', '-a', check=False)
            compose('logs', '--tail', '45', check=False)
            sys.exit(1)
        finally:
            if startup_attempted:
                # Do not use down -v; DB is tmpfs and disappears with container.
                compose('down', '--remove-orphans', check=False)


if __name__ == '__main__':
    main()
