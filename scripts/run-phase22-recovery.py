#!/usr/bin/env python3
"""Phase22 disposable PostgreSQL backup/restore and outage recovery through HTTPS.

Requires explicit --ack-disposable. Uses a unique Compose project, PostgreSQL
on tmpfs, a temporary certificate, and a separate restored database. No host
PostgreSQL port, persistent volume, production credential, or billing migration.
"""
from __future__ import annotations

import argparse
import hashlib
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
COMPOSE = ROOT / 'milestones/phase21' / 'compose.phase21.yml'
spec = importlib.util.spec_from_file_location('phase20_tls_helper', ROOT / 'scripts' / 'run-phase20-https.py')
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
DB = 'prooflayer_phase21_disposable'
RESTORE_DB = 'prooflayer_phase22_restored'
ADMIN = 'phase21_admin'


def check(actual, expected, message):
    if actual != expected:
        raise AssertionError(f'{message}: expected {expected!r}, got {actual!r}')
    print('PASS', message, flush=True)


def session_hash(cookie: str) -> str:
    token = cookie.split('=', 1)[1].split('.', 1)[1]
    return hashlib.sha256(token.encode('ascii')).hexdigest()


def is_temporary_compose_safe(contents: str):
    """Fail closed before docker operations if isolation invariants changed."""
    try:
        block = contents.split('  postgres:', 1)[1].split('  seed:', 1)[0]
        backend = contents.split('  backend:', 1)[1].split('  proxy:', 1)[0]
    except IndexError as exc:
        raise RuntimeError('unexpected disposable compose structure') from exc
    if ('/var/lib/postgresql/data' not in block or 'ports:' in block or
        'ports:' in backend or '127.0.0.1:18443:8443' not in contents or
        'internal: true' not in contents or 'REVIEW_ONLY_0003' in contents or
        'prooflayer_disposable_phase15' in contents):
        raise RuntimeError('refusing unsafe Phase22 Compose configuration')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ack-disposable', action='store_true', help='acknowledge only fresh disposable Docker services')
    args = parser.parse_args()
    if not args.ack_disposable:
        parser.error('explicit --ack-disposable required')
    if shutil.which('docker') is None:
        parser.error('Docker executable missing')
    import cryptography  # noqa: F401
    is_temporary_compose_safe(COMPOSE.read_text(encoding='utf-8'))
    project = 'prooflayer-phase22-' + secrets.token_hex(5)
    passwords = {letter: secrets.token_urlsafe(24) for letter in 'ab'}
    env = os.environ.copy()
    env.update({
        'PROOFLAYER_P21_ADMIN_PASSWORD': secrets.token_hex(24),
        'PROOFLAYER_P21_APP_PASSWORD': secrets.token_hex(24),
        'PROOFLAYER_P21_TENANT_A_PASSWORD': passwords['a'],
        'PROOFLAYER_P21_TENANT_B_PASSWORD': passwords['b'],
    })
    with tempfile.TemporaryDirectory(prefix='prooflayer-phase22-') as temp:
        tempdir = Path(temp)
        helper.make_certificate(tempdir)
        env['PROOFLAYER_P21_CERT_DIR'] = str(tempdir.resolve())
        context = ssl.create_default_context(cafile=str(tempdir / 'cert.pem'))
        cmd = ['docker', 'compose', '-f', str(COMPOSE), '-p', project]
        started = False

        def compose(*args, **kwargs):
            return subprocess.run(cmd + list(args), cwd=ROOT, env=env, **kwargs)

        def sql(query: str, database: str = DB):
            result = compose('exec', '-T', 'postgres', 'psql', '-X', '-qAt',
                             '-U', ADMIN, '-d', database, '-v', 'ON_ERROR_STOP=1',
                             '-c', query, check=True, capture_output=True, text=True)
            return result.stdout.strip()

        def get(cookie: str, path='/v1/auth/me'):
            return helper.request(path, context, headers={'Cookie': cookie})[0]

        def wait_https(expected=200, cookie=None, attempts=35):
            last = 'not reached'
            for _ in range(attempts):
                try:
                    if cookie is None:
                        status, _, _ = helper.request('/login', context)
                    else:
                        status = get(cookie)
                    if status == expected:
                        return
                    last = f'HTTP {status}'
                except (URLError, ConnectionError, TimeoutError, OSError) as exc:
                    last = type(exc).__name__
                time.sleep(1)
            raise RuntimeError(f'HTTPS did not recover to {expected}: {last}')

        try:
            print('Starting isolated Phase22 recovery fixture (PostgreSQL tmpfs, no persistent database)', flush=True)
            started = True
            compose('up', '-d', '--build', '--remove-orphans', check=True)
            published = compose('port', 'proxy', '8443', check=True, capture_output=True, text=True).stdout.strip()
            check(published, '127.0.0.1:18443', 'HTTPS restricted to Windows loopback')
            wait_https()
            print('PASS HTTPS operational baseline', flush=True)

            headers = {'Origin': helper.ORIGIN, 'Sec-Fetch-Site': 'same-origin',
                       'Content-Type': 'application/json'}
            cookies = {}
            for label in ('a', 'b'):
                payload = json.dumps({'tenant_slug': 'phase21-' + label,
                                      'email': f'user@phase21-{label}.test',
                                      'password': passwords[label]}).encode()
                status, _, response_headers = helper.request('/v1/auth/login', context,
                                           method='POST', data=payload, headers=headers)
                check(status, 200, f'tenant {label.upper()} login via HTTPS')
                cookies[label] = response_headers.get('Set-Cookie', '').split(';', 1)[0]
                if not cookies[label].startswith('prooflayer_session='):
                    raise AssertionError('missing PostgreSQL-backed session cookie')
                check(get(cookies[label]), 200, f'tenant {label.upper()} session active')

            # A streamed, PostgreSQL custom-format backup; never write passwords to disk.
            dump = compose('exec', '-T', 'postgres', 'pg_dump', '-Fc', '-U', ADMIN,
                           '-d', DB, check=True, stdout=subprocess.PIPE).stdout
            if not dump or len(dump) < 200 or not dump.startswith(b'PGDMP'):
                raise AssertionError('pg_dump did not produce a valid custom-format archive')
            print('PASS disposable PostgreSQL custom-format backup created', flush=True)
            # Restore into a NEW database in this same disposable tmpfs container.
            compose('exec', '-T', 'postgres', 'createdb', '-U', ADMIN, RESTORE_DB, check=True)
            subprocess.run(cmd + ['exec', '-T', 'postgres', 'pg_restore', '-e', '--no-owner',
                                  '--no-privileges', '-U', ADMIN, '-d', RESTORE_DB],
                           input=dump, cwd=ROOT, env=env, check=True)
            check(sql('SELECT count(*) FROM tenants', RESTORE_DB), '2', 'restored tenant count')
            check(sql('SELECT count(*) FROM contracts', RESTORE_DB), '2', 'restored contract count')
            for label in ('a', 'b'):
                digest = session_hash(cookies[label])
                check(sql("SELECT count(*) FROM sessions WHERE token_hash = '" + digest + "'", RESTORE_DB),
                      '1', f'restored {label.upper()} session hash present')
            check(sql("SELECT count(*) FROM pg_class WHERE relname IN "
                      "('users','sessions','contracts','events','authority_revocations',"
                      "'artifacts','jobs','migration_imports') AND relrowsecurity AND relforcerowsecurity", RESTORE_DB),
                  '8', 'all eight restored tables retain forced RLS')
            print('PASS backup restored to separate disposable database', flush=True)

            # Fault injection is limited to disposable Postgres container.
            compose('pause', 'postgres', check=True)
            print('PASS disposable PostgreSQL temporarily paused', flush=True)
            try:
                unavailable = get(cookies['a'])
            except (URLError, ConnectionError, TimeoutError, OSError):
                unavailable = None
            if unavailable == 200:
                raise AssertionError('authenticated session unexpectedly available while PostgreSQL is paused')
            print('PASS session cannot be authenticated during PostgreSQL outage', flush=True)
            compose('unpause', 'postgres', check=True)
            for _ in range(35):
                health = compose('exec', '-T', 'postgres', 'pg_isready', '-U', ADMIN, '-d', DB,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if health.returncode == 0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError('disposable PostgreSQL did not restart healthy')
            print('PASS PostgreSQL unpaused and accepts connections', flush=True)
            wait_https(cookie=cookies['a'])
            check(get(cookies['b']), 200, 'tenant B session recovers after database outage')
            check(sql('SELECT count(*) FROM contracts'), '2', 'original disposable database retained contracts')
            compose('restart', 'backend', check=True)
            wait_https(cookie=cookies['a'])
            print('PASS PostgreSQL outage recovery and backend restart preserve sessions', flush=True)
            print('PASS PHASE22_OPERATIONAL_RECOVERY_SMOKE', flush=True)
        except Exception as exc:
            print(f'PHASE22 FAILED: {type(exc).__name__}: {exc}', file=sys.stderr, flush=True)
            if started:
                compose('ps', '-a', check=False)
                compose('logs', '--tail', '45', check=False)
            sys.exit(1)
        finally:
            if started:
                # No -v; this project uses only PostgreSQL tmpfs and temporary Caddy data.
                compose('down', '--remove-orphans', check=False)

if __name__ == '__main__':
    main()
