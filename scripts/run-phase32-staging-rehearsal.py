#!/usr/bin/env python3
"""Phase32 disposable auth/tenant/HTTPS + PostgreSQL backup/restore/outage test.

Uses an isolated, random Compose project and tmpfs PostgreSQL; no persistent DB,
no billing migrations, no host PostgreSQL port, no external network binding.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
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
COMPOSE = ROOT / 'milestones/phase32' / 'compose.phase32.yml'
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
        raise RuntimeError('unsafe Phase32 Compose configuration')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ack-disposable', action='store_true')
    parser.add_argument('--phase36-caddy-candidate', action='store_true', help='use reviewed Phase36 local image in isolated Docker only')
    parser.add_argument('--phase36-caddy-sha256', default='', help='exact docker image ID for candidate')
    args = parser.parse_args()
    if not args.ack_disposable:
        parser.error('explicit --ack-disposable required')
    if not shutil.which('docker'):
        parser.error('Docker executable missing')
    import cryptography  # noqa: F401
    guard_compose(COMPOSE.read_text(encoding='utf-8'))
    # The images were built separately on the user's disposable Docker Desktop.
    # Fail closed rather than silently pulling official upstream images.
    expected = {
        'prooflayer-phase32-postgres:test': 'sha256:9ad08c4276e641ac9bf73b70efdbe83793fc046657ac6ee87266ed0959f76202',
        'prooflayer-phase32-caddy:test': 'sha256:1341817bfdfb7b5f307b0fd90e9eac569279a0337a2dd10acb0c5353339da783',
    }
    for tag, fingerprint in expected.items():
        result = subprocess.run(['docker', 'image', 'inspect', tag, '--format', '{{.Id}}'],
                                capture_output=True, text=True)
        if result.returncode or result.stdout.strip() != fingerprint:
            raise RuntimeError(f'Phase32 image missing or identity mismatch: {tag}. '
                               'Re-run the Phase32 image build and review the image identity; '
                               'this test does not auto-pull or fall back to an unverified image.')
    if args.phase36_caddy_candidate:
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', args.phase36_caddy_sha256):
            raise RuntimeError('Phase36 candidate requires explicit exact sha256 image ID')
        tag = 'prooflayer-phase36-caddy:test'
        result = subprocess.run(['docker', 'image', 'inspect', tag, '--format', '{{.Id}}'],
                                capture_output=True, text=True)
        if result.returncode or result.stdout.strip() != args.phase36_caddy_sha256:
            raise RuntimeError('Phase36 Caddy image identity mismatch: reject test')
        print('PASS PHASE36_CADDY_CANDIDATE_IMAGE_IDENTITY', flush=True)
    elif args.phase36_caddy_sha256:
        raise RuntimeError('Phase36 SHA requires explicit candidate flag')
    print('PASS PHASE32_LOCAL_VENDOR_IMAGE_IDENTITIES', flush=True)
    project = 'prooflayer-phase32-' + secrets.token_hex(5)
    env = os.environ.copy()
    env.update({
        'PROOFLAYER_P21_ADMIN_PASSWORD': secrets.token_hex(24),
        'PROOFLAYER_P21_APP_PASSWORD': secrets.token_hex(24),
        'PROOFLAYER_P21_TENANT_A_PASSWORD': secrets.token_urlsafe(24),
        'PROOFLAYER_P21_TENANT_B_PASSWORD': secrets.token_urlsafe(24),
    })
    with tempfile.TemporaryDirectory(prefix='prooflayer-phase32-') as tmp:
        helper.make_certificate(Path(tmp))
        env['PROOFLAYER_P21_CERT_DIR'] = str(Path(tmp).resolve())
        ctx = ssl.create_default_context(cafile=str(Path(tmp) / 'cert.pem'))
        cmd = ['docker', 'compose', '-f', str(COMPOSE)]
        if args.phase36_caddy_candidate:
            # Temp override changes only the proxy image, preserving tmpfs PostgreSQL,
            # internal-only network, TLS mount and loopback-only port mapping.
            override = Path(tmp) / 'phase36-proxy-override.yml'
            override.write_text('services:\n  proxy:\n    image: prooflayer-phase36-caddy:test\n', encoding='utf-8')
            cmd += ['-f', str(override)]
        cmd += ['-p', project]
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
            print('Starting isolated Phase32 hardened Alpine + Caddy readiness fixture', flush=True)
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
            # HTTPS integration checks use only the two seeded, randomly credentialed
            # tenants in this disposable PostgreSQL database. All of these checks
            # intentionally run BEFORE fault injection so their results are unambiguous.
            good_headers = {'Origin': helper.ORIGIN, 'Sec-Fetch-Site': 'same-origin',
                            'Content-Type': 'application/json'}

            def login(label, password, *, headers=None):
                payload = json.dumps({'tenant_slug': 'phase21-' + label,
                                      'email': f'user@phase21-{label}.test',
                                      'password': password}).encode('utf-8')
                return helper.request('/v1/auth/login', ctx, method='POST', data=payload,
                                      headers=good_headers if headers is None else headers)

            def get(path, cookie=''):
                return helper.request(path, ctx, headers={'Cookie': cookie} if cookie else {})

            check(login('a', 'incorrect-password')[0], 401, 'invalid login is rejected')
            status, body, auth_headers = login('a', env['PROOFLAYER_P21_TENANT_A_PASSWORD'])
            check(status, 200, 'tenant A login works via HTTPS and PostgreSQL')
            cookie_a_full = auth_headers.get('Set-Cookie', '')
            for flag in ('Secure', 'HttpOnly', 'SameSite=Strict', 'Path=/'):
                if flag not in cookie_a_full:
                    raise AssertionError('tenant A session missing cookie attribute: ' + flag)
            check(auth_headers.get('Strict-Transport-Security'), 'max-age=31536000',
                  'HTTPS login includes HSTS')
            cookie_a = cookie_a_full.split(';', 1)[0]
            status, body, auth_headers = login('b', env['PROOFLAYER_P21_TENANT_B_PASSWORD'])
            check(status, 200, 'tenant B login works via HTTPS and PostgreSQL')
            cookie_b = auth_headers.get('Set-Cookie', '').split(';', 1)[0]
            for label, cookie in (('a', cookie_a), ('b', cookie_b)):
                status, body, _ = get('/v1/contracts', cookie)
                check(status, 200, f'tenant {label.upper()} may read own contracts')
                check([item['contractId'] for item in json.loads(body)['contracts']],
                      ['only-' + label], f'tenant {label.upper()} cannot list cross-tenant contracts')
                check(get('/v1/auth/me', cookie)[0], 200,
                      f'tenant {label.upper()} session authenticates')
            check(get('/v1/contracts')[0], 401, 'anonymous contracts access rejected')
            tenant_b = cookie_b.split('=', 1)[1].split('.', 1)[0]
            token_a = cookie_a.split('=', 1)[1].split('.', 1)[1]
            mixed_cookie = 'prooflayer_session=' + tenant_b + '.' + token_a
            check(get('/v1/auth/me', mixed_cookie)[0], 401,
                  'tenant B cookie cannot reuse tenant A session token')
            check(login('a', env['PROOFLAYER_P21_TENANT_A_PASSWORD'],
                        headers={**good_headers, 'Origin': 'https://attacker.example'})[0],
                  403, 'cross-origin login denied')
            check(login('a', env['PROOFLAYER_P21_TENANT_A_PASSWORD'],
                        headers={'Content-Type': 'application/json'})[0],
                  403, 'login without Origin denied')
            # A restart must not invalidate valid database-backed sessions.
            compose('restart', 'backend', check=True)
            until('/readyz', 200)
            check(get('/v1/auth/me', cookie_a)[0], 200,
                  'tenant A persisted session survives backend restart')
            check(helper.request('/v1/auth/logout', ctx, method='POST',
                                 headers={'Origin': helper.ORIGIN,
                                          'Sec-Fetch-Site': 'same-origin',
                                          'Cookie': cookie_b})[0],
                  204, 'tenant B logout revokes session')
            check(get('/v1/auth/me', cookie_b)[0], 401,
                  'tenant B revoked session denied')
            # Expiry mutation applies solely to the randomized disposable database.
            token_hash = hashlib.sha256(token_a.encode('ascii')).hexdigest()
            sql = ("UPDATE sessions SET expires_at = now() - interval '1 second' "
                   "WHERE token_hash = '" + token_hash + "'")
            result = compose('exec', '-T', 'postgres', 'psql', '-X', '-U', 'phase21_admin',
                             '-d', 'prooflayer_phase21_disposable', '-v', 'ON_ERROR_STOP=1',
                             '-c', sql, capture_output=True, text=True, check=True)
            check(result.stdout.strip(), 'UPDATE 1',
                  'expiry modifies exactly one disposable tenant A session')
            check(get('/v1/auth/me', cookie_a)[0], 401, 'expired session rejected')
            print('PASS PHASE32_DISPOSABLE_TENANT_AUTH_HTTPS', flush=True)
            # Backup/restore rehearsal: the archive stays in memory and is restored
            # into a *different* database in the uniquely named disposable tmpfs PG.
            # This never connects to or mutates a production database.
            backup = compose('exec', '-T', 'postgres', 'pg_dump', '-Fc', '-U',
                             'phase21_admin', '-d', 'prooflayer_phase21_disposable',
                             check=True, stdout=subprocess.PIPE).stdout
            if len(backup) < 200 or not backup.startswith(b'PGDMP'):
                raise AssertionError('invalid disposable custom-format PostgreSQL backup')
            print('PASS PHASE32_DISPOSABLE_PGDUMP', flush=True)
            restore_name = 'prooflayer_phase32_rehearsal'
            compose('exec', '-T', 'postgres', 'createdb', '-U', 'phase21_admin',
                    restore_name, check=True)
            compose('exec', '-T', 'postgres', 'pg_restore', '--exit-on-error',
                    '--no-owner', '--no-privileges', '-U', 'phase21_admin',
                    '-d', restore_name, input=backup, check=True)

            def restored_query(sql):
                result = compose('exec', '-T', 'postgres', 'psql', '-X', '-qAt',
                                 '-U', 'phase21_admin', '-d', restore_name,
                                 '-v', 'ON_ERROR_STOP=1', '-c', sql,
                                 check=True, capture_output=True, text=True)
                return result.stdout.strip()

            check(restored_query('SELECT count(*) FROM tenants'), '2',
                  'restored database contains exactly two tenants')
            check(restored_query('SELECT count(*) FROM contracts'), '2',
                  'restored database retains both contracts')
            check(restored_query("SELECT string_agg(contract_id, ',' ORDER BY contract_id) FROM contracts"),
                  'only-a,only-b', 'restored contract identities match both tenants')
            check(restored_query("SELECT count(*) FROM pg_class WHERE relname IN "
                  "('users','sessions','contracts','events','authority_revocations',"
                  "'artifacts','jobs','migration_imports') AND relrowsecurity AND relforcerowsecurity"),
                  '8', 'all eight restored tenant tables retain forced RLS')
            check(restored_query("SELECT count(*) FROM pg_policies WHERE schemaname='public' "
                  "AND tablename IN ('users','sessions','contracts','events',"
                  "'authority_revocations','artifacts','jobs','migration_imports')"),
                  '8', 'restored tenant policies are present')
            check(restored_query("SELECT count(*) FROM sessions WHERE token_hash='" + token_hash + "'"),
                  '1', 'restored session hash present')
            check(restored_query("SELECT count(*) FROM sessions WHERE revoked_at IS NOT NULL"),
                  '1', 'restored revoked session remains revoked')
            check(restored_query("SELECT count(*) FROM sessions WHERE expires_at < now()"),
                  '1', 'restored expired session remains expired')
            print('PASS PHASE32_DISPOSABLE_BACKUP_RESTORE_RLS', flush=True)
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
            print('PASS PHASE32_ALPINE_CADDY_MONITORING_SMOKE', flush=True)
        except Exception as exc:
            print(f'PHASE32 FAILED: {type(exc).__name__}: {exc}', file=sys.stderr, flush=True)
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
