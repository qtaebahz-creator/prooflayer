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
import socket
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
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
    parser.add_argument('--phase47-postgres-image-id', required=True, help='exact patched image ID')
    parser.add_argument('--phase43-rootless-https', action='store_true')
    parser.add_argument('--phase44-secret-lifecycle', action='store_true')
    parser.add_argument('--phase43-image-sha256', default='')
    parser.add_argument('--phase36-caddy-candidate', action='store_true', help='use reviewed Phase36 local image in isolated Docker only')
    parser.add_argument('--phase36-nginx-candidate', action='store_true', help='test immutable local Nginx candidate in disposable fixture')
    parser.add_argument('--phase37-nginx-candidate', action='store_true', help='test hardened Phase37 Nginx locally')
    parser.add_argument('--phase37-nginx-sha256', default='', help='exact Phase37 image ID')
    parser.add_argument('--phase38-nginx-candidate', action='store_true', help='run isolated Phase38 pinned-base Nginx test')
    parser.add_argument('--phase38-nginx-sha256', default='', help='exact Phase38 candidate image ID')
    parser.add_argument('--phase40-dr-rehearsal', action='store_true', help='strictly isolated Phase40 disaster recovery drills')
    parser.add_argument('--phase40-nginx-sha256', default='', help='exact phase40 Nginx image ID')
    parser.add_argument('--phase39-nginx-candidate', action='store_true', help='disposable cert rotate/rollback under Phase39 proxy')
    parser.add_argument('--phase39-nginx-sha256', default='', help='exact Phase39 candidate image ID')
    parser.add_argument('--phase36-nginx-sha256', default='', help='exact local Nginx image ID')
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
    # Phase47 candidate never replaces legacy immutable image or its historical trust anchor.
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', args.phase47_postgres_image_id):
        raise RuntimeError('Phase47 exact patched PostgreSQL image ID required')
    patched_id=subprocess.run(['docker','image','inspect','prooflayer-phase32-postgres:patched',
                               '--format','{{.Id}}'],capture_output=True,text=True)
    if patched_id.returncode or patched_id.stdout.strip()!=args.phase47_postgres_image_id:
        raise RuntimeError('Phase47 patched PostgreSQL image identity changed')
    print('PASS PHASE47_PATCHED_POSTGRES_IMAGE_IDENTITY',flush=True)
    if args.phase44_secret_lifecycle and not args.phase43_rootless_https:
        raise RuntimeError('Phase44 lifecycle requires Phase43 rootless HTTPS fixture')
    if not args.phase43_rootless_https or not re.fullmatch(r'sha256:[0-9a-f]{64}', args.phase43_image_sha256):
        raise RuntimeError('Phase43 standalone runner requires candidate flag and exact image identity')
    if any((args.phase40_dr_rehearsal,args.phase39_nginx_candidate,args.phase38_nginx_candidate,
            args.phase37_nginx_candidate,args.phase36_nginx_candidate,args.phase36_caddy_candidate)):
        raise RuntimeError('Phase43 runner does not accept other proxy candidates')
    actual=subprocess.run(['docker','image','inspect','prooflayer-phase43-nginx:test','--format','{{.Id}}'],
                          capture_output=True,text=True,check=True).stdout.strip()
    if actual!=args.phase43_image_sha256:
        raise RuntimeError('Phase43 image changed before runtime test')
    print('PASS PHASE43_IMAGE_IDENTITY',flush=True)
    if args.phase40_dr_rehearsal:
        if any((args.phase36_nginx_candidate,args.phase36_caddy_candidate,
                args.phase37_nginx_candidate,args.phase38_nginx_candidate,args.phase39_nginx_candidate)):
            raise RuntimeError('Phase40 must be the only proxy candidate')
        if not re.fullmatch(r'sha256:[0-9a-f]{64}',args.phase40_nginx_sha256):
            raise RuntimeError('Phase40 requires exact candidate image identity')
        identity=subprocess.run(['docker','image','inspect','prooflayer-phase40-nginx:test',
                                 '--format','{{.Id}}'],capture_output=True,text=True)
        if identity.returncode or identity.stdout.strip()!=args.phase40_nginx_sha256:
            raise RuntimeError('Phase40 Nginx image identity mismatch')
        print('PASS PHASE40_IMAGE_IDENTITY',flush=True)
    elif args.phase40_nginx_sha256:
        raise RuntimeError('Phase40 image SHA requires explicit rehearsal flag')
    if args.phase39_nginx_candidate:
        if any((args.phase36_nginx_candidate,args.phase36_caddy_candidate,
                args.phase37_nginx_candidate,args.phase38_nginx_candidate)):
            raise RuntimeError('only one proxy candidate permitted')
        if not re.fullmatch(r'sha256:[0-9a-f]{64}',args.phase39_nginx_sha256):
            raise RuntimeError('Phase39 exact image identity required')
        actual=subprocess.run(['docker','image','inspect','prooflayer-phase39-nginx:test',
                               '--format','{{.Id}}'],capture_output=True,text=True)
        if actual.returncode or actual.stdout.strip()!=args.phase39_nginx_sha256:
            raise RuntimeError('Phase39 candidate identity mismatch')
        print('PASS PHASE39_IMAGE_IDENTITY',flush=True)
    elif args.phase39_nginx_sha256:
        raise RuntimeError('Phase39 identity requires explicit candidate flag')
    if args.phase38_nginx_candidate:
        if any((args.phase36_nginx_candidate, args.phase36_caddy_candidate, args.phase37_nginx_candidate)):
            raise RuntimeError('only one proxy candidate allowed')
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', args.phase38_nginx_sha256):
            raise RuntimeError('Phase38 exact image id required')
        q = subprocess.run(['docker','image','inspect','prooflayer-phase38-nginx:test','--format','{{.Id}}'],
                           capture_output=True, text=True)
        if q.returncode or q.stdout.strip() != args.phase38_nginx_sha256:
            raise RuntimeError('Phase38 candidate identity mismatch')
        print('PASS PHASE38_IMAGE_IDENTITY', flush=True)
    elif args.phase38_nginx_sha256:
        raise RuntimeError('Phase38 SHA requires candidate flag')
    if args.phase37_nginx_candidate:
        if args.phase36_nginx_candidate or args.phase36_caddy_candidate:
            raise RuntimeError('only one proxy candidate permitted')
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', args.phase37_nginx_sha256):
            raise RuntimeError('Phase37 exact image digest required')
        p37 = subprocess.run(['docker','image','inspect','prooflayer-phase37-nginx:test','--format','{{.Id}}'], capture_output=True,text=True)
        if p37.returncode or p37.stdout.strip() != args.phase37_nginx_sha256:
            raise RuntimeError('Phase37 Nginx image ID mismatch')
        print('PASS PHASE37_IMAGE_IDENTITY', flush=True)
    elif args.phase37_nginx_sha256:
        raise RuntimeError('Phase37 SHA requires explicit candidate flag')
    if args.phase36_nginx_candidate:
        if args.phase36_caddy_candidate:
            raise RuntimeError('choose exactly one proxy candidate')
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', args.phase36_nginx_sha256):
            raise RuntimeError('Nginx candidate requires exact sha256 image ID')
        p = subprocess.run(['docker', 'image', 'inspect', 'prooflayer-phase36-nginx:test', '--format', '{{.Id}}'],
                           capture_output=True, text=True)
        if p.returncode or p.stdout.strip() != args.phase36_nginx_sha256:
            raise RuntimeError('Nginx candidate identity mismatch')
        print('PASS PHASE36_NGINX_CANDIDATE_IMAGE_IDENTITY', flush=True)
    elif args.phase36_nginx_sha256:
        raise RuntimeError('Nginx SHA requires explicit candidate flag')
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
        # A uniquely named Docker volume isolates private TLS material from Windows bind-mount ACLs.
        # Never reuse volumes, never bind a host certificate directory to the rootless proxy.
        tls_volume='prooflayer-phase43-tls-'+secrets.token_hex(8)
        stage_id=None
        subprocess.run(['docker','volume','create',tls_volume],check=True,capture_output=True,text=True)
        try:
            try:
                stage_id=subprocess.run(['docker','run','-d','--network','none',
                    '--cap-drop','ALL','--cap-add','CHOWN','--security-opt','no-new-privileges',
                    '--mount','type=volume,source='+tls_volume+',target=/staging',
                    '--user','0:0','--entrypoint','/bin/sh','prooflayer-phase43-nginx:test','-c','sleep 240'],
                    check=True,capture_output=True,text=True).stdout.strip()
                for filename in ('cert.pem','key.pem'):
                    subprocess.run(['docker','cp',str(Path(tmp)/filename),stage_id+':/staging/'+filename],
                                   check=True,capture_output=True,text=True)
                # docker cp might stage root-owned files; explicitly grant read only to UID 101.
                subprocess.run(['docker','exec','-u','0:0',stage_id,'sh','-c',
                    'chmod 0400 /staging/key.pem && chmod 0444 /staging/cert.pem && '
                    'chown 101:101 /staging/key.pem /staging/cert.pem && '
                    'test "$(stat -c %a /staging/key.pem)" = 400 && '
                    'test "$(stat -c %u /staging/key.pem)" = 101'],
                    check=True,capture_output=True,text=True)
            finally:
                if stage_id:
                    subprocess.run(['docker','rm','-f',stage_id],capture_output=True,text=True)
            print('PASS PHASE43_PRIVATE_KEY_STAGED_IN_ISOLATED_VOLUME',flush=True)
        except Exception:
            subprocess.run(['docker','volume','rm',tls_volume],capture_output=True,text=True)
            raise
        cmd = ['docker', 'compose', '-f', str(COMPOSE)]
        override43 = Path(tmp) / 'phase43-rootless-override.yml'
        override43.write_text(
            'services:\n  proxy:\n    image: prooflayer-phase43-nginx:test\n'
            '    user: "101:101"\n    read_only: true\n'
            '    cap_drop: [ALL]\n    security_opt: ["no-new-privileges:true"]\n'
            '    volumes:\n      - phase43_tls:/etc/caddy/certs:ro\n'
            'volumes:\n  phase43_tls:\n    external: true\n    name: '+tls_volume+'\n',
            encoding='utf8')
        cmd += ['-f',str(override43)]
        override47 = Path(tmp) / 'phase47-postgres-override.yml'
        override47.write_text('services:\n  postgres:\n    image: prooflayer-phase32-postgres:patched\n',encoding='utf-8')
        cmd += ['-f',str(override47)]
        if args.phase40_dr_rehearsal:
            override = Path(tmp) / 'phase40-nginx-override.yml'
            override.write_text('services:\n  proxy:\n    image: prooflayer-phase40-nginx:test\n',encoding='utf-8')
            cmd += ['-f',str(override)]
        if args.phase39_nginx_candidate:
            override = Path(tmp) / 'phase39-nginx-override.yml'
            override.write_text('services:\n  proxy:\n    image: prooflayer-phase39-nginx:test\n',encoding='utf-8')
            cmd += ['-f',str(override)]
        if args.phase38_nginx_candidate:
            override = Path(tmp) / 'phase38-nginx-override.yml'
            override.write_text('services:\n  proxy:\n    image: prooflayer-phase38-nginx:test\n', encoding='utf-8')
            cmd += ['-f', str(override)]
        if args.phase37_nginx_candidate:
            override = Path(tmp) / 'phase37-nginx-override.yml'
            override.write_text('services:\n  proxy:\n    image: prooflayer-phase37-nginx:test\n', encoding='utf-8')
            cmd += ['-f', str(override)]
        if args.phase36_nginx_candidate:
            override = Path(tmp) / 'phase36-nginx-override.yml'
            override.write_text('services:\n  proxy:\n    image: prooflayer-phase36-nginx:test\n', encoding='utf-8')
            cmd += ['-f', str(override)]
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
            config=json.loads(compose('config','--format','json',check=True,
                                      capture_output=True,text=True).stdout)
            proxy=config['services']['proxy']
            if config['services']['postgres'].get('image')!='prooflayer-phase32-postgres:patched':
                raise RuntimeError('Phase47 patched image absent from disposable Compose')
            if config['services']['postgres'].get('ports'):
                raise RuntimeError('Phase47 postgres must not expose host ports')
            if not config['services']['postgres'].get('tmpfs'):
                raise RuntimeError('Phase47 postgres requires ephemeral storage')
            print('PASS PHASE47_PATCHED_POSTGRES_DISPOSABLE_COMPOSE',flush=True)
            certmount=[x for x in proxy['volumes'] if x.get('target')=='/etc/caddy/certs']
            if len(certmount)!=1 or certmount[0].get('type')!='volume' or certmount[0].get('source') not in ('phase43_tls',tls_volume):
                raise RuntimeError('TLS certificate path must be backed by isolated named volume only')
            if proxy.get('user')!='101:101' or proxy.get('read_only') is not True:
                raise RuntimeError('rootless/read-only proxy requirements missing')
            if 'ALL' not in proxy.get('cap_drop',[]):
                raise RuntimeError('cap-drop ALL missing')
            if proxy.get('ports',[{}])[0].get('host_ip') not in ('127.0.0.1',):
                raise RuntimeError('proxy not limited to loopback')
            print('PASS PHASE43_COMPOSE_NO_HOST_CERT_MOUNT',flush=True)
            print('Starting isolated disposable HTTPS fixture with nonroot Nginx Phase43',flush=True)
            attempted = True
            compose('up', '-d', '--build', '--remove-orphans', check=True)
            postgres_cid=compose('ps','-q','postgres',check=True,capture_output=True,text=True).stdout.strip()
            if not postgres_cid:
                raise RuntimeError('Phase47 PostgreSQL container missing')
            actual_pg_id=subprocess.run(['docker','inspect','--format','{{.Image}}',postgres_cid],
                          check=True,capture_output=True,text=True).stdout.strip()
            if actual_pg_id != args.phase47_postgres_image_id:
                raise RuntimeError('Phase47 runtime PostgreSQL image identity mismatch')
            print('PASS PHASE47_PATCHED_POSTGRES_RUNTIME_IMAGE',flush=True)
            # At runtime verify the image and nonroot/least-privilege controls, not just YAML.

            if args.phase36_nginx_candidate or args.phase37_nginx_candidate or args.phase38_nginx_candidate or args.phase39_nginx_candidate or args.phase40_dr_rehearsal:
                container_id = compose('ps', '-q', 'proxy', check=True,
                                       capture_output=True, text=True).stdout.strip()
                if not container_id:
                    raise RuntimeError('Nginx proxy container missing')
                actual_image = subprocess.run(
                    ['docker', 'inspect', '--format', '{{.Image}}', container_id],
                    check=True, capture_output=True, text=True).stdout.strip()
                expected_image = (args.phase40_nginx_sha256 if args.phase40_dr_rehearsal
                                  else args.phase39_nginx_sha256 if args.phase39_nginx_candidate
                                  else args.phase38_nginx_sha256 if args.phase38_nginx_candidate
                                  else args.phase37_nginx_sha256 if args.phase37_nginx_candidate
                                  else args.phase36_nginx_sha256)
                if actual_image != expected_image:
                    raise RuntimeError('Actual proxy image differs from approved candidate')
                print('PASS NGINX_ACTUAL_RUNTIME_IMAGE', flush=True)
                if args.phase37_nginx_candidate or args.phase38_nginx_candidate or args.phase39_nginx_candidate or args.phase40_dr_rehearsal:
                    # Verify the *running container* has the hardened intended config.
                    active = subprocess.run(['docker', 'exec', container_id, 'nginx', '-T'],
                                            check=True, capture_output=True, text=True).stdout
                    required = ('proxy_set_header X-Forwarded-For $remote_addr;',
                                'proxy_set_header Forwarded "";',
                                'proxy_set_header Host localhost:18443;',
                                'ssl_session_tickets off;',
                                'ssl_protocols TLSv1.2 TLSv1.3;')
                    for item in required:
                        if item not in active:
                            raise RuntimeError('Phase37 active nginx configuration missing: ' + item)
                    print('PASS PHASE37_ACTIVE_NGINX_CONFIGURATION', flush=True)

            proxy_cid=compose('ps','-q','proxy',check=True,capture_output=True,text=True).stdout.strip()
            ci=json.loads(subprocess.run(['docker','inspect',proxy_cid],check=True,
                capture_output=True,text=True).stdout)[0]
            if ci['Image']!=args.phase43_image_sha256:
                raise RuntimeError('actual Phase43 proxy image mismatch')
            h=ci['HostConfig']; opts=h.get('SecurityOpt') or []
            if ci['Config']['User']!='101:101' or not h.get('ReadonlyRootfs') or 'ALL' not in (h.get('CapDrop') or []):
                raise RuntimeError('Phase43 runtime hardening not applied')
            if '/tmp' not in (h.get('Tmpfs') or {}):
                raise RuntimeError('isolated /tmp tmpfs missing')
            if not any(str(x).startswith('no-new-privileges') for x in opts):
                raise RuntimeError('Phase43 no-new-privileges missing')
            mounts=[x for x in ci['Mounts'] if x['Destination']=='/etc/caddy/certs']
            if len(mounts)!=1 or mounts[0]['Type']!='volume' or mounts[0]['Name']!=tls_volume or mounts[0]['RW']:
                raise RuntimeError('actual TLS mount is not an isolated read-only volume')
            # Verify the rootless Nginx worker can read the restrictive key and TLS config works.
            subprocess.run(['docker','exec',proxy_cid,'sh','-c',
                'test "$(id -u)" = 101 && test "$(stat -c %a /etc/caddy/certs/key.pem)" = 400 && '
                'test "$(stat -c %u /etc/caddy/certs/key.pem)" = 101 && '
                'test -r /etc/caddy/certs/key.pem && nginx -t'],
                check=True,capture_output=True,text=True)
            print('PASS PHASE43_NONROOT_TLS_KEY_AND_RUNTIME_POLICY',flush=True)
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
            if args.phase44_secret_lifecycle:
                # Rotate only the private, randomly created Phase43 disposable TLS volume.
                # The actual proxy remains UID 101 and mounts the volume read-only.
                from cryptography import x509
                from cryptography.hazmat.primitives import serialization
                sys.path.insert(0,str(ROOT))
                from milestones.phase44.lifecycle import validate_pair, fingerprint_der, check_stage_args
                cert_dir=Path(tmp)
                original_cert=(cert_dir/'cert.pem').read_bytes()
                original_key=(cert_dir/'key.pem').read_bytes()
                original_fp=validate_pair(original_cert,original_key)
                alternate=cert_dir/'phase44-next'
                alternate.mkdir()
                helper.make_certificate(alternate)
                next_cert=(alternate/'cert.pem').read_bytes()
                next_key=(alternate/'key.pem').read_bytes()
                new_fp=validate_pair(next_cert,next_key)
                if new_fp==original_fp:
                    raise RuntimeError('Phase44 certificate fingerprint did not change')
                try:
                    validate_pair(next_cert,original_key)
                except ValueError:
                    print('PASS PHASE44_REJECTS_MISMATCHED_CERT_KEY',flush=True)
                else:
                    raise RuntimeError('Phase44 mismatched certificate/key was accepted')
                if not check_stage_args(tls_volume):
                    raise RuntimeError('Phase44 invalid ephemeral TLS volume')
                def presented(trust):
                    with socket.create_connection(('127.0.0.1',18443),timeout=5) as sock:
                        with trust.wrap_socket(sock,server_hostname='localhost') as connection:
                            return hashlib.sha256(connection.getpeercert(binary_form=True)).hexdigest()
                original_context=ctx
                new_context=ssl.create_default_context(cadata=next_cert.decode('ascii'))
                check(presented(original_context),original_fp,'Phase44 original peer fingerprint')
                stage_container=None
                rotation_attempted=False
                def copy_pair(cert_file,key_file):
                    for filename,local in (('key.pem',key_file),('cert.pem',cert_file)):
                        subprocess.run(['docker','cp',str(local),stage_container+':/staging/'+filename+'.next'],
                                       check=True,capture_output=True,text=True)
                    subprocess.run(['docker','exec','-u','0:0',stage_container,'sh','-ec',
                        'chmod 0400 /staging/key.pem.next; chmod 0444 /staging/cert.pem.next; '
                        'chown 101:101 /staging/key.pem.next /staging/cert.pem.next; '
                        'test "$(stat -c %a /staging/key.pem.next)" = 400; '
                        'test "$(stat -c %u /staging/key.pem.next)" = 101; '
                        'mv -f /staging/key.pem.next /staging/key.pem; '
                        'mv -f /staging/cert.pem.next /staging/cert.pem'],
                        check=True,capture_output=True,text=True)
                def reload():
                    subprocess.run(['docker','exec',proxy_cid,'nginx','-t'],check=True,
                                   capture_output=True,text=True)
                    subprocess.run(['docker','exec',proxy_cid,'nginx','-s','reload'],check=True,
                                   capture_output=True,text=True)
                def await_peer(expected,trust):
                    deadline=time.monotonic()+20
                    while time.monotonic()<deadline:
                        try:
                            if presented(trust)==expected:return
                        except (ssl.SSLError,OSError):pass
                        time.sleep(.25)
                    raise RuntimeError('Phase44 TLS peer did not present expected certificate')
                try:
                    stage_container=subprocess.run(['docker','run','-d','--network','none',
                        '--cap-drop','ALL','--cap-add','CHOWN','--security-opt','no-new-privileges',
                        '--mount','type=volume,source='+tls_volume+',target=/staging',
                        '--user','0:0','--entrypoint','/bin/sh','prooflayer-phase43-nginx:test',
                        '-c','sleep 180'],check=True,capture_output=True,text=True).stdout.strip()
                    if not stage_container:raise RuntimeError('Phase44 staging container missing')
                    rotation_attempted=True
                    copy_pair(alternate/'cert.pem',alternate/'key.pem')
                    reload()
                    await_peer(new_fp,new_context)
                    # HTTPS checks must explicitly trust the *rotated* certificate.
                    # The ordinary get() helper still trusts the original TLS cert.
                    def rotated_me(cookie):
                        return helper.request('/v1/auth/me', new_context,
                                              headers={'Cookie': cookie})[0]
                    check(rotated_me(cookie_a),200,'Phase44 session persists after TLS rotation')
                    check(rotated_me(cookie_b),401,'Phase44 revoked session stays revoked')
                    print('PASS PHASE44_ROOTLESS_TLS_ROTATION',flush=True)
                finally:
                    try:
                        if stage_container and rotation_attempted:
                            copy_pair(cert_dir/'cert.pem',cert_dir/'key.pem')
                            reload()
                            await_peer(original_fp,original_context)
                            check(get('/v1/auth/me',cookie_a)[0],200,
                                  'Phase44 valid session persists after certificate rollback')
                            print('PASS PHASE44_TLS_ROLLBACK',flush=True)
                    finally:
                        if stage_container:
                            subprocess.run(['docker','rm','-f',stage_container],
                                           check=True,capture_output=True,text=True)
                subprocess.run(['docker','exec',proxy_cid,'sh','-ec',
                    'test "$(id -u)" = 101 && test "$(stat -c %a /etc/caddy/certs/key.pem)" = 400 '
                    '&& test "$(stat -c %u /etc/caddy/certs/key.pem)" = 101'],
                    check=True,capture_output=True,text=True)
                proxy_log=compose('logs','--no-color','--tail','600','proxy',
                                  check=True,capture_output=True,text=True).stdout
                for secret in (original_key.decode('ascii'),next_key.decode('ascii'),
                               cookie_a,token_a,env['PROOFLAYER_P21_TENANT_A_PASSWORD']):
                    if secret and secret in proxy_log:
                        raise RuntimeError('Phase44 secret exposed in proxy logs')
                print('PASS PHASE44_SECRET_PERMISSIONS_AND_REDACTION',flush=True)

            if args.phase38_nginx_candidate:
                # A graceful configuration reload must preserve an existing DB-backed
                # session while the same verified container remains running.
                proxy_container = compose('ps','-q','proxy',check=True,
                                          capture_output=True,text=True).stdout.strip()
                if not proxy_container:
                    raise RuntimeError('Phase38 live proxy container unavailable')
                subprocess.run(['docker','exec',proxy_container,'nginx','-t'],check=True,
                               capture_output=True,text=True)
                subprocess.run(['docker','exec',proxy_container,'nginx','-s','reload'],check=True,
                               capture_output=True,text=True)
                until('/readyz', 200)
                check(get('/v1/auth/me', cookie_a)[0], 200,
                      'Phase38 live Nginx reload preserves valid tenant A session')
                new_id = subprocess.run(['docker','inspect','--format','{{.Image}}',proxy_container],
                                        check=True,capture_output=True,text=True).stdout.strip()
                check(new_id,args.phase38_nginx_sha256,'Phase38 image identity after reload')
                # Check ingress access and error logs (not just backend logs).
                ingress_logs = compose('logs','--no-color','--tail','500','proxy',
                                       check=True,capture_output=True,text=True).stdout
                for private in (cookie_a, cookie_b, token_a,
                                env['PROOFLAYER_P21_TENANT_A_PASSWORD'],
                                env['PROOFLAYER_P21_TENANT_B_PASSWORD']):
                    if private and private in ingress_logs:
                        raise AssertionError('sensitive session/credential in proxy logs')
                print('PASS PHASE38_PROXY_RELOAD_AND_LOG_REDACTION',flush=True)

            if args.phase39_nginx_candidate:
                # All certificates and key material below exist only in the unique
                # temporary directory mounted read-only by this disposable proxy.
                # Never operate on persistent certificates, production containers,
                # or shared Docker volumes.
                from cryptography import x509
                from cryptography.hazmat.primitives import hashes
                from cryptography.x509.oid import ExtensionOID
                sys.path.insert(0,str(ROOT))
                from milestones.phase39.rotation_checks import (validate_disposable_certificate,
                                                      assert_changed,assert_restored)
                cert_dir=Path(tmp)
                first_cert=(cert_dir/'cert.pem').read_bytes()
                first_key=(cert_dir/'key.pem').read_bytes()
                first_fingerprint=validate_disposable_certificate(first_cert)
                proxy_id=compose('ps','-q','proxy',check=True,
                                 capture_output=True,text=True).stdout.strip()
                if not proxy_id:
                    raise RuntimeError('Phase39 proxy container missing')
                def peer_fingerprint(trust_context):
                    with socket.create_connection(('127.0.0.1',18443),timeout=5) as sock:
                        with trust_context.wrap_socket(sock,server_hostname='localhost') as tls:
                            return hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
                check(peer_fingerprint(ctx),first_fingerprint,'Phase39 initial served TLS certificate')
                alternate=cert_dir/'new-certificate-source'
                alternate.mkdir()
                helper.make_certificate(alternate)
                second_cert=(alternate/'cert.pem').read_bytes()
                second_key=(alternate/'key.pem').read_bytes()
                second_fingerprint=validate_disposable_certificate(second_cert)
                assert_changed(first_fingerprint,second_fingerprint)
                second_context=ssl.create_default_context(cadata=second_cert.decode('ascii'))
                def commit_pair(cert_bytes,key_bytes):
                    # On Windows these per-file replacements are atomic, but the
                    # *pair* is not transactional; Nginx retains the old in-memory
                    # credentials until nginx -t and a successful reload.
                    for name,payload in (('key.pem',key_bytes),('cert.pem',cert_bytes)):
                        staging=cert_dir/(name+'.staged')
                        staging.write_bytes(payload)
                        if os.name!='nt':staging.chmod(0o600)
                        os.replace(staging,cert_dir/name)
                def reload_proxy():
                    subprocess.run(['docker','exec',proxy_id,'nginx','-t'],check=True,
                                   capture_output=True,text=True)
                    subprocess.run(['docker','exec',proxy_id,'nginx','-s','reload'],check=True,
                                   capture_output=True,text=True)
                def await_peer(expected,trust_context,seconds=20):
                    deadline=time.monotonic()+seconds
                    last='not checked'
                    while time.monotonic()<deadline:
                        try:
                            actual=peer_fingerprint(trust_context)
                            if actual==expected:return
                            last=actual
                        except (ssl.SSLError,OSError) as exc:
                            last=type(exc).__name__
                        time.sleep(0.25)
                    raise RuntimeError('TLS rotation did not become active: '+str(last))
                try:
                    commit_pair(second_cert,second_key)
                    reload_proxy()
                    await_peer(second_fingerprint,second_context)
                    check(helper.request('/v1/auth/me',second_context,
                                         headers={'Cookie':cookie_a})[0],
                          200,'Phase39 session survives certificate rotation')
                    print('PASS PHASE39_TLS_ROTATION_FINGERPRINT',flush=True)
                    # Verify the old trust anchor is not silently accepted for
                    # the new self-signed certificate.
                    try:
                        peer_fingerprint(ctx)
                    except ssl.SSLCertVerificationError:
                        print('PASS PHASE39_OLD_TRUST_REJECTS_NEW_CERT',flush=True)
                    else:
                        raise AssertionError('original trust accepted rotated self-signed certificate')
                finally:
                    # Always attempt rollback even if trust/identity checks fail.
                    commit_pair(first_cert,first_key)
                    reload_proxy()
                    await_peer(first_fingerprint,ctx)
                assert_restored(first_fingerprint,peer_fingerprint(ctx))
                check(get('/v1/auth/me',cookie_a)[0],200,
                      'Phase39 session survives original certificate rollback')
                image_after=subprocess.run(['docker','inspect','--format','{{.Image}}',proxy_id],
                                           check=True,capture_output=True,text=True).stdout.strip()
                check(image_after,args.phase39_nginx_sha256,'Phase39 image unchanged through rotation')
                proxy_logs=compose('logs','--no-color','--tail','500','proxy',check=True,
                                   capture_output=True,text=True).stdout
                for secret_value in (cookie_a,cookie_b,token_a,env['PROOFLAYER_P21_TENANT_A_PASSWORD'],
                                     env['PROOFLAYER_P21_TENANT_B_PASSWORD'],
                                     first_key.decode('ascii'),second_key.decode('ascii')):
                    if secret_value in proxy_logs:
                        raise AssertionError('Phase39 private material found in proxy logs')
                print('PASS PHASE39_CERT_ROLLBACK_AND_LOG_REDACTION',flush=True)

            if args.phase40_dr_rehearsal:
                # Strictly temporary Compose project. This tests process/container
                # interruption, NOT a host crash or destruction of PostgreSQL's tmpfs.
                started=time.monotonic()
                # Docker Compose 'start' may traverse the backend's completed
                # seed dependency. Seed MUST NOT run again against a nonempty DB.
                # Capture exact existing container IDs and restart only these two.
                container_ids = {}
                for service in ('backend', 'proxy'):
                    cid = compose('ps', '-a', '-q', service, check=True,
                                  capture_output=True, text=True).stdout.strip()
                    if not re.fullmatch(r'[0-9a-f]{12,64}', cid):
                        raise RuntimeError('missing/unexpected disposable '+service+' container ID')
                    container_ids[service] = cid
                seed_id = compose('ps', '-a', '-q', 'seed', check=True,
                                  capture_output=True, text=True).stdout.strip()
                if not re.fullmatch(r'[0-9a-f]{12,64}', seed_id):
                    raise RuntimeError('disposable seed container missing')
                seed_before = subprocess.run(
                    ['docker', 'inspect', '--format', '{{.RestartCount}}', seed_id],
                    capture_output=True, text=True, check=True).stdout.strip()
                compose('stop', 'proxy', 'backend', check=True)
                for service in ('backend', 'proxy'):
                    subprocess.run(['docker', 'start', container_ids[service]], check=True)
                    state = subprocess.run(
                        ['docker', 'inspect', '--format', '{{.State.Running}}',
                         container_ids[service]], capture_output=True, text=True,
                        check=True).stdout.strip()
                    check(state, 'true', 'Phase40 '+service+' existing container restarted')
                seed_after = subprocess.run(
                    ['docker', 'inspect', '--format', '{{.RestartCount}}', seed_id],
                    capture_output=True, text=True, check=True).stdout.strip()
                check(seed_after, seed_before, 'Phase40 seed was not restarted')
                until('/readyz',200,seconds=60)
                recovery_secs=round(time.monotonic()-started,3)
                check(get('/v1/auth/me',cookie_a)[0],200,
                      'Phase40 session survives proxy and backend stop/start')
                check([x['contractId'] for x in json.loads(get('/v1/contracts',cookie_a)[1])['contracts']],
                      ['only-a'],'Phase40 tenant A survives container recovery')
                proxy_id=compose('ps','-q','proxy',check=True,capture_output=True,text=True).stdout.strip()
                running_id=subprocess.run(['docker','inspect','--format','{{.Image}}',proxy_id],
                    capture_output=True,text=True,check=True).stdout.strip()
                check(running_id,args.phase40_nginx_sha256,
                      'Phase40 actual proxy identity after container recovery')
                print(f'PASS PHASE40_CONTAINERS_RECOVERED elapsed_seconds={recovery_secs}',flush=True)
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
            if args.phase40_dr_rehearsal:
                # Off-container archive: temporary Windows/Linux host directory,
                # NOT the postgres container. All data is synthetic and erased
                # with TemporaryDirectory. Destroy only our named rehearsal DB.
                if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
                from milestones.phase40.dr_checks import (verify_archive, verify_integrity,
                                               evaluate_rpo_rto)
                archive_path=Path(tmp)/'phase40-disposable-backup.dump'
                archive_path.write_bytes(backup)
                if os.name!='nt':archive_path.chmod(0o600)
                archive_digest=verify_archive(archive_path)
                # A tampered archive MUST be rejected before any restore.
                assert verify_integrity(archive_path.read_bytes()+b'altered',archive_digest) is False
                print('PASS PHASE40_OFF_CONTAINER_ARCHIVE_AND_INTEGRITY',flush=True)
                # Explicitly destroy only the separate disposable rehearsal DB.
                # Never drop the live fixture or any host/persistent database.
                compose('exec','-T','postgres','dropdb','-U','phase21_admin',restore_name,check=True)
                if compose('exec','-T','postgres','psql','-X','-U','phase21_admin',
                           '-d',restore_name,'-c','SELECT 1',capture_output=True).returncode==0:
                    raise AssertionError('rehearsal database unexpectedly survived deletion')
                restore_started=time.monotonic()
                if not verify_integrity(archive_path.read_bytes(),archive_digest):
                    raise AssertionError('external archive digest changed')
                compose('exec','-T','postgres','createdb','-U','phase21_admin',restore_name,check=True)
                compose('exec','-T','postgres','pg_restore','--exit-on-error',
                        '--no-owner','--no-privileges','-U','phase21_admin','-d',restore_name,
                        input=archive_path.read_bytes(),check=True)
                restore_secs=round(time.monotonic()-restore_started,3)
                check(restored_query('SELECT count(*) FROM tenants'),'2',
                      'Phase40 restored tenant count from off-container archive')
                check(restored_query('SELECT count(*) FROM contracts'),'2',
                      'Phase40 restored contract count from off-container archive')
                check(restored_query("SELECT string_agg(contract_id, ',' ORDER BY contract_id) FROM contracts"),
                      'only-a,only-b','Phase40 restored contracts match snapshot')
                check(restored_query("SELECT count(*) FROM pg_class WHERE relname IN "
                      "('users','sessions','contracts','events','authority_revocations',"
                      "'artifacts','jobs','migration_imports') AND relrowsecurity AND relforcerowsecurity"),
                      '8','Phase40 restored eight RLS-forced tables')
                check(restored_query("SELECT count(*) FROM pg_policies WHERE schemaname='public' "
                      "AND tablename IN ('users','sessions','contracts','events',"
                      "'authority_revocations','artifacts','jobs','migration_imports')"),
                      '8','Phase40 restored eight RLS policies')
                check(restored_query("SELECT count(*) FROM sessions WHERE revoked_at IS NOT NULL"),'1',
                      'Phase40 revoked sessions remain revoked after restore')
                check(restored_query("SELECT count(*) FROM sessions WHERE expires_at < now()"),'1',
                      'Phase40 expired sessions remain expired after restore')
                observations=evaluate_rpo_rto(recovery_secs,restore_secs,archive_digest)
                print('PASS PHASE40_SCRATCH_DB_DESTROY_RESTORE_RLS',flush=True)
                print('PHASE40_DR_METRICS '+json.dumps(observations,sort_keys=True),flush=True)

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
            proxy_logs=compose('logs','--no-color','--tail','400','proxy',check=True,
                                capture_output=True,text=True).stdout
            key_bytes=(Path(tmp)/'key.pem').read_bytes()
            for secret in (cookie_a,cookie_b,token_a,env['PROOFLAYER_P21_TENANT_A_PASSWORD'],
                           env['PROOFLAYER_P21_TENANT_B_PASSWORD'],key_bytes.decode('ascii')):
                if secret in proxy_logs:
                    raise AssertionError('sensitive value leaked in proxy log')
            print('PASS PHASE43_NONROOT_TLS_LOG_REDACTION',flush=True)
            print('PASS PHASE43_ROOTLESS_TENANT_AUTH_BACKUP_RLS_MONITORING',flush=True)
            print('PASS PHASE47_PATCHED_POSTGRES_AUTH_BACKUP_RLS_MONITORING',flush=True)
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
            cleanup=subprocess.run(['docker','volume','rm',tls_volume],
                                   capture_output=True,text=True)
            if cleanup.returncode:
                raise RuntimeError('SECURITY BLOCK: temporary TLS volume cleanup failed: '+tls_volume)



if __name__ == '__main__':
    main()
