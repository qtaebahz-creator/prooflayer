#!/usr/bin/env python3
"""Read-only Phase25 Docker Compose *parsed* configuration guardrails.

Docker Compose 'config' renders sensitive environment values. Capture it in memory;
never echo it, store it, or include it in exception text. No containers are created.
This checks the isolated Phase23 *test* fixture, not production deployment.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / 'milestones/phase23' / 'compose.phase23.yml'
SERVICES = ('postgres', 'seed', 'backend', 'proxy')


def _mount_target(mount):
    if isinstance(mount, dict):
        return str(mount.get('target', ''))
    return str(mount).split(':', 1)[-1]


def _mount_readonly(mount):
    if isinstance(mount, dict):
        return bool(mount.get('read_only', False))
    return str(mount).endswith(':ro')


def evaluate_config(config: dict) -> dict:
    """Accept parsed Compose JSON. Return only booleans; no secret values."""
    services = config.get('services', {})
    nets = config.get('networks', {})
    checks = {}
    checks['expected_services_only'] = set(services) == set(SERVICES)
    if not checks['expected_services_only']:
        return _report(checks)
    pg, seed, backend, proxy = (services[n] for n in SERVICES)
    checks['no_database_or_backend_host_ports'] = all(not services[n].get('ports') for n in ('postgres','seed','backend'))
    ports = proxy.get('ports', [])
    checks['https_loopback_only'] = len(ports) == 1 and all(
        isinstance(port, dict)
        and str(port.get('host_ip', '')) == '127.0.0.1'
        and str(port.get('published', '')) == '18443'
        and str(port.get('target', '')) == '8443'
        and port.get('protocol', 'tcp') == 'tcp'
        for port in ports)
    checks['postgres_ephemeral_tmpfs'] = any(
        (isinstance(m, dict) and m.get('target') == '/var/lib/postgresql/data' and m.get('type') == 'tmpfs')
        or (isinstance(m, str) and m.startswith('/var/lib/postgresql/data'))
        for m in pg.get('tmpfs', []))
    checks['database_no_persistent_data_mount'] = all(
        _mount_target(m) != '/var/lib/postgresql/data' for m in pg.get('volumes', []))
    checks['no_privileged_services'] = all(
        not svc.get('privileged', False) and
        not svc.get('cap_add') and
        not svc.get('devices') and
        not svc.get('pid') == 'host' and
        not svc.get('network_mode') == 'host'
        for svc in services.values())
    checks['no_new_privileges'] = all(
        any(str(item).replace('=', ':') == 'no-new-privileges:true' for item in svc.get('security_opt', []))
        for svc in services.values())
    checks['readonly_application_services'] = all(services[n].get('read_only') is True for n in ('seed','backend','proxy'))
    checks['no_writable_source_mounts'] = all(
        _mount_readonly(m) for svc in services.values() for m in svc.get('volumes', []))
    names = {name for svc in services.values() for name in svc.get('networks', {})}
    # Compose resolves/project-prefixes network keys; require one internal network,
    # and ensure database/backend/seed all use only that internal network.
    internal = {name for name, cfg in nets.items() if cfg.get('internal') is True}
    checks['private_network_present'] = bool(internal) and names.issubset(set(nets))
    checks['backend_database_isolated'] = bool(internal) and all(
        set(services[name].get('networks', {})) and
        set(services[name].get('networks', {})).issubset(internal)
        for name in ('postgres','seed','backend'))
    checks['proxy_bridges_private_and_ingress'] = bool(internal) and bool(
        set(proxy.get('networks', {})) & internal) and bool(
        set(proxy.get('networks', {})) - internal)
    checks['app_liveness_healthcheck'] = '/livez' in str(backend.get('healthcheck', {}).get('test', ''))
    checks['billing_draft_not_mounted'] = not any(
        '0003_billing_lifecycle' in str(m.get('source',''))
        for svc in services.values() for m in svc.get('volumes', []) if isinstance(m,dict))
    return _report(checks)


def _report(checks):
    blockers = [key for key, ok in checks.items() if not ok]
    return {
        'status': 'BLOCKED' if blockers else 'STAGING_COMPOSE_PREFLIGHT_PASS_NOT_PRODUCTION_READY',
        'checks': checks,
        'blockers': blockers,
        'limitations': [
            'Parsed Docker Compose config only; no containers were started and no vulnerabilities were scanned.',
            'Compose sample uses temporary PostgreSQL and local TLS, not persistent production staging.',
            'Python dependencies are range-constrained but not hash-locked or assessed against current CVEs.',
            'No secrets manager, central alerting, external encrypted backups, or production billing migration approval.',
        ],
    }


def run_docker_config() -> dict:
    if not shutil.which('docker'):
        raise RuntimeError('Docker CLI unavailable; parsed Compose verification not performed')
    env = os.environ.copy()
    env.update({
        'PROOFLAYER_P21_ADMIN_PASSWORD': secrets.token_hex(24),
        'PROOFLAYER_P21_APP_PASSWORD': secrets.token_hex(24),
        'PROOFLAYER_P21_TENANT_A_PASSWORD': secrets.token_hex(24),
        'PROOFLAYER_P21_TENANT_B_PASSWORD': secrets.token_hex(24),
    })
    with tempfile.TemporaryDirectory(prefix='prooflayer-phase25-config-') as temp:
        env['PROOFLAYER_P21_CERT_DIR'] = temp
        cmd = ['docker','compose','-f',str(COMPOSE),'-p', 'prooflayer-phase25-preflight',
               'config','--format','json']
        result = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=45)
        if result.returncode:
            # Docker's stderr can contain interpolated secrets. Never echo it.
            raise RuntimeError('Docker Compose config failed (details withheld to protect secrets)')
        try:
            return json.loads(result.stdout)
        except ValueError as exc:
            raise RuntimeError('Docker Compose output was not valid JSON (contents withheld)') from exc


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--docker', action='store_true', help='Parse with Docker Compose; read-only, no containers')
    parser.add_argument('--output', type=Path, help='Write sanitized boolean-only JSON report')
    args = parser.parse_args(argv)
    if not args.docker:
        parser.error('--docker required: do not misrepresent a fixture as parsed Compose verification')
    try:
        report = evaluate_config(run_docker_config())
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
        report = {'status':'BLOCKED','checks':{},'blockers':[type(exc).__name__],
                  'limitations':['Compose parsing could not be verified; no secrets or raw output emitted']}
    output = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        args.output.write_text(output + '\n', encoding='utf-8')
    print(output)
    return 0 if not report['blockers'] else 1


if __name__ == '__main__':
    sys.exit(main())
