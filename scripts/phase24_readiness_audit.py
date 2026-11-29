#!/usr/bin/env python3
"""Phase24 READ-ONLY static release-readiness assessment of disposable infrastructure.

No Docker commands, database connections, migration execution or secret dumps.
This is NOT a production security certification.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def evaluate(compose: str, dockerfile: str, caddyfile: str, runner: str) -> dict:
    """Evaluate supplied sources without reading environmental secrets."""
    try:
        postgres = compose.split('  postgres:', 1)[1].split('  seed:', 1)[0]
        seed = compose.split('  seed:', 1)[1].split('  backend:', 1)[0]
        backend = compose.split('  backend:', 1)[1].split('  proxy:', 1)[0]
        proxy = compose.split('  proxy:', 1)[1].split('\nnetworks:', 1)[0]
    except IndexError:
        return {'status': 'BLOCKED', 'blockers': ['Compose service boundaries cannot be parsed'],
                'checks': {}, 'limitations': ['Static analysis only; requires Docker verification']}
    checks = {
        'postgres_data_ephemeral': '/var/lib/postgresql/data' in postgres and 'tmpfs:' in postgres,
        'database_not_published': 'ports:' not in postgres,
        'backend_not_published': 'ports:' not in backend,
        'ingress_loopback_only': '127.0.0.1:18443:8443' in proxy and not re.search(r'(?m)^\s*-?\s*(?:0\.0\.0\.0:)?(?:18443|443):8443', proxy),
        'private_network': 'internal: true' in compose and 'isolated' in postgres and 'isolated' in backend,
        'nonprivileged_containers': all('no-new-privileges:true' in part for part in (postgres,seed,backend,proxy)),
        'backend_read_only': 'read_only: true' in backend,
        'proxy_read_only': 'read_only: true' in proxy,
        'database_password_required': 'PROOFLAYER_P21_ADMIN_PASSWORD:?' in postgres,
        'app_password_required': 'PROOFLAYER_P21_APP_PASSWORD:?' in backend,
        'application_liveness_healthcheck': '/livez' in backend and '/readyz' not in backend.split('healthcheck:',1)[-1].split('networks:',1)[0],
        'billing_migration_not_applied': 'REVIEW_ONLY_0003' not in compose and '0003_billing_lifecycle' not in runner,
        'explicit_disposable_ack': "'--ack-disposable'" in runner,
        'random_compose_project': 'secrets.token_hex' in runner and "'prooflayer-phase23-'" in runner,
        'docker_cleanup_no_volume_deletion': "compose('down', '--remove-orphans'" in runner and "compose('down', '-v'" not in runner,
        'tls_explicit_certificates': 'tls /etc/caddy/certs/cert.pem /etc/caddy/certs/key.pem' in caddyfile,
        'no_insecure_global_trust': 'tls_insecure_skip_verify' not in caddyfile,
        'docker_dependency_bounded': 'cryptography>=42,<51' in dockerfile and 'psycopg[binary]>=3.2,<3.4' in dockerfile,
    }
    blockers = [name for name, value in checks.items() if not value]
    return {
        'status': 'BLOCKED' if blockers else 'STATIC_GUARDS_PASS_NOT_PRODUCTION_READY',
        'checks': checks,
        'blockers': blockers,
        'limitations': [
            'Regex/string static audit is not a substitute for parsed Compose validation.',
            'Docker runtime and negative fault-injection checks must run on Windows.',
            'Dependencies are bounded but not locked by hashes or scanned for current CVEs.',
            'No production secrets manager, external backup retention, monitoring alerts or DR targets validated.',
            'Production authentication, HTTPS certificates and billing migrations not approved.',
        ],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, help='Optional JSON report file path (created only here)')
    args = parser.parse_args(argv)
    files = (ROOT/'milestones/phase23/compose.phase23.yml', ROOT/'milestones/phase23/Dockerfile.backend',
             ROOT/'milestones/phase23/Caddyfile', ROOT/'scripts/run-phase23-monitoring.py')
    report = evaluate(*(path.read_text(encoding='utf-8') for path in files))
    body = json.dumps(report, indent=2, ensure_ascii=False)
    if args.output:
        args.output.write_text(body + '\n', encoding='utf-8')
    print(body)
    return 0 if not report['blockers'] else 1

if __name__ == '__main__':
    sys.exit(main())
