"""Conservative static guard for the *source* of a disposable-only Compose fixture.

This is not a Docker security proof, a SQL migration validator, or a live DB test.
Refuses non-allowlisted changes; does not execute Compose or touch original data.
"""
from __future__ import annotations
from pathlib import Path
import re

class FixtureRejected(ValueError):
    pass

# We deliberately check a narrowly scoped, known single-service template. A
# changed Compose file requires an operator to review and adjust the allowlist.
REQUIRED = (
    'name: prooflayer-disposable-phase15',
    'image: postgres:16',
    "restart: 'no'",
    'POSTGRES_DB: prooflayer_disposable_phase15',
    'POSTGRES_USER: prooflayer_staging_admin',
    'POSTGRES_PASSWORD: ${PROOFLAYER_STAGING_ADMIN_PASSWORD:?Set a unique disposable-only password}',
    "- '127.0.0.1:55433:5432'",
    '- phase15_disposable_pgdata:/var/lib/postgresql/data',
    'phase15_disposable_pgdata:',
)
FORBIDDEN = (
    'privileged:', 'network_mode:', 'pid:', 'ipc:', 'build:', 'command:',
    'entrypoint:', 'docker.sock', 'host.docker.internal',
    '.prooflayer', 'ProofLayer-v0.7.0-Foundation',
    '0003_billing_lifecycle.sql', '0001_foundation.sql',
    'setup-control-center', 'upgrade-control-center',
    'rotate-receipt-key', 'revoke-receipt-key',
)

def review(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise FixtureRejected('fixture must be a regular local file')
    data = path.read_bytes()
    if len(data) > 20000:
        raise FixtureRejected('fixture unexpectedly large')
    text = data.decode('utf-8')
    failures = [f'missing required fixture clause: {x}' for x in REQUIRED if x not in text]
    failures += [f'forbidden fixture clause: {x}' for x in FORBIDDEN if x.lower() in text.lower()]
    # Scope checks: single named service and single named volume, no host data mounts.
    services = text.split('\nservices:', 1)
    if len(services) != 2 or not re.search(r'(?m)^  postgres-staging:\s*$', services[1]):
        failures.append('expected single staging service not found')
    if len(re.findall(r'(?m)^  [a-zA-Z][a-zA-Z0-9-]+:\s*$', services[1].split('\nvolumes:', 1)[0])) != 1:
        failures.append('unexpected additional service')
    if text.count('127.0.0.1:55433:5432') != 1:
        failures.append('fixture port binding changed')
    if re.search(r'(?m)^\s*(?:-\s*)?(?:/|[A-Za-z]:\\|~[/\\])', text):
        failures.append('possible host filesystem bind mount')
    return {'status':'PASS_STATIC_ONLY' if not failures else 'BLOCKED',
            'findings':failures, 'note':'Text-only review; Docker and PostgreSQL not executed'}
