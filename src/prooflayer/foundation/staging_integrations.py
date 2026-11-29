"""Fail-closed coordinator for *read-only* disposable PostgreSQL audits.

Does not manage migrations, backup/restore, user sessions or payment writes.
Requires an operator-owned local PostgreSQL 16+ fixture with fake billing rows.
"""
from __future__ import annotations
from pathlib import Path
from typing import Callable, Mapping
import hashlib
from .staging_readiness import assess
from .staging_audit import verify_target, StagingRefused

AUDIT_SOURCES = (
    'migrations/0001_foundation.sql',
    'drafts/REVIEW_ONLY_0003_billing_lifecycle.sql',
    'src/prooflayer/foundation/staging_audit.py',
    'src/prooflayer/foundation/staging_boundary.py',
)

def source_manifest(root: Path) -> dict:
    """Only hash fixed allowlisted source paths, never credentials/tenant rows."""
    output = {}
    for path in AUDIT_SOURCES:
        file = root / path
        if not file.is_file() or file.is_symlink():
            raise StagingRefused('required audit source unavailable or symlinked')
        output[path] = hashlib.sha256(file.read_bytes()).hexdigest()
    return output

def evaluate(root: Path, env: Mapping[str, str], *, live: bool = False,
             base_run: Callable | None = None, boundary_run: Callable | None = None) -> dict:
    """Never run live DB checks without readiness, explicit mode and valid target.

    Result is suitable for an evidence report, NOT proof of an actual restore or
    of safety for production use. Real-audit results contain counts only.
    """
    readiness = assess(root, env)
    report = {'phase': 13, 'mode': 'LIVE_READ_ONLY' if live else 'OFFLINE',
              'readiness': readiness['status'], 'readiness_findings': readiness['findings'],
              'live_executed': False, 'status': 'BLOCKED', 'checks': {},
              'limitations': ['No backup/restore, migration, concurrency or live HTTP tests are performed']}
    if readiness['status'] != 'READY_FOR_MANUAL_AUDIT':
        return report
    try:
        report['source_sha256'] = source_manifest(root)
    except (OSError, StagingRefused):
        report['readiness_findings'].append('required fixed source manifest unavailable')
        return report
    if not live:
        report['status'] = 'READY_FOR_OPERATOR_REVIEW'
        return report
    if env.get('PROOFLAYER_PHASE13_LIVE_READ_ONLY') != 'I_AUTHORIZE_READ_ONLY_AUDIT':
        report['readiness_findings'].append('phase13 explicit live read-only authorization missing')
        return report
    try:
        dsn = env['PROOFLAYER_STAGING_DATABASE_URL']
        ack = env['PROOFLAYER_DISPOSABLE_STAGING']
        a, b = verify_target(dsn, ack, env['PROOFLAYER_TEST_TENANT_A'], env['PROOFLAYER_TEST_TENANT_B'])
        if base_run is None:
            from .staging_audit import run as base_run
        if boundary_run is None:
            from .staging_boundary import run as boundary_run
        report['live_executed'] = True
        base = base_run(dsn, ack, a, b)
        report['checks']['rls'] = {'status': base.get('status'),
                                   'findings': list(base.get('findings', [])),
                                   'counts': base.get('checks', {})}
        if base.get('status') != 'PASS':
            report['status'] = 'FAILED_BASE_RLS'
            return report
        boundary = boundary_run(dsn, ack, a, b)
        report['checks']['session_boundaries'] = {
            'status': boundary.get('status'),
            'findings': list(boundary.get('findings', [])),
            'counts': boundary.get('checks', {})}
        report['status'] = 'PASSED_READ_ONLY_AUDITS' if boundary.get('status') == 'PASS' else 'FAILED_SESSION_BOUNDARY'
    except Exception as exc:
        # Intentionally suppress exception details (driver errors may disclose DSN).
        report['status'] = 'REFUSED_OR_UNAVAILABLE'
        report['error_type'] = type(exc).__name__
    return report
