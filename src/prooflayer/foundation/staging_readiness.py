"""Side-effect-free readiness assessment before disposable Postgres integration testing.

This module NEVER connects to a database and NEVER records secrets.
"""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from .staging_audit import verify_target, StagingRefused

REQUIRED_FILES = ('migrations/0001_foundation.sql',
                  'scripts/audit-rls-session-boundaries.py',
                  'scripts/audit-disposable-postgres.py')


def assess(root: Path, config: Mapping[str, str]) -> dict:
    findings: list[str] = []
    for rel in REQUIRED_FILES:
        if not (root / rel).is_file():
            findings.append(f'missing required project file: {rel}')
    try:
        verify_target(config.get('PROOFLAYER_STAGING_DATABASE_URL', ''),
                      config.get('PROOFLAYER_DISPOSABLE_STAGING', ''),
                      config.get('PROOFLAYER_TEST_TENANT_A', ''),
                      config.get('PROOFLAYER_TEST_TENANT_B', ''))
    except (StagingRefused, ValueError):
        findings.append('staging database URL, consent, or tenant IDs do not meet safeguards')
    if config.get('PROOFLAYER_RESTORE_REHEARSAL_CONFIRMED') != 'YES':
        findings.append('independent restore rehearsal not confirmed')
    if config.get('PROOFLAYER_BACKUP_VERIFIED') != 'YES':
        findings.append('disposable fixture backup verification not confirmed')
    if config.get('PROOFLAYER_FIXTURES_CONFIRMED') != 'YES':
        findings.append('two fictional tenants and billing rows not confirmed')
    return {'status': 'READY_FOR_MANUAL_AUDIT' if not findings else 'BLOCKED',
            'findings': findings, 'checks_count': len(REQUIRED_FILES)+4,
            'note': 'Self-attested checklist only; no database connection or backup validation performed'}
