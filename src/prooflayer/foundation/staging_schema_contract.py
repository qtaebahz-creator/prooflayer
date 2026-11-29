"""Offline-only structural review of reconstructed SQL (not a SQL parser).

Fails closed on missing expected features and dangerous DDL. It does NOT
establish that migrations are executable or production compatible.
"""
from __future__ import annotations
from pathlib import Path
import re
import hashlib

BASE = 'migrations/0001_foundation.sql'
DRAFT = 'drafts/REVIEW_ONLY_0003_billing_lifecycle.sql'

class ContractMismatch(ValueError):
    pass


def _read(root: Path, relative: str) -> str:
    p = root / relative
    if not p.is_file() or p.is_symlink() or p.stat().st_size > 1024 * 1024:
        raise ContractMismatch('required SQL source not found, symlinked or oversized')
    return p.read_text(encoding='utf-8')


def _normalized(sql: str) -> str:
    # Strip SQL comments (not a full parser; acceptable only for advisory checks).
    sql = re.sub(r'--[^\n]*', '', sql)
    sql = re.sub(r'/\*.*?\*/', '', sql, flags=re.S)
    return re.sub(r'\s+', ' ', sql).lower()


def review(root: Path) -> dict:
    """No database connectivity and no statements executed."""
    base = _read(root, BASE)
    draft = _read(root, DRAFT)
    b, d = _normalized(base), _normalized(draft)
    required_base = {
        'tenants parent key': r'create table if not exists tenants\s*\(\s*id uuid primary key',
        'users tenant composite uniqueness': r'users\s*\(.*?unique\s*\(tenant_id, id\)',
        'tenant session setting': r"current_setting\s*\(\s*'app\.tenant_id'",
        'rls function': r'create or replace function prooflayer_current_tenant_id\s*\(',
    }
    required_draft = {
        'plan key': r'create table billing_plans\s*\(\s*code text primary key',
        'subscriptions table': r'create table tenant_subscriptions\s*\(',
        'lifecycle events table': r'create table billing_lifecycle_events\s*\(',
        'single current per tenant': r'create unique index tenant_subscriptions_single_current\s+on tenant_subscriptions\s*\(tenant_id\) where is_current\s*=\s*true',
        'tenant-specific event linkage': r'foreign key\s*\(tenant_id, subscription_id\)\s*references tenant_subscriptions\s*\(tenant_id, subscription_id\)',
        'tenant-specific actor linkage': r'foreign key\s*\(tenant_id, actor_user_id\)\s*references users\s*\(tenant_id, id\)',
        'unique idempotency per tenant': r'unique\s*\(tenant_id, idempotency_key\)',
        'forced subscription RLS': r'alter table tenant_subscriptions force row level security',
        'forced events RLS': r'alter table billing_lifecycle_events force row level security',
        'subscription access policy': r'create policy tenant_subscriptions_tenant_isolation on tenant_subscriptions',
        'event access policy': r'create policy billing_lifecycle_events_tenant_isolation on billing_lifecycle_events',
        'tenant scope in access policy': r'using\s*\(tenant_id\s*=\s*prooflayer_current_tenant_id\(\)\)\s*with check',
    }
    unsafe = {
        'destructive statement': r'\b(drop\s+(?:table|database|schema)|truncate\s+|delete\s+from|alter\s+table\s+\w+\s+disable\s+row\s+level\s+security)\b',
        'privileged roles': r'\b(bypassrls|superuser)\b',
        'external execution': r'\b(copy\s+.*?\s+program|\\copy|dblink\s*\()'
    }
    findings = []
    for name, pattern in required_base.items():
        if not re.search(pattern,b): findings.append('base missing: '+name)
    for name, pattern in required_draft.items():
        if not re.search(pattern,d): findings.append('draft missing: '+name)
    for name, pattern in unsafe.items():
        if re.search(pattern,d): findings.append('draft unsafe: '+name)
    # Guard the known benign non-tenant-wide billing_plans exception: it must be
    # strictly a non-user-specific catalog, not acquire tenant_id without RLS.
    plan = d.split('create table billing_plans',1)[-1].split('create table tenant_subscriptions',1)[0]
    if re.search(r'\b(?:tenant_id|user_id|password|token_hash)\b',plan):
        findings.append('billing_plans contains tenant-sensitive fields: review RLS')
    return {'phase':14,'status':'PASS_STATIC_ONLY' if not findings else 'FAIL_STATIC',
            'findings':findings,'checks':len(required_base)+len(required_draft)+len(unsafe)+1,
            'sha256':{BASE:hashlib.sha256(base.encode()).hexdigest(),DRAFT:hashlib.sha256(draft.encode()).hexdigest()},
            'limitations':['Regex-based static guard, not a PostgreSQL SQL parser',
                           'No migration applied, RLS exercised, live concurrency checked, or restore performed',
                           'Reconstructed draft is NOT the original historical billing migration']}
