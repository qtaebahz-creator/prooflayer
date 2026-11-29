#!/usr/bin/env python3
"""Phase33 local-only, fail-closed Docker image security evidence gate.

No image pull, no Docker Compose, no PostgreSQL access, no production approval.
Requires explicit --ack-local-scan. Emits fresh Trivy reports and a JSON decision.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REPORT_DIR = ROOT / 'milestones/phase33' / 'local-reports'
IMAGES = {
    'backend': 'prooflayer-phase32-backend:local',
    'proxy': 'prooflayer-phase32-caddy:test',
    'postgres': 'prooflayer-phase32-postgres:test',
}
# These are *local image identities* verified in the Phase32 rehearsal, NOT
# registry manifest digest pins; all changes must be reviewed afresh.
EXPECTED_LOCAL_IDS = {
    'proxy': 'sha256:1341817bfdfb7b5f307b0fd90e9eac569279a0337a2dd10acb0c5353339da783',
    'postgres': 'sha256:9ad08c4276e641ac9bf73b70efdbe83793fc046657ac6ee87266ed0959f76202',
}
KNOWN_CADDY_CVE = 'CVE-2026-116587'
SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')


def analyse(report):
    """Return scanner observations; unknown severity and malformed data fail closed."""
    if not isinstance(report, dict) or not isinstance(report.get('Results'), list) or not report['Results']:
        raise ValueError('Trivy JSON has no Results; not a completed scan')
    counts = {severity: 0 for severity in SEVERITIES}
    findings = []
    for result in report['Results']:
        if not isinstance(result, dict):
            raise ValueError('invalid Trivy result')
        items = result.get('Vulnerabilities') or []
        if not isinstance(items, list):
            raise ValueError('invalid vulnerability collection')
        for vulnerability in items:
            if not isinstance(vulnerability, dict):
                raise ValueError('invalid vulnerability entry')
            severity = vulnerability.get('Severity', 'UNKNOWN')
            if severity not in counts:
                severity = 'UNKNOWN'
            counts[severity] += 1
            findings.append({'id': vulnerability.get('VulnerabilityID', 'UNKNOWN'),
                             'severity': severity,
                             'package': vulnerability.get('PkgName', 'UNKNOWN'),
                             'target': result.get('Target', 'UNKNOWN'),
                             'installed': vulnerability.get('InstalledVersion'),
                             'fixed': vulnerability.get('FixedVersion')})
    return {'counts': counts, 'findings': findings}


def decide(images):
    """Allow only disposable rehearsal with the exact known Caddy risk, never production."""
    reasons = []
    if set(images) != set(IMAGES):
        reasons.append('all three expected image reports are required')
    for role in IMAGES:
        entry = images.get(role, {})
        if not entry.get('scanned') or not entry.get('identity_verified'):
            reasons.append(f'{role}: scan or identity not verified')
    backend = images.get('backend', {}).get('findings', [])
    pg = images.get('postgres', {}).get('findings', [])
    proxy = images.get('proxy', {}).get('findings', [])
    if backend:
        reasons.append('backend: vulnerability findings require review')
    if any(v['severity'] in ('HIGH', 'CRITICAL', 'UNKNOWN') for v in pg):
        reasons.append('postgres: HIGH/CRITICAL/UNKNOWN findings')
    proxy_severe = [v for v in proxy if v['severity'] in ('HIGH', 'CRITICAL', 'UNKNOWN')]
    if len(proxy_severe) != 1 or proxy_severe[0].get('id') != KNOWN_CADDY_CVE or proxy_severe[0]['severity'] != 'HIGH' or proxy_severe[0].get('package') != 'github.com/go-jose/go-jose/v3':
        reasons.append('proxy: expected single documented go-jose/v3 HIGH finding; any deviation blocks staging')
    # Report still requires human review for all MEDIUM/LOW, plus applicability;
    # acceptable for this *isolated* pre-production rehearsal only.
    return {'disposable_rehearsal_gate': 'PASS' if not reasons else 'BLOCKED',
            'production_ready': False,
            'production_gate': 'BLOCKED',
            'blocking_reasons': reasons + [
                'Caddy go-jose/v3 CVE-2026-116587 HIGH remains unremediated',
                'vendor source commits and registry architecture-specific digest pins are not approved',
                'reachability, MEDIUM/LOW findings, deployment secrets and rollback review pending',
                'production backup/restore and formal operator sign-off not completed',
            ]}


def inspect_image(tag):
    proc = subprocess.run(['docker', 'image', 'inspect', tag, '--format', '{{json .Id}}'],
                          capture_output=True, text=True, check=False)
    if proc.returncode:
        raise RuntimeError(f'image unavailable: {tag}; no auto-pull permitted')
    try:
        local_id = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        raise RuntimeError('invalid Docker identity output') from exc
    if not isinstance(local_id, str) or not local_id.startswith('sha256:'):
        raise RuntimeError('invalid Docker image ID')
    return local_id


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ack-local-scan', action='store_true', help='explicit permission to scan only existing local images')
    args = parser.parse_args(argv)
    if not args.ack_local_scan:
        parser.error('explicit --ack-local-scan required')
    if not shutil.which('docker') or not shutil.which('trivy'):
        parser.error('Docker and Trivy CLIs required')
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    images = {}
    errors = []
    for role, tag in IMAGES.items():
        try:
            local_id = inspect_image(tag)
            expected = EXPECTED_LOCAL_IDS.get(role)
            if expected is not None and local_id != expected:
                raise RuntimeError(f'{role}: local image identity changed; expected {expected}; got {local_id}')
            report_path = REPORT_DIR / f'{role}-trivy.json'
            # Never re-use stale JSON as evidence after a failed invocation.
            report_path.unlink(missing_ok=True)
            proc = subprocess.run(['trivy', 'image', '--scanners', 'vuln',
                                   '--severity', 'LOW,MEDIUM,HIGH,CRITICAL',
                                   '--format', 'json', '--output', str(report_path), tag], check=False)
            if proc.returncode or not report_path.is_file():
                raise RuntimeError(f'{role}: Trivy did not complete')
            observation = analyse(json.loads(report_path.read_text(encoding='utf-8')))
            images[role] = {'tag': tag, 'local_image_id': local_id,
                            'identity_verified': True, 'scanned': True, **observation}
            print(f'SCAN {role}: {observation["counts"]}', flush=True)
        except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as exc:
            errors.append(f'{role}: {exc}')
            images[role] = {'tag': tag, 'identity_verified': False, 'scanned': False}
            print(f'BLOCKED {role}: {exc}', file=sys.stderr, flush=True)
    gate = decide(images)
    if errors:
        gate['blocking_reasons'] = errors + gate['blocking_reasons']
        gate['disposable_rehearsal_gate'] = 'BLOCKED'
    evidence = {'phase': 33, 'generated_utc': datetime.now(timezone.utc).isoformat(),
                'scope': 'LOCAL_DISPOSABLE_ONLY', 'images': images, **gate}
    outfile = REPORT_DIR / 'phase33-decision.json'
    outfile.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print('REPORT', outfile, flush=True)
    print('DISPOSABLE_REHEARSAL:', gate['disposable_rehearsal_gate'], flush=True)
    print('PRODUCTION: BLOCKED', flush=True)
    return 0 if gate['disposable_rehearsal_gate'] == 'PASS' else 2


if __name__ == '__main__':
    sys.exit(main())
