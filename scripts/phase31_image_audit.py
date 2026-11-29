#!/usr/bin/env python3
"""Phase31 local-image security evidence; no production service is started.

Scans the locally built backend image and vendor-supplied Caddy/PostgreSQL
images individually. Does not claim that a clean backend clears other images.
Trivy JSON outputs remain local and should be reviewed before disclosure.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
IMAGES = {
    'backend': 'prooflayer-phase31-backend:local',
    'proxy': 'caddy:2.11.9-alpine',
    'postgres': 'postgres:16.15-alpine',
}


def counts(report):
    result = {k: 0 for k in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN')}
    for item in report.get('Results', []):
        for v in item.get('Vulnerabilities') or []:
            result[v.get('Severity', 'UNKNOWN')] = result.get(v.get('Severity', 'UNKNOWN'), 0) + 1
    return result


def repository_digests(name):
    p = subprocess.run(['docker', 'image', 'inspect', '--format', '{{json .RepoDigests}}', name],
                       capture_output=True, text=True, check=False)
    if p.returncode:
        return None
    try:
        values = json.loads(p.stdout.strip())
    except (json.JSONDecodeError, ValueError):
        return None
    return values if isinstance(values, list) else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', default='milestones/phase31/local-reports')
    args = parser.parse_args(argv)
    for executable in ('docker', 'trivy'):
        if not shutil.which(executable):
            parser.error(f'{executable} is required')
    output_dir = (ROOT / args.output_dir).resolve()
    # Prevent accidental writing reports into arbitrary absolute/parent paths.
    if output_dir != (ROOT / 'milestones/phase31/local-reports').resolve():
        parser.error('reports must be written only to milestones/phase31/local-reports')
    output_dir.mkdir(parents=True, exist_ok=True)
    summary = {'images': {}, 'backend_zero_findings': False,
               'vendor_images_review_required': True,
               'digest_pin_gate': 'NOT_COMPLETE: Compose images are tags, not verified digest pins'}
    had_error = False
    for role, ref in IMAGES.items():
        path = output_dir / f'{role}-trivy.json'
        print(f'SCANNING {role}: {ref}', flush=True)
        proc = subprocess.run(['trivy', 'image', '--scanners', 'vuln',
                               '--severity', 'LOW,MEDIUM,HIGH,CRITICAL',
                               '--format', 'json', '--output', str(path), ref], check=False)
        if proc.returncode or not path.is_file():
            print(f'ERROR {role}: Trivy scan did not complete', file=sys.stderr)
            summary['images'][role] = {'image': ref, 'scan_completed': False}
            had_error = True
            continue
        try:
            report = json.loads(path.read_text(encoding='utf-8'))
        except (json.JSONDecodeError, OSError):
            print(f'ERROR {role}: malformed Trivy JSON', file=sys.stderr)
            summary['images'][role] = {'image': ref, 'scan_completed': False}
            had_error = True
            continue
        finding_counts = counts(report)
        summary['images'][role] = {'image': ref, 'scan_completed': True,
                                   'findings': finding_counts,
                                   'repo_digests': repository_digests(ref)}
        print('RESULT', role, finding_counts, flush=True)
        if role == 'backend':
            summary['backend_zero_findings'] = sum(finding_counts.values()) == 0
    (output_dir / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf-8')
    print('REPORT', output_dir / 'summary.json', flush=True)
    if had_error:
        return 2
    if not summary['backend_zero_findings']:
        print('BLOCKED: backend has findings; inspect report', file=sys.stderr)
        return 1
    print('PASS PHASE31_BACKEND_SCAN_ZERO; vendor images remain separately reviewable')
    print('BLOCKED_PRODUCTION_DIGEST_PIN_AND_VENDOR_REVIEW')
    return 0


if __name__ == '__main__':
    sys.exit(main())
