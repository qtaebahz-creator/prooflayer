#!/usr/bin/env python3
"""Phase26 read-only direct-dependency inventory and opt-in online vulnerability scan.

Never changes running services, databases, image builds, credentials or source files.
--scan uses installed pip-audit and online advisory services; scan failures are NOT PASS.
The direct pins are NOT a transitive dependency lock and contain no artifact hashes.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
DIRECT = ROOT/'milestones/phase26'/'requirements-direct-pinned.txt'
DOCKER = ROOT/'milestones/phase23'/'Dockerfile.backend'
CANDIDATE = ROOT/'milestones/phase26'/'Dockerfile.backend.REVIEW_ONLY'
REQUIRED = {'cryptography':'50.0.2','psycopg':'3.3.8','psycopg-binary':'3.3.8'}


def evaluate_inventory(requirements: str, dockerfile: str, candidate: str) -> dict:
    entries={}
    parse_errors=[]
    for line in requirements.splitlines():
        val=line.split('#',1)[0].strip()
        if not val: continue
        m=re.fullmatch(r'([a-zA-Z0-9_-]+)==([a-zA-Z0-9.!+_-]+)',val)
        if not m:
            parse_errors.append('invalid_requirement_line')
            continue
        key=m.group(1).lower().replace('_','-')
        if key in entries: parse_errors.append('duplicate_package')
        entries[key]=m.group(2)
    checks = {
      'expected_direct_packages_pinned': entries == REQUIRED and not parse_errors,
      'no_mutable_git_or_http_references': not re.search(r'(?im)^\s*(?:git\+|https?://|--extra-index|--index-url)',requirements),
      'production_compose_dockerfile_unchanged': 'pip install' in dockerfile and 'cryptography>=42,<51' in dockerfile and 'psycopg[binary]>=3.2,<3.4' in dockerfile,
      'candidate_image_is_review_only': 'REVIEW ONLY' in candidate and 'COPY milestones/phase26/requirements-direct-pinned.txt' in candidate,
      'candidate_base_digest_not_fabricated': 'FROM python:3.12-slim' in candidate and '@sha256:' not in candidate,
      'candidate_pip_check': 'python -m pip check' in candidate,
      'candidate_does_not_disable_tls_validation': '--trusted-host' not in candidate and 'PIP_TRUSTED_HOST' not in candidate,
      'no_automatic_pip_upgrade_or_fix': '--upgrade' not in candidate and '--fix' not in candidate,
    }
    blockers=[k for k,ok in checks.items() if not ok]
    return {'status': 'BLOCKED' if blockers else 'DIRECT_PIN_BASELINE_PASS_CVE_SCAN_PENDING_NOT_PRODUCTION_READY',
            'checks': checks, 'blockers': blockers,
            'direct_versions': dict(sorted(entries.items())),
            'limitations': [
               'Exact direct pins are a candidate only: NOT a complete resolved dependency lock, no wheel hashes.',
               'No complete verified base-image digest is available. Review-only candidate is NOT base-image locked.',
               'Current running test Dockerfile and Compose intentionally unchanged.',
               'No known-vulnerability verdict until an online scan completes successfully.',
               'Docker base image OS packages and OCI images NOT scanned.',
               'Persistent staging, secret management, external backups and billing approval still pending.']}


def parse_audit_json(data: str) -> dict:
    obj=json.loads(data)
    if not isinstance(obj,dict) or not isinstance(obj.get('dependencies'),list):
        raise ValueError('invalid audit document')
    deps=obj['dependencies']
    vulns=[]
    for dep in deps:
        for v in dep.get('vulns',[]):
            vulns.append({'package':str(dep.get('name',''))[:80],
                          'version':str(dep.get('version',''))[:80],
                          'id':str(v.get('id',''))[:100],
                          'fix_versions':[str(x)[:60] for x in v.get('fix_versions',[])][:15]})
    return {'packages_examined':len(deps), 'known_vulnerabilities':vulns}


def run_scan(path: Path) -> dict:
    cmd=[sys.executable, '-m', 'pip_audit', '--no-deps', '-r', str(path),
         '--format', 'json', '--progress-spinner', 'off']
    try:
        r=subprocess.run(cmd,capture_output=True,text=True,timeout=150)
    except (OSError,subprocess.TimeoutExpired):
        return {'status':'SCAN_ERROR','reason':'audit command unavailable or timed out'}
    # pip-audit returns 0 if clean, 1 if findings. Dependency-resolution/network errors may also
    # yield 1, so require well-formed output; otherwise FAIL CLOSED.
    try:
        result=parse_audit_json(r.stdout)
    except (ValueError,TypeError,KeyError):
        return {'status':'SCAN_ERROR','reason':'pip-audit missing, offline, or returned invalid audit JSON'}
    if r.returncode not in (0,1):
        return {'status':'SCAN_ERROR','reason':'audit process did not complete successfully'}
    if result['known_vulnerabilities']:
        return {'status':'VULNERABILITIES_FOUND','scope':'direct pinned versions only',**result}
    if r.returncode != 0:
        return {'status':'SCAN_ERROR','reason':'nonzero exit code without vulnerability details'}
    return {'status':'NO_KNOWN_VULNERABILITIES_IN_DIRECT_PINS_AT_SCAN_TIME',
            'scope':'direct pinned versions only',**result}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scan',action='store_true',help='Opt in to current PyPI advisory lookup; requires pip-audit installed and network')
    parser.add_argument('--output',type=Path, help='Optional local sanitized report file')
    args=parser.parse_args(argv)
    try:
        report=evaluate_inventory(DIRECT.read_text(encoding='utf8'),
                                  DOCKER.read_text(encoding='utf8'),
                                  CANDIDATE.read_text(encoding='utf8'))
    except OSError:
        report={'status':'BLOCKED','checks':{},'blockers':['required_file_missing']}
    if args.scan and not report.get('blockers'):
        report['advisory_scan']=run_scan(DIRECT)
    else:
        report['advisory_scan']={'status':'NOT_RUN'}
    report['production_ready']=False
    result=json.dumps(report,ensure_ascii=False,indent=2)
    if args.output: args.output.write_text(result+'\n',encoding='utf-8')
    print(result)
    if report.get('blockers'): return 1
    if args.scan and report['advisory_scan']['status'] not in ('NO_KNOWN_VULNERABILITIES_IN_DIRECT_PINS_AT_SCAN_TIME',):
        return 2
    return 0

if __name__=='__main__':
    sys.exit(main())
