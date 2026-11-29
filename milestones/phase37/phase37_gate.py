#!/usr/bin/env python3
"""Fail-closed local security gate for a disposable Phase37 Nginx candidate."""
from __future__ import annotations
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
TAG = 'prooflayer-phase37-nginx:test'
OUT = ROOT / 'milestones/phase37/local-reports/phase37-decision.json'
REQUIRED_CONFIG = (
    'listen 8443 ssl;',
    'ssl_protocols TLSv1.2 TLSv1.3;',
    'ssl_session_tickets off;',
    'ssl_certificate /etc/caddy/certs/cert.pem;',
    'ssl_certificate_key /etc/caddy/certs/key.pem;',
    'proxy_pass http://backend:8090;',
    'proxy_set_header Host localhost:18443;',
    'proxy_set_header X-Forwarded-For $remote_addr;',
    'proxy_set_header Forwarded "";',
)

def execute(args):
    result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError('command failed: ' + repr(args) + ' ' + result.stderr[:400])
    return result.stdout

def validate_conf(conf):
    for token in REQUIRED_CONFIG:
        if token not in conf:
            raise ValueError('unsafe/missing Nginx directive: ' + token)
    if '$proxy_add_x_forwarded_for' in conf:
        raise ValueError('untrusted forwarded-for chain')
    return True

def evaluate_report(report):
    if not isinstance(report, dict) or not isinstance(report.get('Results'), list) or not report['Results']:
        raise ValueError('Trivy report missing Results')
    findings = []
    for result in report['Results']:
        if not isinstance(result, dict):
            raise ValueError('invalid Trivy result')
        vulnerabilities = result.get('Vulnerabilities')
        if vulnerabilities is not None and not isinstance(vulnerabilities, list):
            raise ValueError('invalid vulnerability listing')
        for record in vulnerabilities or []:
            if not isinstance(record, dict) or not record.get('VulnerabilityID'):
                raise ValueError('unidentified vulnerability')
            sev = record.get('Severity', 'UNKNOWN')
            if sev not in ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'):
                raise ValueError('unexpected severity')
            findings.append({'id': record['VulnerabilityID'], 'severity': sev})
    if any(f['severity'] in ('HIGH','CRITICAL','UNKNOWN') for f in findings):
        raise RuntimeError('HIGH/CRITICAL/UNKNOWN vulnerability: rejected')
    return findings

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ack-disposable', action='store_true')
    parser.add_argument('--ack-local-scan', action='store_true')
    a = parser.parse_args(argv)
    if not a.ack_disposable or not a.ack_local_scan:
        parser.error('both --ack-disposable and --ack-local-scan required')
    result = {'phase':37, 'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'image':TAG, 'image_id':None, 'scan':'BLOCKED', 'runtime':'NOT_RUN',
              'production':'BLOCKED', 'production_ready':False, 'risks':[], 'errors':[]}
    try:
        cfg = (ROOT/'milestones/phase37/nginx.conf').read_text(encoding='utf-8')
        validate_conf(cfg)
        result['config_sha256'] = hashlib.sha256(cfg.encode('utf-8')).hexdigest()
        before = execute(['docker','image','inspect',TAG,'--format','{{.Id}}']).strip()
        if not re.fullmatch(r'sha256:[0-9a-f]{64}', before):
            raise RuntimeError('invalid local Docker image identity')
        result['image_id'] = before
        report = json.loads(execute(['trivy','image','--scanners','vuln','--format','json',TAG]))
        result['risks'] = evaluate_report(report)
        result['scan'] = 'PASS'
        print('PASS PHASE37_NGINX_SECURITY_GATE', flush=True)
        subprocess.run([sys.executable, str(ROOT/'scripts/run-phase36-nginx-regression.py'),
                        '--ack-disposable', '--phase37-nginx-candidate',
                        '--phase37-nginx-sha256',before], cwd=ROOT, check=True)
        after = execute(['docker','image','inspect',TAG,'--format','{{.Id}}']).strip()
        if after != before:
            raise RuntimeError('candidate image changed during rehearsal')
        result['runtime'] = 'PASS'
    except (RuntimeError,ValueError,OSError,subprocess.CalledProcessError,json.JSONDecodeError) as exc:
        result['errors'].append(str(exc))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('PHASE37_SECURITY:',result['scan'])
    print('PHASE37_RUNTIME:',result['runtime'])
    print('PRODUCTION:',result['production'])
    print('REPORT:',OUT)
    return 0 if result['scan']=='PASS' and result['runtime']=='PASS' else 2

if __name__ == '__main__':
    sys.exit(main())
