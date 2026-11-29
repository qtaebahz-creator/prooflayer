#!/usr/bin/env python3
"""Isolated disaster recovery gate, no production approval."""
from __future__ import annotations
import argparse, datetime, hashlib, json, re, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
TAG='prooflayer-phase40-nginx:test'
OUT=ROOT/'milestones/phase40/local-reports/phase40-decision.json'
BASE_RE=r'^nginx:stable-alpine@sha256:[0-9a-f]{64}$'

def check_base_ref(value):
    if not isinstance(value,str) or not re.fullmatch(BASE_RE,value):
        raise ValueError('full nginx:stable-alpine@sha256 digest is mandatory')
    return value

def evaluate_report(report):
    if not isinstance(report,dict) or not isinstance(report.get('Results'),list) or not report['Results']:
        raise ValueError('missing Trivy result sets')
    seen=[]
    for entry in report['Results']:
        if not isinstance(entry,dict):raise ValueError('malformed Trivy result')
        vulnerabilities=entry.get('Vulnerabilities')
        if vulnerabilities is not None and not isinstance(vulnerabilities,list):
            raise ValueError('malformed Trivy vulnerabilities')
        for x in vulnerabilities or []:
            if not isinstance(x,dict) or not x.get('VulnerabilityID'):
                raise ValueError('missing vulnerability identity')
            sev=x.get('Severity','UNKNOWN')
            if sev not in ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'):
                raise ValueError('unknown severity')
            seen.append({'id':x['VulnerabilityID'],'severity':sev})
    if any(x['severity'] in ('CRITICAL','HIGH','UNKNOWN') for x in seen):
        raise ValueError('disallowed severity in nginx image')
    return seen

def cmd(args):
    p=subprocess.run(args,cwd=ROOT,capture_output=True,text=True)
    if p.returncode:raise RuntimeError('command failed: '+str(args)+' '+p.stderr[:500])
    return p.stdout.strip()

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ack-disposable',action='store_true')
    p.add_argument('--ack-local-scan',action='store_true')
    a=p.parse_args(argv)
    if not(a.ack_disposable and a.ack_local_scan):
        p.error('both explicit acknowledgements are required')
    result={'phase':40,'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'image':TAG,'image_id':None,'base_ref':None,'scan':'BLOCKED',
            'runtime':'NOT_RUN','production':'BLOCKED','production_ready':False,
            'findings':[],'errors':[],'container_recovery':'NOT_RUN','scratch_restore':'NOT_RUN'}
    try:
        base=cmd(['docker','image','inspect',TAG,'--format',
                  '{{index .Config.Labels "org.prooflayer.phase40.base-ref"}}'])
        check_base_ref(base)
        result['base_ref']=base
        before=cmd(['docker','image','inspect',TAG,'--format','{{.Id}}'])
        if not re.fullmatch(r'sha256:[0-9a-f]{64}',before):
            raise RuntimeError('invalid candidate image identity')
        result['image_id']=before
        report=json.loads(cmd(['trivy','image','--scanners','vuln','--format','json',TAG]))
        result['findings']=evaluate_report(report)
        result['scan']='PASS'
        print('PASS PHASE40_PINNED_BASE_AND_TRIVY',flush=True)
        runtime=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase36-nginx-regression.py'),
                        '--ack-disposable','--phase40-dr-rehearsal',
                        '--phase40-nginx-sha256',before],cwd=ROOT,
                        capture_output=True,text=True)
        print(runtime.stdout,flush=True)
        if runtime.returncode:
            raise RuntimeError('Phase40 disposable integration failed: '+runtime.stderr[-1500:])
        for proof in ('PASS PHASE40_OFF_CONTAINER_ARCHIVE_AND_INTEGRITY',
                      'PASS PHASE40_CONTAINERS_RECOVERED',
                      'PASS PHASE40_SCRATCH_DB_DESTROY_RESTORE_RLS'):
            if proof not in runtime.stdout:
                raise RuntimeError('required Phase40 runtime evidence missing: '+proof)
        after=cmd(['docker','image','inspect',TAG,'--format','{{.Id}}'])
        if before!=after:raise RuntimeError('candidate image changed during rehearsal')
        metrics_lines=[line[len('PHASE40_DR_METRICS '):] for line in runtime.stdout.splitlines()
                       if line.startswith('PHASE40_DR_METRICS ')]
        if len(metrics_lines)!=1:
            raise RuntimeError('missing or ambiguous DR observations')
        result['observations']=json.loads(metrics_lines[0])
        result['runtime']='PASS'
        result['container_recovery']='PASS'
        result['scratch_restore']='PASS'
    except (ValueError,RuntimeError,OSError,subprocess.CalledProcessError,json.JSONDecodeError) as exc:
        result['errors'].append(str(exc))
    OUT.parent.mkdir(parents=True,exist_ok=True)
    OUT.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf8')
    print('PHASE40_SCAN:',result['scan'])
    print('PHASE40_RUNTIME:',result['runtime'])
    print('PRODUCTION:',result['production'])
    print('REPORT:',OUT)
    return 0 if result['scan']=='PASS' and result['runtime']=='PASS' else 2
if __name__=='__main__':sys.exit(main())
