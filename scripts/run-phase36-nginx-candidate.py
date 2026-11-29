#!/usr/bin/env python3
"""Research-only Nginx alternative, never production approval."""
from __future__ import annotations
import argparse, datetime, json, pathlib, re, subprocess, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
TAG='prooflayer-phase36-nginx:test'
OUT=ROOT/'milestones/phase36-nginx/local-reports/nginx-candidate-decision.json'

def cmd(args):
    p=subprocess.run(args, cwd=ROOT, capture_output=True,text=True)
    if p.returncode: raise RuntimeError('command failed: '+str(args)+': '+p.stderr[:500])
    return p.stdout

def evaluate_report(report):
    if not isinstance(report,dict) or not isinstance(report.get('Results'),list) or not report['Results']:
        raise ValueError('missing Trivy vulnerability scan results')
    found=[]
    for item in report['Results']:
        if not isinstance(item,dict):raise ValueError('invalid Trivy result')
        for v in item.get('Vulnerabilities') or []:
            if not isinstance(v,dict) or not v.get('VulnerabilityID'):
                raise ValueError('invalid vulnerability record')
            sev=v.get('Severity','UNKNOWN')
            if sev not in ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'):
                raise ValueError('invalid severity')
            found.append((v['VulnerabilityID'],sev))
    return found,not any(sev in ('HIGH','CRITICAL','UNKNOWN') for _,sev in found)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ack-disposable',action='store_true')
    p.add_argument('--ack-local-scan',action='store_true')
    a=p.parse_args()
    if not (a.ack_disposable and a.ack_local_scan):p.error('both flags required')
    outcome={'phase':'36-nginx-candidate','utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
             'image':TAG,'image_id':'','scan':'BLOCKED','runtime':'NOT_RUN',
             'production':'BLOCKED','production_ready':False,'reasons':[]}
    try:
        digest=cmd(['docker','image','inspect',TAG,'--format','{{.Id}}']).strip()
        if not re.fullmatch(r'sha256:[0-9a-f]{64}',digest):raise RuntimeError('invalid image ID')
        outcome['image_id']=digest
        report=json.loads(cmd(['trivy','image','--scanners','vuln','--format','json',TAG]))
        findings,ok=evaluate_report(report)
        outcome['findings']=[{'cve':id,'severity':sev} for id,sev in findings]
        if not ok:raise RuntimeError('HIGH/CRITICAL/UNKNOWN findings: staging rejected')
        outcome['scan']='PASS'
        print('PASS PHASE36_NGINX_LOCAL_SCAN_AND_CONFIG',flush=True)
        subprocess.run([sys.executable,str(ROOT/'scripts/run-phase36-nginx-regression.py'),
                        '--ack-disposable','--phase36-nginx-candidate',
                        '--phase36-nginx-sha256',digest],cwd=ROOT,check=True)
        outcome['runtime']='PASS'
    except (RuntimeError,ValueError,OSError,subprocess.CalledProcessError,json.JSONDecodeError) as exc:
        outcome['reasons'].append(str(exc))
    OUT.parent.mkdir(parents=True,exist_ok=True)
    OUT.write_text(json.dumps(outcome,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('NGINX_SCAN:',outcome['scan'])
    print('DISPOSABLE_RUNTIME:',outcome['runtime'])
    print('PRODUCTION: BLOCKED')
    print('REPORT:',OUT)
    return 0 if outcome['scan']=='PASS' and outcome['runtime']=='PASS' else 2
if __name__=='__main__':sys.exit(main())
