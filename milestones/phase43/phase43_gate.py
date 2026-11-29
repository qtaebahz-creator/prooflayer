#!/usr/bin/env python3
"""Research-only Phase43 rootless HTTPS gate; production never approved."""
from __future__ import annotations
import argparse, datetime, json, re, subprocess, sys
from pathlib import Path
from security import require_image, require_source
ROOT=Path(__file__).resolve().parents[2]
TAG='prooflayer-phase43-nginx:test'
OUT=ROOT/'milestones/phase43/local-reports/phase43-decision.json'

def cmd(args):
    p=subprocess.run(args,cwd=ROOT,text=True,capture_output=True)
    if p.returncode:raise RuntimeError('command failed: '+' '.join(args)+'; '+p.stderr[-1200:])
    return p.stdout

def validate_trivy(data):
    if not isinstance(data,dict) or not isinstance(data.get('Results'),list) or not data['Results']:
        raise ValueError('Trivy result sets missing')
    found=[]
    for result in data['Results']:
        if not isinstance(result,dict):raise ValueError('malformed Trivy result')
        vulns=result.get('Vulnerabilities') or []
        if not isinstance(vulns,list):raise ValueError('malformed vulnerabilities')
        for vuln in vulns:
            severity=vuln.get('Severity','UNKNOWN')
            if severity not in ('LOW','MEDIUM','HIGH','CRITICAL','UNKNOWN') or not vuln.get('VulnerabilityID'):
                raise ValueError('malformed vulnerability finding')
            found.append({'id':vuln['VulnerabilityID'],'severity':severity})
    if any(v['severity'] in ('HIGH','CRITICAL','UNKNOWN') for v in found):
        raise ValueError('Trivy prohibited severity')
    return found

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ack-disposable',action='store_true')
    p.add_argument('--ack-local-scan',action='store_true')
    a=p.parse_args(argv)
    if not (a.ack_disposable and a.ack_local_scan):p.error('two acknowledgement flags required')
    report={'phase':43,'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'source':'NOT_RUN','image':'NOT_RUN','scan':'NOT_RUN','runtime':'NOT_RUN',
            'production':'BLOCKED','production_ready':False,'errors':[],'findings':[]}
    try:
        require_source(ROOT);report['source']='PASS';print('PASS PHASE43_STATIC_ROOTLESS_TLS_POLICY',flush=True)
        image_info=json.loads(cmd(['docker','image','inspect',TAG]))
        image_id,base=require_image(image_info)
        report['image_id']=image_id;report['base_ref']=base;report['image']='PASS'
        print('PASS PHASE43_NONROOT_IMAGE_IDENTITY',flush=True)
        report['findings']=validate_trivy(json.loads(cmd(['trivy','image','--scanners','vuln','--format','json',TAG])))
        report['scan']='PASS';print('PASS PHASE43_TRIVY_GATE',flush=True)
        run=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase43-rootless-regression.py'),
              '--ack-disposable','--phase43-rootless-https','--phase43-image-sha256',image_id],
              cwd=ROOT,capture_output=True,text=True)
        print(run.stdout,flush=True)
        if run.returncode:
            raise RuntimeError('Phase43 disposable HTTPS integration failed: '+run.stderr[-1500:])
        required=('PASS PHASE43_PRIVATE_KEY_STAGED_IN_ISOLATED_VOLUME',
                  'PASS PHASE43_COMPOSE_NO_HOST_CERT_MOUNT',
                  'PASS PHASE43_NONROOT_TLS_KEY_AND_RUNTIME_POLICY',
                  'PASS PHASE32_DISPOSABLE_TENANT_AUTH_HTTPS',
                  'PASS PHASE32_DISPOSABLE_BACKUP_RESTORE_RLS',
                  'PASS PHASE43_NONROOT_TLS_LOG_REDACTION',
                  'PASS PHASE43_ROOTLESS_TENANT_AUTH_BACKUP_RLS_MONITORING')
        for evidence in required:
            if evidence not in run.stdout:raise RuntimeError('missing runtime evidence: '+evidence)
        if cmd(['docker','image','inspect',TAG,'--format','{{.Id}}']).strip()!=image_id:
            raise RuntimeError('image identity changed during regression')
        report['runtime']='PASS'
    except (ValueError,RuntimeError,OSError,KeyError,IndexError,json.JSONDecodeError) as ex:
        report['errors'].append(str(ex))
    OUT.parent.mkdir(parents=True,exist_ok=True)
    OUT.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf8')
    print('PHASE43_SCAN:',report['scan'])
    print('PHASE43_RUNTIME:',report['runtime'])
    print('PRODUCTION: BLOCKED')
    print('REPORT:',OUT)
    return 0 if report['scan']=='PASS' and report['runtime']=='PASS' else 2
if __name__=='__main__':sys.exit(main())
