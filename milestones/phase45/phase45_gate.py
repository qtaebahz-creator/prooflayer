#!/usr/bin/env python3
"""Phase45 release governance, with optional fresh disposable Phase44 integration."""
from __future__ import annotations
import argparse,datetime,json,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'milestones/phase45'))
from release import CRITICAL,OPEN_BLOCKERS,check_manifest,check_image,check_phase44_report
MANIFEST=ROOT/'milestones/phase45/source-manifest.json'
REPORT=ROOT/'milestones/phase45/local-reports/phase45-decision.json'
TAG='prooflayer-phase43-nginx:test'

def command(argv):
    r=subprocess.run(argv,cwd=ROOT,capture_output=True,text=True)
    if r.returncode:raise RuntimeError('failed: '+' '.join(argv)+' :: '+r.stderr[-1200:])
    return r.stdout

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ack-disposable',action='store_true')
    p.add_argument('--ack-local-scan',action='store_true')
    p.add_argument('--run-disposable',action='store_true')
    a=p.parse_args(argv)
    if not (a.ack_disposable and a.ack_local_scan):p.error('two explicit acknowledgement flags required')
    d={'phase':45,'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
       'source':'NOT_RUN','image':'NOT_RUN','scan':'NOT_RUN','fresh_phase44':'NOT_RUN',
       'evidence':'BLOCKED','production':'BLOCKED','production_ready':False,
       'open_production_blockers':list(OPEN_BLOCKERS),'errors':[]}
    try:
        check_manifest(ROOT,json.loads(MANIFEST.read_text(encoding='utf8')))
        d['source']='PASS'; print('PASS PHASE45_SOURCE_MANIFEST',flush=True)
        inspected=check_image(json.loads(command(['docker','image','inspect',TAG])))
        d['image']='PASS';d['image_id']=inspected['id'];d['base_ref']=inspected['base']
        print('PASS PHASE45_NONROOT_IMAGE_IDENTITY',flush=True)
        sys.path.insert(0,str(ROOT/'milestones/phase43'))
        from phase43_gate import validate_trivy
        d['findings']=validate_trivy(json.loads(command(['trivy','image','--scanners','vuln','--format','json',TAG])))
        d['scan']='PASS';print('PASS PHASE45_TRIVY_GATE',flush=True)
        if a.run_disposable:
            print('RUNNING FRESH PHASE44 DISPOSABLE INTEGRATION',flush=True)
            outcome=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase44-disposable.py'),
                                   '--ack-disposable','--ack-local-scan'],cwd=ROOT,capture_output=True,text=True)
            print(outcome.stdout[-7000:],flush=True)
            if outcome.returncode:raise RuntimeError('Phase44 disposable integration failed: '+outcome.stderr[-1200:])
            evidence=json.loads((ROOT/'milestones/phase44/local-reports/phase44-decision.json').read_text(encoding='utf8'))
            check_phase44_report(evidence,inspected['id'])
            # Do not trust just the report: require exit code AND messages from this fresh run.
            for marker in ('PASS PHASE44_ROOTLESS_TLS_ROTATION','PASS PHASE44_TLS_ROLLBACK',
                           'PASS PHASE44_SECRET_PERMISSIONS_AND_REDACTION',
                           'PASS PHASE32_DISPOSABLE_BACKUP_RESTORE_RLS','PHASE44_RUNTIME: PASS'):
                if marker not in outcome.stdout:raise RuntimeError('missing fresh runtime marker: '+marker)
            if command(['docker','image','inspect',TAG,'--format','{{.Id}}']).strip()!=inspected['id']:
                raise RuntimeError('image changed during fresh integration')
            d['fresh_phase44']='PASS';d['evidence']='PASS'
            print('PASS PHASE45_FRESH_PHASE44_EVIDENCE',flush=True)
    except (ValueError,RuntimeError,OSError,KeyError,TypeError,json.JSONDecodeError) as e:
        d['errors'].append(str(e))
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    REPORT.write_text(json.dumps(d,indent=2,ensure_ascii=False)+'\n',encoding='utf8')
    print('PHASE45_EVIDENCE:',d['evidence']);print('PRODUCTION: BLOCKED');print('REPORT:',REPORT)
    return 0 if d['evidence']=='PASS' else 2
if __name__=='__main__':sys.exit(main())
