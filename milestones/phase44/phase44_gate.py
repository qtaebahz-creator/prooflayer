#!/usr/bin/env python3
"""Phase44 disposable TLS lifecycle gate: no production approval."""
from __future__ import annotations
import argparse,datetime,json,re,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'milestones/phase43'))
from security import require_image,require_source
from phase43_gate import validate_trivy
TAG='prooflayer-phase43-nginx:test'
REPORT=ROOT/'milestones/phase44/local-reports/phase44-decision.json'
REQUIRED=('PASS PHASE44_REJECTS_MISMATCHED_CERT_KEY',
          'PASS PHASE44_ROOTLESS_TLS_ROTATION','PASS PHASE44_TLS_ROLLBACK',
          'PASS PHASE44_SECRET_PERMISSIONS_AND_REDACTION',
          'PASS PHASE43_NONROOT_TLS_KEY_AND_RUNTIME_POLICY',
          'PASS PHASE32_DISPOSABLE_TENANT_AUTH_HTTPS',
          'PASS PHASE32_DISPOSABLE_BACKUP_RESTORE_RLS')
def run(args):
    p=subprocess.run(args,cwd=ROOT,capture_output=True,text=True)
    if p.returncode:raise RuntimeError('command failed: '+' '.join(args)+'; '+p.stderr[-1200:])
    return p.stdout

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ack-disposable',action='store_true')
    parser.add_argument('--ack-local-scan',action='store_true')
    args=parser.parse_args(argv)
    if not(args.ack_disposable and args.ack_local_scan):parser.error('both acknowledgements required')
    result={'phase':44,'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'source':'NOT_RUN','image':'NOT_RUN','scan':'NOT_RUN','runtime':'NOT_RUN',
            'production_ready':False,'production':'BLOCKED','errors':[]}
    try:
        require_source(ROOT)
        runner=(ROOT/'scripts/run-phase44-rootless-regression.py').read_text(encoding='utf8')
        for s in ('--phase44-secret-lifecycle','PASS PHASE44_ROOTLESS_TLS_ROTATION',
                  'PASS PHASE44_TLS_ROLLBACK','PASS PHASE44_SECRET_PERMISSIONS_AND_REDACTION',
                  'milestones.phase44.lifecycle','--network','none'):
            if s not in runner:raise RuntimeError('missing Phase44 runtime guard: '+s)
        result['source']='PASS';print('PASS PHASE44_SOURCE_POLICY',flush=True)
        image=json.loads(run(['docker','image','inspect',TAG]))
        image_id,base=require_image(image)
        result['image']='PASS';result['image_id']=image_id;result['base_ref']=base
        print('PASS PHASE44_ROOTLESS_IMAGE_IDENTITY',flush=True)
        result['findings']=validate_trivy(json.loads(run(['trivy','image','--scanners','vuln',
                                                        '--format','json',TAG])))
        result['scan']='PASS';print('PASS PHASE44_TRIVY_GATE',flush=True)
        p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase44-rootless-regression.py'),
                          '--ack-disposable','--phase43-rootless-https',
                          '--phase44-secret-lifecycle','--phase43-image-sha256',image_id],
                         cwd=ROOT,capture_output=True,text=True)
        print(p.stdout,flush=True)
        if p.returncode:raise RuntimeError('Phase44 disposable regression failed: '+p.stderr[-1500:])
        for s in REQUIRED:
            if s not in p.stdout:raise RuntimeError('missing runtime evidence: '+s)
        if run(['docker','image','inspect',TAG,'--format','{{.Id}}']).strip()!=image_id:
            raise RuntimeError('Nginx image identity changed during test')
        result['runtime']='PASS'
    except (RuntimeError,ValueError,OSError,KeyError,IndexError) as exc:
        result['errors'].append(str(exc))
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    REPORT.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
    print('PHASE44_SCAN:',result['scan'])
    print('PHASE44_RUNTIME:',result['runtime'])
    print('PRODUCTION: BLOCKED')
    print('REPORT:',REPORT)
    return 0 if result['scan']=='PASS' and result['runtime']=='PASS' else 2
if __name__=='__main__':sys.exit(main())
