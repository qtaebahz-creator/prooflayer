#!/usr/bin/env python3
"""Operator-triggered disposable integration of PATCHED PostgreSQL with Phase44 HTTPS fixture."""
from __future__ import annotations
import argparse,datetime,json,re,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
OUT=ROOT/'milestones/phase47/local-reports/patched-postgres-integration.json'
REQUIRED=('PASS PHASE47_PATCHED_POSTGRES_IMAGE_IDENTITY',
          'PASS PHASE47_PATCHED_POSTGRES_DISPOSABLE_COMPOSE',
          'PASS PHASE47_PATCHED_POSTGRES_RUNTIME_IMAGE',
          'PASS PHASE47_PATCHED_POSTGRES_AUTH_BACKUP_RLS_MONITORING',
          'PASS PHASE44_ROOTLESS_TLS_ROTATION', 'PASS PHASE44_TLS_ROLLBACK',
          'PASS PHASE32_DISPOSABLE_TENANT_AUTH_HTTPS',
          'PASS PHASE32_DISPOSABLE_BACKUP_RESTORE_RLS')
def call(args):
    p=subprocess.run(args,cwd=ROOT,capture_output=True,text=True)
    if p.returncode:raise RuntimeError('command failed: '+' '.join(args)+' '+p.stderr[-1200:])
    return p.stdout
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--ack-disposable',action='store_true')
    ap.add_argument('--ack-local-scan',action='store_true')
    args=ap.parse_args()
    if not (args.ack_disposable and args.ack_local_scan):ap.error('both acknowledgments required')
    status={'phase':47,'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'integration':'NOT_RUN','production_ready':False,'production':'BLOCKED','errors':[]}
    try:
        postgres=call(['docker','image','inspect','prooflayer-phase32-postgres:patched','--format','{{.Id}}']).strip()
        proxy=call(['docker','image','inspect','prooflayer-phase43-nginx:test','--format','{{.Id}}']).strip()
        if not all(re.fullmatch(r'sha256:[0-9a-f]{64}',x) for x in (postgres,proxy)):
            raise ValueError('invalid candidate image ID')
        status['patched_postgres_image_id']=postgres;status['proxy_image_id']=proxy
        from milestones.phase47.sbom import validate_vulnerabilities
        for name in ('prooflayer-phase32-backend:local','prooflayer-phase32-postgres:patched','prooflayer-phase43-nginx:test'):
            raw=call(['trivy','image','--scanners','vuln','--format','json',name])
            validate_vulnerabilities(json.loads(raw))
        print('PASS PHASE47_PATCHED_POSTGRES_TRIVY_GATE',flush=True)
        p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase47-patched-regression.py'),
                          '--ack-disposable','--phase43-rootless-https',
                          '--phase44-secret-lifecycle','--phase43-image-sha256',proxy,
                          '--phase47-postgres-image-id',postgres],cwd=ROOT,capture_output=True,text=True)
        print(p.stdout,flush=True)
        if p.returncode:raise RuntimeError('patched PostgreSQL regression failed: '+p.stderr[-1600:])
        for marker in REQUIRED:
            if marker not in p.stdout:raise RuntimeError('missing runtime evidence: '+marker)
        if call(['docker','image','inspect','prooflayer-phase32-postgres:patched','--format','{{.Id}}']).strip()!=postgres:
            raise RuntimeError('patched PostgreSQL image changed during integration')
        status['integration']='PASS'
    except (OSError,ValueError,RuntimeError,KeyError,json.JSONDecodeError) as exc:
        status['errors'].append(str(exc))
    OUT.parent.mkdir(parents=True,exist_ok=True)
    OUT.write_text(json.dumps(status,indent=2)+'\n',encoding='utf-8')
    print('PHASE47_PATCHED_RUNTIME:',status['integration'])
    print('PRODUCTION: BLOCKED')
    print('REPORT:',OUT)
    if status['errors']:print('ERROR:',status['errors'][0],file=sys.stderr)
    return 0 if status['integration']=='PASS' else 2
if __name__=='__main__':sys.exit(main())
