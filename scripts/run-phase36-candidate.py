#!/usr/bin/env python3
"""ProofLayer phase36: candidate scan and disposable HTTPS regression (never production)."""
from __future__ import annotations
import argparse, json, subprocess, sys
from datetime import datetime, timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
TAG='prooflayer-phase36-caddy:test'
OUT=ROOT/'milestones/phase36/local-reports/phase36-decision.json'

def decision(*, image_id='', static='NOT_RUN', runtime='NOT_RUN', reasons=()):
    return {'phase':36,'at_utc':datetime.now(timezone.utc).isoformat(),
            'candidate_image':TAG,'candidate_image_id':image_id,
            'static_candidate_gate':static,'disposable_runtime':runtime,
            'production':'BLOCKED','production_ready':False,'reasons':list(reasons)}

def run(cmd):
    return subprocess.run(cmd,cwd=ROOT,check=False)

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--ack-disposable',action='store_true')
    ap.add_argument('--ack-local-scan',action='store_true')
    ap.add_argument('--source-revision',required=True)
    args=ap.parse_args(argv)
    if not(args.ack_disposable and args.ack_local_scan):
        ap.error('both --ack-disposable and --ack-local-scan are required')
    import re
    if not re.fullmatch(r'[0-9a-f]{40}',args.source_revision):
        ap.error('--source-revision must be an exact 40-digit lowercase hexadecimal git commit')
    image_id=''; static='BLOCKED'; runtime='NOT_RUN'; reasons=[]
    try:
        p=subprocess.run(['docker','image','inspect',TAG,'--format','{{.Id}}'],
                         cwd=ROOT,capture_output=True,text=True)
        if p.returncode or not re.fullmatch(r'sha256:[0-9a-f]{64}',p.stdout.strip()):
            raise RuntimeError('candidate image missing or invalid; build it first')
        image_id=p.stdout.strip()
        static_gate=run([sys.executable,str(ROOT/'scripts/phase35_caddy_candidate_gate.py'),
                         '--ack-local-scan','--candidate-image',TAG,
                         '--source-revision',args.source_revision])
        if static_gate.returncode:
            raise RuntimeError('Phase35 candidate security gate rejected image')
        static='PASS'
        fixture=run([sys.executable,str(ROOT/'scripts/run-phase32-staging-rehearsal.py'),
                     '--ack-disposable','--phase36-caddy-candidate',
                     '--phase36-caddy-sha256',image_id])
        if fixture.returncode:
            raise RuntimeError('disposable HTTPS/RLS/backup fixture failed with candidate')
        runtime='PASS'
    except (OSError,RuntimeError) as e:
        reasons.append(str(e))
        if static=='PASS':runtime='FAIL'
    result=decision(image_id=image_id,static=static,runtime=runtime,reasons=reasons)
    OUT.parent.mkdir(exist_ok=True,parents=True)
    OUT.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    print('PHASE36_STATIC_CANDIDATE:',static,flush=True)
    print('PHASE36_DISPOSABLE_RUNTIME:',runtime,flush=True)
    print('PRODUCTION: BLOCKED',flush=True)
    print('REPORT:',OUT,flush=True)
    return 0 if static=='PASS' and runtime=='PASS' else 2

if __name__=='__main__':sys.exit(main())
