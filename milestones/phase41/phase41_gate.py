#!/usr/bin/env python3
"""Phase41 candidate-evidence rehearsal. Never authorizes production."""
from __future__ import annotations
import argparse,datetime,hashlib,json,subprocess,sys
from pathlib import Path
from release_controls import (CRITICAL, PRODUCTION_OPEN_ITEMS, check_image_inspect,
    check_phase40_report, compose_controls, create_manifest, verify_manifest)
ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'milestones/phase41/local-reports/phase41-decision.json'
TAG='prooflayer-phase40-nginx:test'

def execute(args):
    p=subprocess.run(args,cwd=ROOT,capture_output=True,text=True)
    if p.returncode:raise RuntimeError('command failed: '+' '.join(args)+'; '+p.stderr[-1200:])
    return p.stdout

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ack-disposable',action='store_true')
    p.add_argument('--ack-local-scan',action='store_true')
    p.add_argument('--run-disposable',action='store_true',help='run fresh Phase40 disposable Docker rehearsal')
    a=p.parse_args(argv)
    if not (a.ack_disposable and a.ack_local_scan and a.run_disposable):
        p.error('explicit --ack-disposable --ack-local-scan --run-disposable required')
    decision={'phase':41,'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
      'candidate':'PHASE40_STAGING_ONLY','source_integrity':'NOT_RUN',
      'docker_inspection':'NOT_RUN','phase40_fresh_rehearsal':'NOT_RUN',
      'release_evidence':'BLOCKED','production':'BLOCKED','production_ready':False,
      'production_open_items':list(PRODUCTION_OPEN_ITEMS),'errors':[]}
    try:
        # Integrity is checked using a committed manifest over the key inputs.
        manifest=json.loads((ROOT/'milestones/phase41/PHASE41_SOURCE_SHA256.json').read_text(encoding='utf8'))
        verify_manifest(ROOT,manifest)
        decision['source_integrity']='PASS'
        compose_controls((ROOT/'milestones/phase32/compose.phase32.yml').read_text(encoding='utf8'))
        print('PASS PHASE41_SOURCE_MANIFEST_AND_DISPOSABLE_CONTROLS',flush=True)
        image_inspect=json.loads(execute(['docker','image','inspect',TAG]))
        image_id=image_inspect[0]['Id']
        details=check_image_inspect(image_inspect,image_id)
        decision['image_id']=image_id
        decision['image_user']=details['user'] or '(default root)'
        decision['base_ref']=details['base_ref']
        decision['docker_inspection']='PASS'
        if not details['nonroot']:
            decision['production_open_items'].append('Nginx image runs as root: harden nonroot user/capabilities before production')
        print('PASS PHASE41_LOCAL_IMAGE_INSPECTION',flush=True)
        # Fresh, explicit Phase40 run; no stale report acceptance.
        print('RUNNING FRESH PHASE40 DISPOSABLE REHEARSAL',flush=True)
        out=execute([sys.executable,str(ROOT/'scripts/run-phase40-disposable.py'),
                     '--ack-disposable','--ack-local-scan'])
        for line in out.splitlines():
            if line.startswith(('PHASE40_SCAN:','PHASE40_RUNTIME:','PRODUCTION:','PASS PHASE40_','PHASE40_DR_METRICS')):
                print(line,flush=True)
        if 'PHASE40_RUNTIME: PASS' not in out or 'PHASE40_SCAN: PASS' not in out:
            raise RuntimeError('Phase40 integration did not pass')
        prior=json.loads((ROOT/'milestones/phase40/local-reports/phase40-decision.json').read_text(encoding='utf8'))
        check_phase40_report(prior,image_id)
        decision['phase40_fresh_rehearsal']='PASS'
        decision['phase40_observations']=prior['observations']
        decision['phase40_report_sha256']=hashlib.sha256(
            (ROOT/'milestones/phase40/local-reports/phase40-decision.json').read_bytes()).hexdigest()
        print('PASS PHASE41_FRESH_PHASE40_EVIDENCE_BOUND_TO_IMAGE',flush=True)
        decision['release_evidence']='PASS'
    except (OSError,ValueError,RuntimeError,KeyError,IndexError,json.JSONDecodeError) as e:
        decision['errors'].append(str(e))
    OUT.parent.mkdir(parents=True,exist_ok=True)
    OUT.write_text(json.dumps(decision,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
    print('PHASE41_EVIDENCE:',decision['release_evidence'])
    print('PRODUCTION: BLOCKED')
    print('REPORT:',OUT)
    return 0 if decision['release_evidence']=='PASS' else 2
if __name__=='__main__':sys.exit(main())
