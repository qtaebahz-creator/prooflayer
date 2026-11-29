#!/usr/bin/env python3
"""Phase48 local observation, Ed25519 signature and independent-key verification."""
from __future__ import annotations
import argparse, datetime, json, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from milestones.phase47.sbom import IMAGES,json_evidence_bytes,safe_file
from milestones.phase48.provenance import (build_observation,inspect_identity,sign_observation,
                                validate_observation,verify_observation,verify_upstream)
OUT=ROOT/'milestones/phase48/local-reports'; OBS=OUT/'build-observation.json'
SIGNED=OUT/'build-observation-signed.json'; REPORT=OUT/'phase48-decision.json'

def run(command):
    p=subprocess.run(command,cwd=ROOT,capture_output=True,text=True)
    if p.returncode:raise ValueError('command failed: '+' '.join(command)+' :: '+p.stderr[-600:])
    return p.stdout

def external_key(path):
    if not path:raise ValueError('external key path required')
    p=Path(path).resolve()
    if p.is_relative_to(ROOT.resolve()) or p.is_symlink() or not p.is_file():
        raise ValueError('signing and trusted keys must be outside project')
    return p.read_bytes()

def environment():
    images={}
    for role,tag in IMAGES.items():
        record=inspect_identity(json.loads(run(['docker','image','inspect',tag])))
        images[role]={'tag':tag,**record}
    version=json.loads(run(['docker','version','--format','{{json .}}']))
    trivy=run(['trivy','--version']).splitlines()[0]
    return images,version,trivy

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action',choices=('generate','sign','verify'))
    ap.add_argument('--trusted-public-key',required=True)
    ap.add_argument('--private-key')
    ap.add_argument('--ack-local-observation',action='store_true')
    a=ap.parse_args(argv)
    if a.action=='generate' and not a.ack_local_observation:ap.error('generate requires --ack-local-observation')
    report={'phase':48,'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'action':a.action,'upstream':'NOT_RUN','observation':'NOT_RUN',
            'signature':'NOT_RUN','production_ready':False,'production':'BLOCKED','errors':[]}
    try:
        trusted=external_key(a.trusted_public_key)
        images,docker,trivy=environment()
        verify_upstream(ROOT,trusted,images)
        report['upstream']='PASS'
        if a.action=='generate':
            if OBS.exists() or SIGNED.exists():raise ValueError('provenance already exists; refusing overwrite')
            document=build_observation(ROOT,images,docker,trivy)
            OUT.mkdir(parents=True,exist_ok=True)
            OBS.write_bytes(json_evidence_bytes(document))
            report['observation']='PASS'
            print('PASS PHASE48_MATERIALS_AND_IMAGES_RECORDED',flush=True)
            print('PASS PHASE48_SIGNED_PHASE47_SBOM_BOUND',flush=True)
            print('PASS PHASE48_LOCAL_BUILDER_LIMITATIONS_DECLARED',flush=True)
        else:
            document=json.loads(safe_file(ROOT,'milestones/phase48/local-reports/build-observation.json'))
            validate_observation(ROOT,document,images,docker,trivy)
            report['observation']='PASS'
            if a.action=='sign':
                if SIGNED.exists():raise ValueError('provenance already signed; refusing overwrite')
                signed=sign_observation(document,external_key(a.private_key))
                SIGNED.write_bytes(json_evidence_bytes(signed))
                report['signature']='SIGNED'
                print('PASS PHASE48_ED25519_PROVENANCE_SIGNED',flush=True)
            else:
                signed=json.loads(safe_file(ROOT,'milestones/phase48/local-reports/build-observation-signed.json'))
                if signed['attestation']!=document:raise ValueError('signed observation mismatch')
                verify_observation(signed,trusted,ROOT,images,docker,trivy)
                report['signature']='VERIFIED'
                print('PASS PHASE48_TRUSTED_PROVENANCE_AND_SBOM',flush=True)
    except (ValueError,OSError,TypeError,KeyError,IndexError,json.JSONDecodeError) as exc:
        report['errors'].append(str(exc))
    OUT.mkdir(parents=True,exist_ok=True)
    REPORT.write_bytes(json_evidence_bytes(report))
    status='PASS' if report['observation']=='PASS' and (a.action=='generate' or report['signature'] in ('SIGNED','VERIFIED')) else 'BLOCKED'
    print('PHASE48_PROVENANCE:',status)
    print('PHASE48_SIGNATURE:',report['signature'])
    print('PRODUCTION: BLOCKED')
    print('REPORT:',REPORT)
    if report['errors']:print('ERROR:',report['errors'][0],file=sys.stderr)
    return 0 if status=='PASS' else 2
if __name__=='__main__':sys.exit(main())
