#!/usr/bin/env python3
"""Phase46: sign and independently verify disposable release attestations."""
from __future__ import annotations
import argparse, datetime, json, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'milestones/phase45'))
from milestones.phase45.release import check_manifest,check_image
from milestones.phase46.signing import build_attestation, create_keys, sign_attestation, verify_bundle

REPORT=ROOT/'milestones/phase46/local-reports/phase46-decision.json'
TAG='prooflayer-phase43-nginx:test'

def docker_image():
    p=subprocess.run(['docker','image','inspect',TAG],cwd=ROOT,text=True,capture_output=True)
    if p.returncode:raise ValueError('missing local Nginx image: '+p.stderr[-400:])
    return check_image(json.loads(p.stdout))

def evidence():
    check_manifest(ROOT,json.loads((ROOT/'milestones/phase45/source-manifest.json').read_text(encoding='utf-8')))
    report=ROOT/'milestones/phase45/local-reports/phase45-decision.json'
    if not report.is_file():raise ValueError('missing Phase45 report; run Phase45 fresh disposable test first')
    return json.loads(report.read_text(encoding='utf-8'))

def external(path):
    p=Path(path).resolve()
    if p.is_relative_to(ROOT.resolve()):raise ValueError('secret/trust key must remain outside project directory')
    if not p.is_file():raise ValueError('missing key file')
    return p.read_bytes()

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action', choices=('keygen','sign','verify'))
    ap.add_argument('--key-dir');ap.add_argument('--private-key');ap.add_argument('--trusted-public-key');ap.add_argument('--bundle')
    args=ap.parse_args(argv)
    result={'phase':46,'time_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'action':args.action,
            'signature':'NOT_RUN','image':'NOT_RUN','source':'NOT_RUN','production':'BLOCKED','production_ready':False,'errors':[]}
    try:
        if args.action=='keygen':
            if not args.key_dir:raise ValueError('--key-dir required')
            result['signer_fingerprint']=create_keys(Path(args.key_dir))
            result['signature']='KEY_GENERATED'; print('PASS PHASE46_EXTERNAL_SIGNING_KEYS_GENERATED')
        else:
            if not args.bundle:raise ValueError('--bundle required')
            im=docker_image();result['image']='PASS'
            ev=evidence();result['source']='PASS'
            bundle_path=Path(args.bundle).resolve()
            if not bundle_path.is_relative_to(ROOT.resolve()):raise ValueError('signed release output must be inside project')
            if args.action=='sign':
                if not args.private_key:raise ValueError('--private-key required')
                signed=sign_attestation(build_attestation(ROOT,im,ev),external(args.private_key))
                if bundle_path.exists():raise ValueError('signed bundle already exists; refusing overwrite')
                bundle_path.parent.mkdir(parents=True,exist_ok=True)
                bundle_path.write_text(json.dumps(signed,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
                result['signer_fingerprint']=signed['signer_public_key_fingerprint']
                result['signature']='SIGNED';print('PASS PHASE46_DETACHED_ED25519_SIGNED')
            else:
                if not args.trusted_public_key:raise ValueError('--trusted-public-key required')
                signed=json.loads(bundle_path.read_text(encoding='utf-8'))
                verify_bundle(signed,external(args.trusted_public_key),ROOT,im,ev)
                result['signature']='VERIFIED';print('PASS PHASE46_TRUSTED_SIGNATURE_AND_EVIDENCE')
    except (ValueError, OSError, TypeError, KeyError, json.JSONDecodeError) as exc:
        result['errors'].append(str(exc))
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    REPORT.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('PHASE46_SIGNATURE:',result['signature']);print('PRODUCTION: BLOCKED');print('REPORT:',REPORT)
    return 0 if result['signature'] in ('KEY_GENERATED','SIGNED','VERIFIED') else 2
if __name__=='__main__':sys.exit(main())
