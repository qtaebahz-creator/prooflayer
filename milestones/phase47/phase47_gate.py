#!/usr/bin/env python3
"""Phase47 offline/disposable SBOM inventory and signed evidence verification."""
from __future__ import annotations
import argparse, datetime, json, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from milestones.phase45.release import check_manifest, check_image
from milestones.phase46.signing import verify_bundle
from milestones.phase47.sbom import (IMAGES, build_manifest, image_identity, json_evidence_bytes, locked_wheels,
                          python_sbom, read_manifest, safe_file, sha, signed_index,
                          validate_image_sbom, validate_vulnerabilities, verify_index)
REPORT=ROOT/'milestones/phase47/local-reports/phase47-decision.json'
OUT=ROOT/'milestones/phase47/local-reports'
INDEX=OUT/'sbom-index.json'
SIGNED=OUT/'release-sbom-signed.json'

def run(args):
    p=subprocess.run(args,cwd=ROOT,capture_output=True,text=True)
    if p.returncode:raise ValueError('command failed: '+' '.join(args)+' :: '+p.stderr[-500:])
    return p.stdout

def inspect_images():
    result={}
    for role,tag in IMAGES.items():
        result[role]=image_identity(json.loads(run(['docker','image','inspect',tag])))
    proxy=check_image(json.loads(run(['docker','image','inspect',IMAGES['proxy']])))
    if proxy['id']!=result['proxy']:raise ValueError('Nginx identity inconsistent')
    return result,proxy

def external_key(path):
    if not path:raise ValueError('external key path required')
    p=Path(path).resolve()
    if p.is_relative_to(ROOT.resolve()) or not p.is_file() or p.is_symlink():
        raise ValueError('trusted key must be existing regular file outside the project')
    return p.read_bytes()

def base_evidence(proxy, trusted_key):
    check_manifest(ROOT,json.loads(safe_file(ROOT,'milestones/phase45/source-manifest.json')))
    phase45=json.loads(safe_file(ROOT,'milestones/phase45/local-reports/phase45-decision.json'))
    phase46=json.loads(safe_file(ROOT,'milestones/phase46/local-reports/release-signed.json'))
    verify_bundle(phase46,trusted_key,ROOT,proxy,phase45)
    return phase45

def verify_patched_runtime(images):
    path=ROOT/'milestones/phase47/local-reports/patched-postgres-integration.json'
    if not path.is_file() or path.is_symlink():
        raise ValueError('patched PostgreSQL disposable integration evidence missing')
    evidence=json.loads(path.read_text(encoding='utf-8'))
    if (evidence.get('phase')!=47 or evidence.get('integration')!='PASS'
        or evidence.get('production')!='BLOCKED' or evidence.get('production_ready') is not False
        or evidence.get('patched_postgres_image_id')!=images.get('postgres')
        or evidence.get('proxy_image_id')!=images.get('proxy')):
        raise ValueError('patched PostgreSQL integration failed or image changed')
    return evidence

def generate(images, trusted_key):
    if INDEX.exists():raise ValueError('SBOM index exists; use a new clean extracted project or archive old evidence')
    verify_patched_runtime(images)
    wheels=locked_wheels(ROOT)
    output={'milestones/phase47/local-reports/python.cdx.json': python_sbom(wheels)}
    entries={}
    for role,tag in IMAGES.items():
        sb=json.loads(run(['trivy','image','--format','cyclonedx','--scanners','vuln',tag]))
        count=validate_image_sbom(sb)
        scan=json.loads(run(['trivy','image','--scanners','vuln','--format','json',tag]))
        findings=validate_vulnerabilities(scan)
        sb_file=f'milestones/phase47/local-reports/{role}.cdx.json'; scan_file=f'milestones/phase47/local-reports/{role}.trivy.json'
        # Store normalized JSON rather than trusting Trivy stdout text formatting.
        output[sb_file]=sb;output[scan_file]=scan
        sb_bytes=json_evidence_bytes(sb)
        scan_bytes=json_evidence_bytes(scan)
        entries[role]={'tag':tag,'image_id':images[role], 'sbom_file':sb_file,'sbom_sha256':sha(sb_bytes),
                       'scan_file':scan_file,'scan_sha256':sha(scan_bytes),
                       'component_count':count,'findings':findings}
    actual,_=inspect_images()
    if actual!=images:raise ValueError('Docker image changed during SBOM generation')
    OUT.mkdir(parents=True,exist_ok=True)
    for relative,obj in output.items():
        path=ROOT/relative
        if path.exists():raise ValueError('SBOM output exists: '+relative)
        path.write_bytes(json_evidence_bytes(obj))
    index=build_manifest(ROOT,images,entries)
    read_manifest(ROOT,index,images)
    INDEX.write_bytes(json_evidence_bytes(index))
    return entries

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action',choices=('generate','sign','verify'))
    ap.add_argument('--trusted-public-key',required=True)
    ap.add_argument('--private-key')
    ap.add_argument('--ack-disposable',action='store_true')
    ap.add_argument('--ack-local-scan',action='store_true')
    a=ap.parse_args(argv)
    if a.action=='generate' and not (a.ack_disposable and a.ack_local_scan):
        ap.error('generate requires --ack-disposable and --ack-local-scan')
    state={'phase':47,'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
           'action':a.action,'source':'NOT_RUN','image':'NOT_RUN','sbom':'NOT_RUN','signature':'NOT_RUN',
           'production_ready':False,'production':'BLOCKED','errors':[]}
    try:
        public=external_key(a.trusted_public_key)
        images,proxy=inspect_images()
        state['image']='PASS'
        base_evidence(proxy,public)
        state['source']='PASS'
        if a.action=='generate':
            entries=generate(images,public)
            state['sbom']='PASS'
            state['components']={k:v['component_count'] for k,v in entries.items()}
            print('PASS PHASE47_LOCKED_WHEELHOUSE_AND_SBOM',flush=True)
            print('PASS PHASE47_IMAGE_SBOMS_AND_VULNERABILITY_POLICY',flush=True)
            print('PASS PHASE47_IMAGE_IDS_AND_PHASE46_TRUST',flush=True)
        else:
            index=json.loads(safe_file(ROOT,'milestones/phase47/local-reports/sbom-index.json'))
            read_manifest(ROOT,index,images)
            state['sbom']='PASS'
            if a.action=='sign':
                if SIGNED.exists():raise ValueError('signed SBOM already exists; refusing overwrite')
                signed=signed_index(index,external_key(a.private_key))
                SIGNED.write_bytes(json_evidence_bytes(signed))
                state['signature']='SIGNED'
                print('PASS PHASE47_ED25519_SBOM_SIGNED',flush=True)
            else:
                signed=json.loads(safe_file(ROOT,'milestones/phase47/local-reports/release-sbom-signed.json'))
                verify_index(signed,public,ROOT,images)
                if signed['attestation']!=index:raise ValueError('index changed since signing')
                state['signature']='VERIFIED'
                print('PASS PHASE47_TRUSTED_SIGNED_SBOM_AND_RELEASE',flush=True)
    except (ValueError,OSError,TypeError,KeyError,json.JSONDecodeError) as exc:
        state['errors'].append(str(exc))
    OUT.mkdir(parents=True,exist_ok=True)
    REPORT.write_bytes(json_evidence_bytes(state))
    status='PASS' if state['sbom']=='PASS' and (a.action=='generate' or state['signature'] in ('SIGNED','VERIFIED')) else 'BLOCKED'
    print('PHASE47_SBOM:',status)
    print('PHASE47_SIGNATURE:',state['signature'])
    print('PRODUCTION: BLOCKED')
    print('REPORT:',REPORT)
    if state['errors']:print('ERROR:',state['errors'][0],file=sys.stderr)
    return 0 if status=='PASS' else 2

if __name__=='__main__':sys.exit(main())
