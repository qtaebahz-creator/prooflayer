#!/usr/bin/env python3
"""Phase 28: verify real offline installation and optionally inventory/scan images.

Read-only to ProofLayer databases. Never deploys application or modifies Docker images.
External scanners are opt-in; clean verdicts are never inferred from missing tools.
"""
from __future__ import annotations
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
ARTIFACTS=ROOT/'milestones/phase27'/'artifacts'
IMAGES=('python:3.12-slim','caddy:2.10.2-alpine','postgres:16.15-alpine')
HEX=re.compile(r'^[0-9a-f]{64}$')


def load_previous_module():
    path=ROOT/'scripts'/'phase27_supply_chain.py'
    spec=importlib.util.spec_from_file_location('phase27_supply_chain',path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_artifacts(path=ARTIFACTS):
    """The previous phase's verifier checks hashes, lock, metadata and SBOM."""
    p=load_previous_module()
    if not path.is_dir() or path.is_symlink():
        raise ValueError('Phase27 wheelhouse missing: copy your REAL Windows milestones/phase27/artifacts folder first')
    return p.verify(path,run_pip=False)


def offline_install(path=ARTIFACTS):
    if sys.platform!='linux' or sys.version_info[:2]!=(3,12) or os.uname().machine not in ('x86_64','amd64'):
        raise ValueError('offline install requires Linux amd64 CPython 3.12; use documented Docker command')
    verify_artifacts(path)
    lock=path/'requirements-linux-py312.lock'
    wheels=path/'wheelhouse'
    with tempfile.TemporaryDirectory(prefix='prooflayer-p28-offline-') as temp:
        # --target makes a real unpack/install, unlike pip's dry-run.
        target=Path(temp)/'packages'
        subprocess.run([sys.executable,'-m','pip','install','--disable-pip-version-check',
            '--no-index','--no-cache-dir','--require-hashes',
            '--find-links',str(wheels),'--target',str(target),'-r',str(lock)],
            check=True,timeout=180)
        validation="import cryptography, psycopg, psycopg_binary, cffi, typing_extensions, pycparser; print('PHASE28_OFFLINE_IMPORTS_OK')"
        env=dict(os.environ)
        env['PYTHONPATH']=str(target)
        subprocess.run([sys.executable,'-I','-c',
                        'import sys; sys.path.insert(0, '+repr(str(target))+'); '+validation],
                       env=env,check=True,timeout=30)
    return {'offline_install':'PASS_REAL_INSTALL_AND_IMPORTS',
            'wheel_count':len(json.loads((path/'manifest.json').read_text(encoding='utf8'))['wheels']),
            'network_required':False,'production_ready':False}


def extract_repo_digests(image, data):
    if not isinstance(data,list) or len(data)!=1 or not isinstance(data[0],dict):
        raise ValueError('docker image inspect did not return one valid object')
    digests=data[0].get('RepoDigests',[])
    valid=[]
    for value in digests or []:
        if not isinstance(value,str) or '@sha256:' not in value: continue
        name, digest=value.rsplit('@sha256:',1)
        if not HEX.fullmatch(digest): continue
        valid.append(value)
    if not valid: raise ValueError('no verified RepoDigest in local Docker image: '+image)
    return sorted(set(valid))


def image_inventory(images=IMAGES, runner=subprocess.run):
    report={}
    for name in images:
        proc=runner(['docker','image','inspect',name],capture_output=True,text=True,timeout=30,check=True)
        inspected=json.loads(proc.stdout)
        report[name]={'repo_digests':extract_repo_digests(name,inspected),
                      'image_id':inspected[0].get('Id'),
                      'architecture':inspected[0].get('Architecture'),
                      'os':inspected[0].get('Os')}
    return {'status':'IMAGE_DIGESTS_RECORDED_VULNERABILITY_SCAN_PENDING',
            'images':report,'production_ready':False}


def summarize_trivy(report):
    if not isinstance(report,dict) or not isinstance(report.get('Results'),list):
        raise ValueError('Trivy did not return expected JSON Results')
    counts={k:0 for k in ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')}
    ids=set()
    for target in report['Results']:
        if not isinstance(target,dict):raise ValueError('invalid Trivy result')
        for v in target.get('Vulnerabilities') or []:
            if not isinstance(v,dict):raise ValueError('invalid Trivy vulnerability')
            severity=v.get('Severity','UNKNOWN')
            counts[severity if severity in counts else 'UNKNOWN']+=1
            if isinstance(v.get('VulnerabilityID'),str):ids.add(v['VulnerabilityID'])
    return {'severity_counts':counts,'unique_advisory_ids':len(ids)}


def scan_images(images=IMAGES, runner=subprocess.run):
    # Scanner binary must be installed explicitly by the user; never install it implicitly.
    results={}
    for name in images:
        proc=runner(['trivy','image','--format','json','--quiet','--scanners','vuln',name],
                    capture_output=True,text=True,timeout=600,check=True)
        results[name]=summarize_trivy(json.loads(proc.stdout))
    findings=sum(sum(v['severity_counts'].values()) for v in results.values())
    return {'status':'IMAGE_SCAN_FINDINGS_REVIEW_REQUIRED' if findings else 'NO_KNOWN_IMAGE_VULNERABILITIES_IN_SCANNED_IMAGES_AT_SCAN_TIME',
            'scanned_images':results,'reported_findings':findings,'production_ready':False}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    modes=parser.add_mutually_exclusive_group(required=True)
    modes.add_argument('--verify-artifacts',action='store_true')
    modes.add_argument('--offline-install',action='store_true')
    modes.add_argument('--image-inventory',action='store_true')
    modes.add_argument('--scan-images',action='store_true')
    parser.add_argument('--ack-network',action='store_true',
                        help='Explicitly permit Trivy vulnerability DB downloads for image scan')
    args=parser.parse_args(argv)
    try:
        if args.ack_network and not args.scan_images:
            raise ValueError('--ack-network is only used with --scan-images')
        if args.verify_artifacts:result=verify_artifacts()
        elif args.offline_install:result=offline_install()
        elif args.image_inventory:result=image_inventory()
        else:
            if not args.ack_network:raise ValueError('image scanning requires --ack-network')
            result=scan_images()
        print(json.dumps(result,indent=2,sort_keys=True));return 0
    except (ValueError, OSError, subprocess.CalledProcessError,subprocess.TimeoutExpired,json.JSONDecodeError) as exc:
        # No production-ready verdict on scanner failure, no secret dumps of stderr.
        print(json.dumps({'status':'BLOCKED','reason':str(exc)[:250], 'production_ready':False},indent=2))
        return 2

if __name__=='__main__':raise SystemExit(main())
