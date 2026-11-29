#!/usr/bin/env python3
"""ProofLayer Phase 27: wheel hash lock and software-component inventory.

Generate only from an isolated Python 3.12 Linux image (see PHASE27_README.md).
Output is a NEW disposable artifact directory, never project runtime/production.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile
from email.parser import Parser

ROOT = Path(__file__).resolve().parents[1]
DIRECT = ROOT / 'milestones/phase26' / 'requirements-direct-pinned.txt'
DEFAULT_OUTPUT = ROOT / 'milestones/phase27' / 'artifacts'
LOCK = 'requirements-linux-py312.lock'
SBOM = 'sbom-cyclonedx-wheels.json'
MANIFEST = 'manifest.json'


def canonical(name: str) -> str:
    return re.sub(r'[-_.]+', '-', name).lower()


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def read_wheel(path: Path) -> dict:
    if not path.name.endswith('.whl') or not path.is_file() or path.is_symlink():
        raise ValueError('wheel file required')
    with zipfile.ZipFile(path) as wheel:
        entries = [s for s in wheel.namelist() if re.fullmatch(r'[^/]+\.dist-info/METADATA', s)]
        if len(entries) != 1:
            raise ValueError('wheel must contain exactly one dist-info/METADATA')
        if wheel.getinfo(entries[0]).file_size > 3_000_000:
            raise ValueError('wheel metadata too large')
        metadata = Parser().parsestr(wheel.read(entries[0]).decode('utf-8'))
    name, version = metadata.get('Name', ''), metadata.get('Version', '')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', name) or not re.fullmatch(r'[0-9A-Za-z_.+!-]+', version):
        raise ValueError('invalid wheel metadata')
    stem_parts = path.name[:-4].split('-')
    if len(stem_parts) < 5 or canonical(stem_parts[0]) != canonical(name) or stem_parts[1] != version:
        raise ValueError('wheel name/metadata mismatch')
    return {'name':canonical(name), 'version':version, 'filename':path.name, 'sha256':sha256(path)}


def collect(wheel_dir: Path) -> list[dict]:
    if not wheel_dir.is_dir() or wheel_dir.is_symlink():
        raise ValueError('missing wheelhouse')
    paths = sorted(wheel_dir.iterdir())
    if not paths:
        raise ValueError('empty wheelhouse')
    if any(p.suffix != '.whl' for p in paths):
        raise ValueError('wheelhouse contains non-wheel file')
    wheels = [read_wheel(p) for p in paths]
    names = [w['name'] for w in wheels]
    if len(set(names)) != len(names):
        raise ValueError('multiple wheels for same package')
    return sorted(wheels, key=lambda x:x['name'])


def direct_requirements(path: Path) -> dict[str, str]:
    result = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.split('#',1)[0].strip()
        if not line:
            continue
        match = re.fullmatch(r'([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+!-]+)', line)
        if not match:
            raise ValueError('direct requirements are not exactly pinned')
        name, version = canonical(match.group(1)), match.group(2)
        if name in result:
            raise ValueError('duplicate direct dependency')
        result[name] = version
    if not result:
        raise ValueError('no direct dependencies')
    return result


def generate_documents(wheels: list[dict], direct: dict[str,str]) -> tuple[str,dict,dict]:
    versions = {w['name']:w['version'] for w in wheels}
    missing = sorted(k for k,v in direct.items() if versions.get(k) != v)
    if missing:
        raise ValueError('direct requirements missing from resolved wheelhouse: '+','.join(missing))
    lock = ('# Generated from downloaded Linux CPython 3.12 wheels. Do not hand-edit.\n'
            '# Each entry is a single wheel artifact with SHA256. Linux x86_64 only.\n'
            '--only-binary=:all:\n'
            '--no-index\n')
    lock += ''.join(f"{w['name']}=={w['version']} --hash=sha256:{w['sha256']}\n" for w in wheels)
    components = [{'type':'library','name':w['name'],'version':w['version'],
                   'purl':f"pkg:pypi/{w['name']}@{w['version']}",
                   'hashes':[{'alg':'SHA-256','content':w['sha256']}],
                   'properties':[{'name':'prooflayer:wheel_file','value':w['filename']}]} for w in wheels]
    sbom={'bomFormat':'CycloneDX','specVersion':'1.5','version':1,
          'metadata':{'component':{'type':'application','name':'prooflayer-phase27-python-wheelhouse'}},
          'components':components}
    manifest={'status':'WHEELHOUSE_GENERATED_PENDING_RUNTIME_AND_CVE_VERIFICATION',
              'target':'linux/amd64 CPython 3.12; generated in container recommended',
              'scope':'downloaded Python wheels only; excludes OS packages and Caddy/PostgreSQL images',
              'direct_pins':direct,'wheels':wheels,'base_image_digest_verified':False,
              'production_ready':False}
    return lock, sbom, manifest


def compare_documents(output:Path, wheels:list[dict], direct:dict[str,str]) -> dict:
    lock, sbom, manifest=generate_documents(wheels,direct)
    expected={LOCK:lock, SBOM:json.dumps(sbom,indent=2,sort_keys=True)+'\n',
              MANIFEST:json.dumps(manifest,indent=2,sort_keys=True)+'\n'}
    for name, content in expected.items():
        if (output/name).read_text(encoding='utf-8')!=content:
            raise ValueError('generated artifact missing or altered: '+name)
    return {'status':'WHEEL_HASHES_AND_MANIFEST_VERIFIED_NOT_PRODUCTION_READY',
            'wheel_count':len(wheels),'hashes':'sha256 verified',
            'base_image_digest_verified':False,'production_ready':False}


def validate_target(output:Path) ->Path:
    output=output.resolve()
    # Enforce project-local output only, do not touch staging or random paths.
    if output != DEFAULT_OUTPUT.resolve():
        raise ValueError('output must be milestones/phase27/artifacts; no arbitrary paths')
    return output


def generate(output:Path, timeout:int=180) ->dict:
    if sys.version_info[:2] != (3,12) or sys.platform != 'linux' or os.uname().machine not in ('x86_64','amd64'):
        raise ValueError('generation requires Linux amd64 CPython 3.12; use specified Docker command')
    if output.exists():
        raise ValueError('output already exists; move it away manually before regeneration')
    direct=direct_requirements(DIRECT)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='phase27-new-',dir=output.parent) as temp:
        tmp=Path(temp)
        wheelhouse=tmp/'wheelhouse'
        wheelhouse.mkdir()
        cmd=[sys.executable,'-m','pip','download','--disable-pip-version-check',
             '--only-binary=:all:','--dest',str(wheelhouse),'-r',str(DIRECT)]
        subprocess.run(cmd,check=True,timeout=timeout)
        wheels=collect(wheelhouse)
        lock,sbom,manifest=generate_documents(wheels,direct)
        (tmp/LOCK).write_text(lock,encoding='utf-8')
        (tmp/SBOM).write_text(json.dumps(sbom,indent=2,sort_keys=True)+'\n',encoding='utf-8')
        (tmp/MANIFEST).write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n',encoding='utf-8')
        # Verify the complete set of pins can be installed offline with hashes;
        # --ignore-installed keeps the check independent of the container's packages.
        cmd=[sys.executable,'-m','pip','install','--dry-run','--ignore-installed',
             '--require-hashes','--no-index','--find-links',str(wheelhouse),
             '-r',str(tmp/LOCK)]
        subprocess.run(cmd,check=True,timeout=timeout)
        compare_documents(tmp,wheels,direct)
        tmp.rename(output)
    return {'status':'GENERATED_AND_PIP_HASH_DRY_RUN_PASSED_NOT_PRODUCTION_READY',
            'wheel_count':len(wheels),'output':'milestones/phase27/artifacts','production_ready':False}


def verify(output:Path, run_pip:bool=False)->dict:
    wheels=collect(output/'wheelhouse')
    result=compare_documents(output,wheels,direct_requirements(DIRECT))
    if run_pip:
        if sys.version_info[:2] != (3,12) or sys.platform != 'linux':
            raise ValueError('offline pip dry-run must run in Linux Python 3.12 container')
        subprocess.run([sys.executable,'-m','pip','install','--dry-run','--ignore-installed',
                        '--require-hashes','--no-index','--find-links',str(output/'wheelhouse'),
                        '-r',str(output/LOCK)],check=True,timeout=180)
        result['offline_pip_hash_dry_run']='PASS'
    return result


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--generate',action='store_true')
    mode.add_argument('--verify',action='store_true')
    p.add_argument('--ack-network',action='store_true',help='Explicit consent for pip download from PyPI')
    p.add_argument('--verify-install',action='store_true',help='Verify offline pip resolver in Python 3.12 Linux')
    p.add_argument('--output',type=Path,default=DEFAULT_OUTPUT)
    args=p.parse_args(argv)
    try:
        target=validate_target(args.output)
        if args.generate:
            if not args.ack_network: raise ValueError('generation requires --ack-network')
            if args.verify_install: raise ValueError('--verify-install works only with --verify')
            result=generate(target)
        else:
            if args.ack_network: raise ValueError('verification must be network-free')
            result=verify(target,args.verify_install)
        print(json.dumps(result,indent=2,sort_keys=True))
        return 0
    except (ValueError,OSError,subprocess.CalledProcessError,subprocess.TimeoutExpired,zipfile.BadZipFile) as exc:
        print(json.dumps({'status':'BLOCKED','reason':str(exc)[:300], 'production_ready':False},indent=2))
        return 2

if __name__=='__main__':
    sys.exit(main())
