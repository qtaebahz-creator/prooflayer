#!/usr/bin/env python3
"""ProofLayer Phase35: fail-closed offline/optional local candidate Caddy qualification.

A passing candidate is only eligible for *disposable* runtime testing, not production.
No image builds, registry pulls, production changes, vulnerability ignores, or database actions.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'milestones/phase35/local-reports/phase35-candidate-decision.json'
SEV=('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')
MODS=('http.handlers.reverse_proxy','http.handlers.headers','tls.certificates.load_files')
RISK='CVE-2026-116587'


def digest(path:Path)->str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def trivy_summary(raw):
    if not isinstance(raw,dict) or not isinstance(raw.get('Results'),list) or not raw['Results']:
        raise ValueError('missing nonempty Trivy Results')
    counts={s:0 for s in SEV}; items=[]
    for result in raw['Results']:
        if not isinstance(result,dict): raise ValueError('invalid Trivy target')
        vulns=result.get('Vulnerabilities',[])
        if vulns is None: vulns=[]
        if not isinstance(vulns,list): raise ValueError('invalid vulnerabilities')
        for v in vulns:
            if not isinstance(v,dict) or not isinstance(v.get('VulnerabilityID'),str) or not v['VulnerabilityID']:
                raise ValueError('incomplete vulnerability identity')
            sev=v.get('Severity','UNKNOWN')
            if sev not in SEV: raise ValueError('unrecognized severity')
            counts[sev]+=1
            items.append({'id':v['VulnerabilityID'],'severity':sev,'package':v.get('PkgName')})
    return counts,items


def evaluate(trivy,build_info,modules,image_id,source_revision=None):
    """Never approves production; prevents staging qualification with unpatched/unknown findings."""
    reasons=[]; counts={}; findings=[]
    if not re.fullmatch(r'sha256:[0-9a-f]{64}',str(image_id)):
        reasons.append('candidate local image identity missing or invalid')
    try:
        counts,findings=trivy_summary(trivy)
    except (ValueError,TypeError) as e: reasons.append('Trivy invalid: '+str(e))
    if any(counts.get(s,0) for s in ('HIGH','CRITICAL','UNKNOWN')):
        reasons.append('severe/unknown vulnerability findings remain; no suppression permitted')
    if any(v['id']==RISK for v in findings):
        reasons.append('specific go-jose JWK risk still reported')
    if not isinstance(build_info,str) or 'github.com/caddyserver/caddy/v2' not in build_info:
        reasons.append('Caddy build-info missing or untrusted')
    if isinstance(build_info,str) and re.search(r'github\.com/go-jose/go-jose/v3\s',build_info):
        reasons.append('compiled Caddy still includes go-jose/v3')
    if not isinstance(modules,str):
        reasons.append('Caddy module inventory missing')
    else:
        for module in MODS:
            if module not in modules.split(): reasons.append('Caddy required module missing: '+module)
    if source_revision is not None and not re.fullmatch(r'[0-9a-f]{40}',source_revision):
        reasons.append('invalid source commit SHA')
    if not source_revision: reasons.append('reproducible source revision not supplied')
    return {'phase':35,'scope':'LOCAL_CADDY_CANDIDATE_ONLY',
            'evaluated_utc':datetime.now(timezone.utc).isoformat(),
            'candidate_image_id':image_id,'source_revision':source_revision,
            'counts':counts,'findings':findings,
            'module_expectations':list(MODS),
            'candidate_staging_gate':'PASS' if not reasons else 'BLOCKED',
            'production_gate':'BLOCKED','production_ready':False,
            'runtime_validation':'NOT_PERFORMED_BY_THIS_GATE',
            'blocking_reasons':reasons+[
             'A vulnerability-free static scan does not validate HTTPS, session isolation, or PKI behavior',
             'Phase34 disposable tests and independent deployment authorization are still required',
             'MEDIUM findings need risk owner triage and signed release provenance review']}


def local_command(args):
    p=subprocess.run(args,capture_output=True,text=True,check=False)
    if p.returncode: raise RuntimeError('failed: '+ ' '.join(args)+': '+p.stderr[:400])
    return p.stdout


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--ack-local-scan',action='store_true')
    ap.add_argument('--candidate-image',default='')
    ap.add_argument('--source-revision',default='')
    ap.add_argument('--report',default='')
    ap.add_argument('--build-info',default='')
    ap.add_argument('--modules',default='')
    a=ap.parse_args(argv)
    if not a.ack_local_scan: ap.error('--ack-local-scan required')
    if bool(a.candidate_image)==bool(a.report):
        ap.error('choose exactly one of --candidate-image or --report')
    try:
        if a.candidate_image:
            if not re.fullmatch(r'[a-zA-Z0-9_./:@-]{1,200}',a.candidate_image):
                raise ValueError('invalid candidate image reference')
            if a.candidate_image=='prooflayer-phase32-caddy:test':
                raise ValueError('Phase32 baseline image is not a remediation candidate')
            image_id=json.loads(local_command(['docker','image','inspect',a.candidate_image,'--format','{{json .Id}}']).strip())
            # No --ignorefile, ignore-unfixed, or severity-filtered bypass.
            raw=json.loads(local_command(['trivy','image','--scanners','vuln','--format','json',a.candidate_image]))
            bi=local_command(['docker','run','--rm','--network','none','--entrypoint','caddy',a.candidate_image,'build-info'])
            mods=local_command(['docker','run','--rm','--network','none','--entrypoint','caddy',a.candidate_image,'list-modules'])
            hashes={}
        else:
            if not (a.build_info and a.modules): ap.error('--report needs --build-info and --modules')
            paths=[Path(a.report),Path(a.build_info),Path(a.modules)]
            if not all(p.is_file() for p in paths): raise ValueError('offline evidence files missing')
            raw=json.loads(paths[0].read_text(encoding='utf-8'))
            bi=paths[1].read_text(encoding='utf-8'); mods=paths[2].read_text(encoding='utf-8')
            image_id=raw.get('ArtifactID','')
            hashes={p.name:digest(p) for p in paths}
        d=evaluate(raw,bi,mods,image_id,a.source_revision or None)
        d['evidence_sha256']=hashes
    except (OSError,ValueError,RuntimeError,json.JSONDecodeError,TypeError) as exc:
        d={'phase':35,'scope':'LOCAL_CADDY_CANDIDATE_ONLY','candidate_staging_gate':'BLOCKED',
           'production_gate':'BLOCKED','production_ready':False,
           'blocking_reasons':['candidate evidence unavailable: '+str(exc)]}
    OUT.parent.mkdir(parents=True,exist_ok=True)
    OUT.write_text(json.dumps(d,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('PHASE35_CADDY_CANDIDATE:',d['candidate_staging_gate'])
    print('PRODUCTION: BLOCKED')
    print('REPORT:',OUT)
    if d['blocking_reasons']:
        for reason in d['blocking_reasons']: print('REVIEW:',reason)
    return 0 if d['candidate_staging_gate']=='PASS' else 2

if __name__=='__main__':sys.exit(main())
