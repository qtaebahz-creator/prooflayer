#!/usr/bin/env python3
"""Phase34: offline integrity and exposure review of *fresh Phase33* evidence.

Does not run Docker, connect to database, or approve production. Network exposure
and upstream dependency reachability cannot be inferred from these static checks.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / 'milestones/phase33/local-reports'
OUT = ROOT / 'milestones/phase34/local-reports/phase34-decision.json'
EXPECTED_TAGS = {'backend':'prooflayer-phase32-backend:local',
                 'proxy':'prooflayer-phase32-caddy:test',
                 'postgres':'prooflayer-phase32-postgres:test'}
KNOWN = 'CVE-2026-116587'
SEV = ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN')


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def extract_findings(report):
    if not isinstance(report,dict) or not isinstance(report.get('Results'),list) or not report['Results']:
        raise ValueError('Trivy Results missing or empty')
    findings=[]
    for record in report['Results']:
        if not isinstance(record,dict): raise ValueError('invalid Trivy Result')
        vulns=record.get('Vulnerabilities',[])
        if vulns is None: vulns=[]
        if not isinstance(vulns,list): raise ValueError('invalid vulnerabilities collection')
        for v in vulns:
            if not isinstance(v,dict) or not isinstance(v.get('VulnerabilityID'),str) or not v['VulnerabilityID']:
                raise ValueError('invalid vulnerability identity')
            if v.get('Severity') not in SEV: raise ValueError('unsupported/unknown vulnerability severity')
            findings.append({'id':v['VulnerabilityID'],'severity':v['Severity'],
                             'package':v.get('PkgName','UNKNOWN'),'target':record.get('Target','UNKNOWN'),
                             'installed':v.get('InstalledVersion'),'fixed':v.get('FixedVersion')})
    return findings


def evaluate(root:Path, evidence_dir:Path, max_age_hours:int=24, now=None):
    """Return fail-closed local-disposable decision, NEVER production approval."""
    now = now or datetime.now(timezone.utc)
    reasons=[]; hashes={}; counts={}; observed={}
    decision_path=evidence_dir/'phase33-decision.json'
    try:
        decision=json.loads(decision_path.read_text(encoding='utf-8'))
        if decision.get('phase')!=33 or decision.get('scope')!='LOCAL_DISPOSABLE_ONLY':
            reasons.append('phase33 scope or version invalid')
        if decision.get('disposable_rehearsal_gate')!='PASS' or decision.get('production_ready') is not False or decision.get('production_gate')!='BLOCKED':
            reasons.append('phase33 must PASS disposable and BLOCK production')
        dt=datetime.fromisoformat(decision['generated_utc'].replace('Z','+00:00'))
        age=(now-dt).total_seconds()/3600
        if dt.tzinfo is None or age<0 or age>max_age_hours:
            reasons.append('phase33 evidence not fresh within requested interval')
        images=decision.get('images',{})
        if set(images)!=set(EXPECTED_TAGS): reasons.append('phase33 image set mismatch')
        for role,tag in EXPECTED_TAGS.items():
            entry=images.get(role,{})
            if entry.get('tag')!=tag or entry.get('scanned') is not True or entry.get('identity_verified') is not True:
                reasons.append(role+': incomplete scan/image identity evidence')
            if not re.fullmatch(r'sha256:[0-9a-f]{64}',str(entry.get('local_image_id',''))):
                reasons.append(role+': invalid local image ID')
            path=evidence_dir/(role+'-trivy.json')
            hashes[str(path.relative_to(root)) if path.is_relative_to(root) else path.name]=file_sha256(path)
            findings=extract_findings(json.loads(path.read_text(encoding='utf-8')))
            if sorted(findings,key=lambda v: json.dumps(v,sort_keys=True)) != sorted(entry.get('findings',[]),key=lambda v:json.dumps(v,sort_keys=True)):
                reasons.append(role+': Trivy raw findings disagree with phase33 decision')
            actual_counts={severity:sum(v['severity']==severity for v in findings) for severity in SEV}
            counts[role]=actual_counts
            if actual_counts != entry.get('counts'):
                reasons.append(role+': Trivy counts disagree with phase33 decision')
            observed[role]={'local_image_id':entry.get('local_image_id'),'findings':findings}
        if counts.get('backend') != dict.fromkeys(SEV,0):
            reasons.append('backend vulnerabilities require review')
        for role in ('proxy','postgres'):
            if counts.get(role,{}).get('CRITICAL',0): reasons.append(role+': critical findings')
        proxy_high=[x for x in observed.get('proxy',{}).get('findings',[]) if x['severity'] in ('HIGH','UNKNOWN','CRITICAL')]
        if len(proxy_high)!=1 or proxy_high[0]['id']!=KNOWN or proxy_high[0]['package']!='github.com/go-jose/go-jose/v3' or proxy_high[0]['severity']!='HIGH':
            reasons.append('proxy severe findings differ from documented risk')
        if any(x['severity'] in ('HIGH','CRITICAL','UNKNOWN') for x in observed.get('postgres',{}).get('findings',[])):
            reasons.append('postgres high/critical/unknown finding')
    except (OSError,ValueError,KeyError,TypeError,AttributeError,json.JSONDecodeError) as exc:
        reasons.append('evidence unavailable/invalid: '+str(exc))
    # Scope guard reads EXACT local disposable fixture. Do not claim generic runtime safety.
    compose=root/'milestones/phase32/compose.phase32.yml'; caddy=root/'milestones/phase32/Caddyfile'
    try:
        cp=compose.read_text(encoding='utf-8'); cf=caddy.read_text(encoding='utf-8')
        for role,tag in EXPECTED_TAGS.items():
            if role!='backend' and 'image: '+tag not in cp: reasons.append(role+': unexpected Compose image')
        requirements={
          'loopback-only HTTPS host binding':'127.0.0.1:18443:8443' in cp,
          'ephemeral PostgreSQL storage':bool(re.search(r'tmpfs:\s*\n\s*- /var/lib/postgresql/data',cp)),
          'isolated Docker network':'isolated: {internal: true}' in cp,
          'Caddy read-only root':'read_only: true' in cp,
          'no-new-privileges flag':'no-new-privileges:true' in cp,
          'Caddy local TLS fixture':'https://localhost:8443' in cf,
          'Caddy reverse proxy to backend':'reverse_proxy backend:8090' in cf,
          'Caddy config has no explicitly exposed admin listener':not bool(re.search(r'(?m)^\s*admin\s+0\.0\.0\.0',cf)),
        }
        if 'down -v' in cp: requirements['no destructive down -v']=False
        for key,val in requirements.items():
            if not val: reasons.append('fixture scope control failed: '+key)
        hashes['milestones/phase32/compose.phase32.yml']=file_sha256(compose)
        hashes['milestones/phase32/Caddyfile']=file_sha256(caddy)
    except OSError as exc: reasons.append('fixture files missing: '+str(exc))
    return {'phase':34,'evaluated_utc':now.isoformat(), 'scope':'LOCAL_DISPOSABLE_ONLY',
            'phase33_evidence_sha256':file_sha256(decision_path) if decision_path.is_file() else None,
            'evidence_hashes':hashes,'counts':counts,
            'static_fixture_controls':locals().get('requirements',{}),
            'disposable_evidence_gate':'PASS' if not reasons else 'BLOCKED',
            'production_gate':'BLOCKED','production_ready':False,
            'reachability_assessment':'UNDETERMINED_STATIC_ONLY',
            'risk_id':KNOWN,
            'blocking_reasons':reasons+[
              'CVE-2026-116587 remains HIGH in compiled Caddy binary; reachable exploitation not proven or excluded',
              'MEDIUM findings require independent risk owner review',
              'image IDs are local identifiers, not registry manifest digests or signed provenance',
              'real deployment egress, Caddy admin reachability, secrets, durable rollback and approval unverified',
            ]}


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--ack-offline-evidence',action='store_true')
    ap.add_argument('--max-age-hours',type=int,default=24)
    args=ap.parse_args(argv)
    if not args.ack_offline_evidence: ap.error('requires --ack-offline-evidence')
    if not 1<=args.max_age_hours<=168: ap.error('max-age-hours must be 1..168')
    result=evaluate(ROOT,EVIDENCE,args.max_age_hours)
    OUT.parent.mkdir(parents=True,exist_ok=True)
    OUT.write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('PHASE34_DISPOSABLE_EVIDENCE:',result['disposable_evidence_gate'])
    print('REACHABILITY:',result['reachability_assessment'])
    print('PRODUCTION:',result['production_gate'])
    print('REPORT:',OUT)
    return 0 if result['disposable_evidence_gate']=='PASS' else 2

if __name__=='__main__':sys.exit(main())
