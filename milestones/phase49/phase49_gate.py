#!/usr/bin/env python3
"""Phase49 independent local trust root, signing-key authorization and revocation."""
from __future__ import annotations
import argparse,datetime as dt,json,os,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from milestones.phase46.signing import canonical
from milestones.phase47.sbom import safe_file,json_evidence_bytes
from milestones.phase48.phase48_gate import environment
from milestones.phase48.provenance import verify_upstream,verify_observation
from milestones.phase49.trust import (initial_registry,sign_registry,verify_registry,rotate,revoke,
                            verify_signed_release_attestations,parse_time)
OUT=ROOT/'milestones/phase49/local-reports'; REG=OUT/'signed-trust-registry.json'; REPORT=OUT/'phase49-decision.json'

def external(path):
    if not path:raise ValueError('external key path required')
    raw=Path(path)
    if raw.is_symlink():raise ValueError('symbolic-link key paths not allowed')
    p=raw.resolve(strict=True)
    if p.is_relative_to(ROOT.resolve()) or not p.is_file():
        raise ValueError('external PEM key must be regular file outside project')
    return p.read_bytes()

def safe_json(rel):return json.loads(safe_file(ROOT,rel))

def verify_artifacts(release_public:bytes,registry:dict):
    now=dt.datetime.now(dt.timezone.utc)
    phase46=safe_json('milestones/phase46/local-reports/release-signed.json')
    phase47=safe_json('milestones/phase47/local-reports/release-sbom-signed.json')
    phase48=safe_json('milestones/phase48/local-reports/build-observation-signed.json')
    verify_signed_release_attestations(registry,release_public,phase46,phase47,phase48,now)
    # Existing independent verification rerun: signed phase47 manifest, actual image IDs,
    # signed phase48 materials and identical upstream signatures.
    images,docker,trivy=environment()
    verify_upstream(ROOT,release_public,images)
    verify_observation(phase48,release_public,ROOT,images,docker,trivy)
    state=safe_json('milestones/phase48/local-reports/phase48-decision.json')
    if state.get('phase')!=48 or state.get('signature')!='VERIFIED' or state.get('observation')!='PASS' or state.get('production')!='BLOCKED':
        raise ValueError('Phase48 was not verified')
    return True

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action',choices=('init','verify','rotate','revoke'))
    ap.add_argument('--root-public-key',required=True)
    ap.add_argument('--root-private-key')
    ap.add_argument('--release-public-key',required=True)
    ap.add_argument('--new-public-key')
    ap.add_argument('--not-after')
    ap.add_argument('--not-before')
    args=ap.parse_args(argv)
    report={'phase':49,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),'action':args.action,
            'root_signature':'NOT_RUN','key_policy':'NOT_RUN','upstream':'NOT_RUN',
            'production_ready':False,'production':'BLOCKED','errors':[]}
    try:
        if args.action in ('init','rotate','revoke') and not args.root_private_key:
            raise ValueError('root private key is required for registry changes')
        root_public=external(args.root_public_key)
        release_public=external(args.release_public_key)
        root_private=external(args.root_private_key) if args.action in ('init','rotate','revoke') else None
        now=dt.datetime.now(dt.timezone.utc)
        if args.action=='init':
            if REG.exists():raise ValueError('trust registry exists; refusing overwrite')
            start=args.not_before or (now-dt.timedelta(minutes=2)).strftime('%Y-%m-%dT%H:%M:%SZ')
            end=args.not_after
            if not end or parse_time(end)<=now:raise ValueError('future --not-after required')
            registry=initial_registry(root_public,release_public,start,end)
            signed=sign_registry(registry,root_private,root_public)
            verify_registry(signed,root_public)
            # Fail-closed: do not create registry without fresh valid upstream.
            verify_artifacts(release_public,registry)
            OUT.mkdir(parents=True,exist_ok=True)
            REG.write_bytes(json_evidence_bytes(signed))
            report.update(root_signature='VERIFIED',key_policy='PASS',upstream='PASS')
            print('PASS PHASE49_INDEPENDENT_ROOT_SIGNED_REGISTRY')
            print('PASS PHASE49_SCOPED_RELEASE_SIGNER_AUTHORIZED')
            print('PASS PHASE49_VERIFIED_PHASE48_UPSTREAM')
        elif args.action=='verify':
            registry=verify_registry(safe_json('milestones/phase49/local-reports/signed-trust-registry.json'),root_public)
            report['root_signature']='VERIFIED'
            verify_artifacts(release_public,registry)
            report.update(key_policy='PASS',upstream='PASS')
            print('PASS PHASE49_INDEPENDENT_ROOT_SIGNATURE')
            print('PASS PHASE49_SCOPES_VALIDITY_NOT_REVOKED')
            print('PASS PHASE49_SIGNED_PHASE48_AND_SBOM_TRUST_CHAIN')
        else:
            signed=safe_json('milestones/phase49/local-reports/signed-trust-registry.json')
            registry=verify_registry(signed,root_public)
            report['root_signature']='VERIFIED'
            if args.action=='rotate':
                if not args.new_public_key or not args.not_after:raise ValueError('new public key / expiry required')
                new_public=external(args.new_public_key)
                start=args.not_before or (now-dt.timedelta(minutes=2)).strftime('%Y-%m-%dT%H:%M:%SZ')
                if parse_time(args.not_after)<=now:raise ValueError('future expiry required')
                registry=rotate(registry,release_public,new_public,start,args.not_after)
            else:registry=revoke(registry,release_public)
            signed=sign_registry(registry,root_private,root_public)
            verify_registry(signed,root_public)
            # Both mutation operations intentionally invalidate old key authorization.
            from milestones.phase49.trust import authorize
            scope='phase46.release'
            try:authorize(registry,release_public,scope,now)
            except ValueError:pass
            else:raise ValueError('old signer still authorized after mutation')
            OUT.mkdir(parents=True,exist_ok=True)
            tmp=OUT/'signed-trust-registry.json.next'
            with tmp.open('xb') as f:f.write(json_evidence_bytes(signed))
            os.replace(tmp,REG)
            report.update(root_signature='VERIFIED',key_policy='MUTATED_EXPECT_VERIFY_BLOCKED',upstream='NOT_RUN')
            print('PASS PHASE49_ROOT_AUTHORIZED_'+args.action.upper())
            print('PASS PHASE49_OLD_SIGNER_REVOKED')
    except (ValueError,OSError,TypeError,KeyError,IndexError,json.JSONDecodeError) as exc:
        report['errors'].append(str(exc))
    OUT.mkdir(parents=True,exist_ok=True)
    REPORT.write_bytes(json_evidence_bytes(report))
    ok=(not report['errors'] and report['root_signature']=='VERIFIED' and
        report['key_policy'] in ('PASS','MUTATED_EXPECT_VERIFY_BLOCKED'))
    print('PHASE49_TRUST:', 'PASS' if ok else 'BLOCKED')
    print('PHASE49_UPSTREAM:',report['upstream'])
    print('PRODUCTION: BLOCKED')
    print('REPORT:',REPORT)
    if report['errors']:print('ERROR:',report['errors'][0],file=sys.stderr)
    return 0 if ok else 2
if __name__=='__main__':sys.exit(main())
