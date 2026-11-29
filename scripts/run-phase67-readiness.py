#!/usr/bin/env python3
"""Phase 67 offline readiness preflight: NEVER opens connections or executes fencing."""
import argparse
import datetime as dt
import importlib.util
import ipaddress
import json
import re
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
DIR=ROOT/'milestones/phase67'
REPORT=DIR/'local-reports'/'phase67-decision.json'
REQUIRED={'failure_domain_independence','etcd_mtls','patroni_rest_tls_auth','network_default_deny',
'independent_fencing_confirmed','fence_failure_unknown_blocked','quorum_partition','concurrent_writers','rpo_rto','backup_restore'}

def load_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))

def _list_dict(v):
    return isinstance(v,list) and all(isinstance(x,dict) for x in v)

def _looks_like_placeholder_address(v):
    if not isinstance(v,str) or not v.strip(): return True
    try:
        ip=ipaddress.ip_address(v.strip())
        # Loopback, TEST-NET examples, documentation addresses, link-local and local-only are not acceptable host evidence.
        return not ip.is_global
    except ValueError:
        return bool(re.search(r'(example|invalid|localhost|\.test$|^TODO|^<|\s)',v,re.I)) or '.' not in v

def validate(inventory,security,fencing,evidence):
    errors=[]; outstanding=[]
    def fail(code,msg): errors.append({'gate':code,'message':msg})
    def pending(code,msg): outstanding.append({'gate':code,'message':msg})
    if not all(isinstance(d,dict) for d in (inventory,security,fencing,evidence)):
        return [{'gate':'schema','message':'All four JSON inputs must be objects'}],[]
    # Phase 66 reference topology must still pass; same placement rules are enforced below.
    if inventory.get('schema_version')!=1: fail('inventory_version','Unsupported inventory schema')
    hosts=inventory.get('hosts'); etcd=inventory.get('etcd_members'); pg=inventory.get('postgres_nodes')
    if not _list_dict(hosts) or len(hosts)<3:
        fail('hosts','Need >=3 distinct host records');hosts=[]
    ids=[h.get('id') for h in hosts]
    domains=[h.get('failure_domain') for h in hosts]
    if any(not isinstance(x,str) or not x for x in ids+domains) or len(set(ids))!=len(ids):
        fail('host_identity','Unique host IDs and nonempty failure domains required')
    if len(set(domains))!=len(domains): fail('failure_domains','Every host must be placed in a distinct failure domain')
    by_id={h.get('id'):h for h in hosts}
    if not _list_dict(etcd) or len(etcd)<3 or len(etcd)%2!=1:
        fail('etcd_members','Odd count >=3 required');etcd=[]
    etcdhosts=[n.get('host') for n in etcd]
    if any(x not in by_id for x in etcdhosts) or len(set(etcdhosts))!=len(etcdhosts) or len(set(by_id[x]['failure_domain'] for x in etcdhosts if x in by_id))!=len(etcdhosts):
        fail('etcd_placement','etcd members require distinct known hosts/domains')
    if not _list_dict(pg) or len(pg)<2:
        fail('postgres_nodes','At least two PostgreSQL nodes required');pg=[]
    pghosts=[n.get('host') for n in pg]
    if any(x not in by_id for x in pghosts) or len(set(pghosts))!=len(pghosts):fail('postgres_placement','PostgreSQL nodes require distinct known hosts')
    if any(n.get('storage')!='host_local_dedicated' for n in pg):fail('storage','Shared writable database storage forbidden')
    for h in hosts:
        if _looks_like_placeholder_address(h.get('management_address')):pending('host_address_'+str(h.get('id')),'Live host address and DNS evidence not configured')
        if not h.get('provider_instance_id') or not h.get('failure_domain_attestation') or h.get('independent_power_domain_verified') is not True:
            pending('host_attestation_'+str(h.get('id')),'Independent power/instance placement unverified')
    for node in pg:
        if node.get('storage_verified') is not True:pending('storage_evidence_'+str(node.get('id')),'Dedicated storage not independently verified')
    if inventory.get('scope')!='TEMPLATE_NOT_DEPLOYED':
        fail('inventory_scope','This tool accepts only undeployed inventory templates; use a separately authorized live tool for real preflight')
    if inventory.get('operator_approved_for_real_preflight') is True:
        fail('no_live_execution','No real preflight approval accepted by offline validator')
    if inventory.get('change_control_ticket') is None:pending('change_control','Change-control ticket not recorded')
    for section,keys in [('etcd',['peer_tls_required','client_tls_required','verify_peer_identity']),('patroni',['https_required','rest_auth_required','client_auth_required'])]:
        cfg=security.get(section)
        if not isinstance(cfg,dict):cfg={};fail('security_'+section,'Security section missing')
        for key in keys:
            if cfg.get(key) is not True:fail('security_'+section+'_'+key,'Required security policy disabled')
        for key in ['ca_file','cert_file','key_file']:
            value=cfg.get(key)
            if not value:pending('tls_material_'+section+'_'+key,'Certificate material not configured')
            elif not isinstance(value,str) or '-----BEGIN' in value or re.search(r'(?i)(password|secret|token)\s*[:=]',value):
                fail('tls_reference_'+section+'_'+key,'Specify filesystem reference, never embedded key/secret')
            else:
                # This offline step does not read secrets; existence is not certification of validity.
                pending('tls_unverified_'+section+'_'+key,'File reference supplied but no authenticated endpoint/certificate handshake performed')
    net=security.get('network') if isinstance(security.get('network'),dict) else {}
    if net.get('default_deny') is not True:fail('default_deny','Network ACLs must be deny-by-default')
    if net.get('allowed_ingress_documented') is not True or not net.get('acl_evidence'):pending('acl_evidence','No verified ACL evidence')
    rotation=security.get('rotation') if isinstance(security.get('rotation'),dict) else {}
    if rotation.get('enabled') is not True:fail('rotation','Certificate rotation policy required')
    if not rotation.get('documented_schedule') or not rotation.get('revocation_procedure'):pending('rotation_evidence','Certificate lifecycle runbook incomplete')
    if security.get('no_embedded_private_keys') is not True:fail('no_secrets','No embedded private keys allowed')
    if fencing.get('scope')!='CONTRACT_NO_EXECUTOR' or fencing.get('executor_configured') is not False:
        fail('no_fence_execution','Fencing code/executor is NOT authorized in Phase 67')
    if fencing.get('authority')!='independent_from_database_host' or fencing.get('mechanism') not in ('cloud_instance_fence','hypervisor_power_off','out_of_band_power'):
        fail('fence_independence','Independent physical/instance fencing required')
    for key in ['principal_separated_from_db','require_identity_match','require_fresh_controller_confirmation','verified_off_before_new_writer']:
        if fencing.get(key) is not True:fail('fence_'+key,'Fail-closed fence contract requirement missing')
    for key in ['unknown_outcome','failure_outcome']:
        if fencing.get(key)!='BLOCK':fail('fence_'+key,'Unknown/failure must BLOCK')
    expected={'request_id','target_instance_id','controller_identity','requested_at','confirmed_at','provider_state','evidence_digest'}
    fields=fencing.get('audit_fields')
    if not isinstance(fields,list) or not expected.issubset(set(fields)):
        fail('fence_audit','Required audit fields missing')
    if fencing.get('cloud_endpoint') or fencing.get('credential_reference'):
        pending('fence_endpoint','Controller wiring not validated; no execution attempted')
    else:pending('fence_controller','Independent fencing controller not connected or tested')
    if evidence.get('scope')!='EVIDENCE_REGISTER_NOT_COLLECTED':fail('evidence_scope','Do not mark external evidence as executed through offline tool')
    rows=evidence.get('required')
    if not _list_dict(rows):fail('evidence_records','Evidence register invalid');rows=[]
    types=[x.get('type') for x in rows]
    if len(types)!=len(set(types)) or set(types)!=REQUIRED:fail('evidence_categories','Missing/duplicate mandatory evidence categories')
    for r in rows:
        if r.get('status')!='MISSING':fail('evidence_unverified_'+str(r.get('type')),'Offline template cannot certify or import external evidence')
        pending('evidence_'+str(r.get('type')),'Independent evidence not collected/verified')
    return errors,outstanding

def decision(inventory,security,fencing,evidence):
    errors,pending=validate(inventory,security,fencing,evidence)
    return {'phase':67,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
        'scope':'offline-multi-host-deployment-readiness-templates-only',
        'configuration_policy':'PASS' if not errors else 'BLOCKED',
        'deployment_readiness':'BLOCKED','real_multi_host_executed':False,
        'independent_fencing_executed':False,'network_tls_handshake_executed':False,
        'concurrent_writer_safety_proven':'NOT_PROVEN','rpo_proven':'NOT_PROVEN',
        'ha':'NOT_PROVEN','production':'BLOCKED','production_ready':False,
        'findings':errors,'missing_external_evidence':pending,
        'next_step':'Populate verified inventory and certificates in authorized environment, select fencing provider and execute independent multi-host tests in a later controlled stage'}

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action',choices=['validate'])
    for name in ['inventory','security','fencing','evidence']:
        ap.add_argument('--'+name,type=Path,default=DIR/({'inventory':'inventory-template.json','security':'security-template.json','fencing':'fencing-contract.json','evidence':'evidence-register.json'}[name]))
    ap.add_argument('--output',type=Path,default=REPORT)
    a=ap.parse_args(argv)
    try:
        docs=[load_json(getattr(a,n)) for n in ['inventory','security','fencing','evidence']]
        report=decision(*docs)
    except (OSError,ValueError) as exc:
        report={'phase':67,'configuration_policy':'BLOCKED','deployment_readiness':'BLOCKED',
                'production':'BLOCKED','ha':'NOT_PROVEN','findings':[{'gate':'input','message':str(exc)}]}
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('PHASE67_CONFIGURATION_POLICY: '+report['configuration_policy'])
    print('PHASE67_DEPLOYMENT_READINESS: BLOCKED')
    print('PHASE67_MULTI_HOST_HA: NOT_PROVEN')
    print('PRODUCTION: BLOCKED')
    print('REPORT: '+str(a.output.resolve()))
    return 0 if report['configuration_policy']=='PASS' else 1

if __name__=='__main__':sys.exit(main())
