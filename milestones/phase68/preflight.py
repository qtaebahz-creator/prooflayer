"""Phase68 offline-only policy and preflight validation; never probes hosts or executes fencing."""
from __future__ import annotations
import datetime as dt
import hashlib
import ipaddress
import json
import re
from pathlib import Path

EXPECTED_MODES={'etcd','patroni'}
SECRET_PATTERN=re.compile(r'-----BEGIN (?:.* )?PRIVATE KEY-----|(?:password|api[_-]?key|secret|token)\s*[:=]',re.I)


def address_policy(value):
    if value is None or value == '': return 'PENDING'
    if not isinstance(value,str) or value != value.strip() or len(value)>253: return 'REJECT'
    if value.startswith('[') or ':' in value or '/' in value or '@' in value: return 'REJECT'
    try:
        ip=ipaddress.ip_address(value)
        return 'PASS_FORMAT_ONLY' if ip.is_global else 'REJECT'
    except ValueError:
        if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+',value):return 'REJECT'
        if any(x in value.lower() for x in ('.example','.invalid','.test','.localhost')):return 'REJECT'
        return 'PASS_FORMAT_ONLY'


def reference_policy(value):
    if not value:return 'PENDING'
    if not isinstance(value,str) or len(value)>512 or SECRET_PATTERN.search(value) or '\x00' in value:return 'REJECT'
    if value.strip()!=value or value.startswith(('http://','https://','file://','~')):return 'REJECT'
    if any(part=='..' for part in value.replace('\\','/').split('/')):return 'REJECT'
    return 'REFERENCE_ONLY'


def evaluate(inventory,security,fencing):
    """Offline assessment: rejects policy defects, never upgrades a real-world deployment gate."""
    errors=[];pending=[]
    def err(code):errors.append(code)
    def miss(code):pending.append(code)
    if not all(isinstance(x,dict) for x in (inventory,security,fencing)):
        return ['invalid_document'],[]
    hosts=inventory.get('hosts',[])
    if not isinstance(hosts,list) or len(hosts)<3 or not all(isinstance(h,dict) for h in hosts):
        err('host_inventory'); hosts=[]
    ids=[h.get('id') for h in hosts]
    domains=[h.get('failure_domain') for h in hosts]
    if any(not isinstance(i,str) or not i for i in ids+domains) or len(set(ids))!=len(ids) or len(set(domains))!=len(domains):err('failure_domain_independence')
    for h in hosts:
        n=str(h.get('id'))
        a=address_policy(h.get('management_address'))
        if a=='REJECT':err('invalid_address_'+n)
        if a=='PENDING':miss('host_address_'+n)
        if a=='PASS_FORMAT_ONLY':miss('host_address_runtime_verification_'+n)
        if not h.get('failure_domain_attestation') or h.get('independent_power_domain_verified') is not True:miss('host_attestation_'+n)
    for mode in EXPECTED_MODES:
        cfg=security.get(mode)
        if not isinstance(cfg,dict):err('missing_security_'+mode);continue
        for field in ('ca_file','cert_file','key_file'):
            status=reference_policy(cfg.get(field))
            if status=='REJECT':err('invalid_reference_'+mode+'_'+field)
            else:miss('unverified_tls_'+mode+'_'+field)
        flags=('peer_tls_required','client_tls_required','verify_peer_identity') if mode=='etcd' else ('https_required','rest_auth_required','client_auth_required')
        if any(cfg.get(f) is not True for f in flags):err('tls_policy_'+mode)
    if not isinstance(security.get('network'),dict) or security['network'].get('default_deny') is not True:err('default_deny_required')
    if security.get('no_embedded_private_keys') is not True:err('secret_policy_required')
    if fencing.get('executor_configured') is not False or fencing.get('scope')!='CONTRACT_NO_EXECUTOR':err('fence_executor_forbidden')
    if fencing.get('unknown_outcome')!='BLOCK' or fencing.get('failure_outcome')!='BLOCK':err('fail_closed_required')
    if fencing.get('verified_off_before_new_writer') is not True or fencing.get('require_identity_match') is not True:err('verified_fence_required')
    miss('independent_fencing_live_confirmation')
    miss('real_tls_handshake')
    miss('runtime_dns_acl_and_host_attestation')
    return errors,pending


def simulated_fence(request, response, now_seconds):
    """Strict simulation of evidence-gate logic. CONFIRMED is a simulated outcome only."""
    if not isinstance(request,dict) or not isinstance(response,dict):return 'BLOCK_INVALID_INPUT'
    if request.get('execution_allowed') is not False:return 'BLOCK_EXECUTION_FORBIDDEN'
    if not isinstance(now_seconds,(int,float)) or isinstance(now_seconds,bool):return 'BLOCK_CLOCK'
    if response.get('outcome')!='CONFIRMED_OFF':return 'BLOCK_UNCONFIRMED'
    if response.get('simulated') is not True:return 'BLOCK_NOT_SIMULATED'
    for k in ('request_id','target_instance_id'):
        if not request.get(k) or response.get(k)!=request.get(k):return 'BLOCK_IDENTITY_MISMATCH'
    if not response.get('controller_identity') or not response.get('evidence_digest'):return 'BLOCK_EVIDENCE_INCOMPLETE'
    at=response.get('confirmed_at_epoch')
    if not isinstance(at,(int,float)) or isinstance(at,bool) or at>now_seconds or now_seconds-at>30:return 'BLOCK_STALE_EVIDENCE'
    if response.get('provider_state')!='OFF':return 'BLOCK_PROVIDER_STATE'
    return 'SIMULATED_CONFIRMATION_ONLY'


def digest_audit(entry):
    """Unkeyed integrity digest for local simulation, NOT a provider signature or attestation."""
    return hashlib.sha256(json.dumps(entry,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()


def run_scenarios():
    req={'execution_allowed':False,'request_id':'sim-001','target_instance_id':'sim-host-a'}
    good={'simulated':True,'outcome':'CONFIRMED_OFF','request_id':'sim-001','target_instance_id':'sim-host-a','provider_state':'OFF','controller_identity':'mock-controller','evidence_digest':'simulation-not-proof','confirmed_at_epoch':100}
    cases={'confirmed':good,'failed':{**good,'outcome':'FAILED'},'unknown':{**good,'outcome':'UNKNOWN'},'timeout':{**good,'outcome':'TIMEOUT'},'stale':{**good,'confirmed_at_epoch':60},'future':{**good,'confirmed_at_epoch':102},'wrong_target':{**good,'target_instance_id':'sim-host-b'},'wrong_request':{**good,'request_id':'sim-999'},'missing_controller':{**good,'controller_identity':''},'missing_evidence':{**good,'evidence_digest':''},'not_off':{**good,'provider_state':'ON'},'not_simulated':{**good,'simulated':False}}
    out={}
    for name,evidence in cases.items():
        result=simulated_fence(req,evidence,100)
        out[name]={'result':result,'audit_digest':digest_audit({'case':name,'request':req,'response':evidence,'decision':result})}
    return out


def decision(inventory,security,fencing):
    errors,pending=evaluate(inventory,security,fencing)
    scenarios=run_scenarios()
    scenario_pass=(scenarios['confirmed']['result']=='SIMULATED_CONFIRMATION_ONLY' and all(x['result'].startswith('BLOCK_') for k,x in scenarios.items() if k!='confirmed'))
    return {'phase':68,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),'scope':'offline-policy-and-fencing-simulator-only',
        'configuration_policy':'PASS' if not errors else 'BLOCKED',
        'fencing_simulator':'PASS' if scenario_pass else 'BLOCKED',
        'simulation_cases':{k:v['result'] for k,v in scenarios.items()},
        'simulation_audit_digests':{k:v['audit_digest'] for k,v in scenarios.items()},
        'preflight_readiness':'BLOCKED','live_network_probes_executed':False,'tls_handshake_executed':False,
        'live_fencing_executed':False,'independent_hosts_verified':False,
        'concurrent_writer_safety_proven':'NOT_PROVEN','rpo_proven':'NOT_PROVEN',
        'ha':'NOT_PROVEN','production':'BLOCKED','production_ready':False,
        'policy_findings':errors,'missing_live_evidence':pending,
        'notes':['Fencing provider is a deterministic in-memory simulator; simulation confirmations never authorize real promotion.',
                 'TLS paths are references only; no certificate file is opened or network connection performed.']}
