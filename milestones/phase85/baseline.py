"""Phase85 safe signed live observation + linearizable read witness.

Read-only proof of reachable endpoints in this trial; never sufficient proof
of physically independent hosts, independent fault domains, HA, or production.
"""
from __future__ import annotations
import re, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from milestones.phase80 import evidence as e
from milestones.phase84.baseline import assess_baseline

SCHEMA='prooflayer-phase85-linearizable-baseline-v1'
CHALLENGE=re.compile(r'^[0-9a-f]{32,64}$')
CLAIM_FIELDS={'schema','phase80_receipt','challenge','host','endpoint','observed_at','linearizable_read_succeeded','linearizable_read_header','read_key','production','promotion_authorized','fencing_executed'}
READ_KEY='/prooflayer/phase85/readiness-readonly'

def read_header(raw):
    """Only header from etcdctl get JSON; never persist keys, values or secrets."""
    if not isinstance(raw,dict):raise ValueError('invalid_linearizable_json')
    h=raw.get('header')
    if not isinstance(h,dict):raise ValueError('linearizable_header_missing')
    for field in ('cluster_id','member_id'):
        if type(h.get(field)) is not int or h[field]<=0:raise ValueError('linearizable_header_invalid')
    return {'cluster_id':h['cluster_id'],'member_id':h['member_id']}

def witness_claim(phase80_receipt,challenge,read_result,*,now=None):
    if not isinstance(challenge,str) or not CHALLENGE.fullmatch(challenge):raise ValueError('fresh_operator_challenge_required')
    c=phase80_receipt['claim'];h=read_header(read_result)
    if h['cluster_id']!=c['cluster_id']:raise ValueError('read_cluster_id_mismatch')
    if h['member_id']!=c['member_id']:raise ValueError('read_member_id_mismatch')
    return {'schema':SCHEMA,'phase80_receipt':phase80_receipt,'challenge':challenge,
       'host':c['host'],'endpoint':c['endpoint'],'observed_at':int(now if now is not None else time.time()),
       'linearizable_read_succeeded':True,'linearizable_read_header':h,'read_key':READ_KEY,
       'production':'BLOCKED','promotion_authorized':False,'fencing_executed':False}

def sign_witness(claim,private):return e.sign_claim(claim,private)

def assess_live_baseline(topology,receipts,pins,*,challenge,now=None):
    if not isinstance(challenge,str) or not CHALLENGE.fullmatch(challenge):raise ValueError('fresh_operator_challenge_required')
    if not isinstance(receipts,list) or len(receipts)!=3:raise ValueError('three_witnesses_required')
    if not isinstance(pins,dict) or set(pins)!={n['id'] for n in topology['members']}:raise ValueError('three_pins_required')
    now=int(time.time()) if now is None else now
    origins=[];claims=[];seen=set()
    for receipt in receipts:
        if not isinstance(receipt,dict) or set(receipt)!={'claim','public_key_hex','signature_hex'}:raise ValueError('invalid_witness_shape')
        c=receipt['claim']
        if not isinstance(c,dict) or set(c)!=CLAIM_FIELDS:raise ValueError('invalid_witness_claim_shape')
        host=c['host']
        if host not in pins or host in seen:raise ValueError('duplicate_or_unknown_host')
        seen.add(host)
        if c['schema']!=SCHEMA or c['challenge']!=challenge or c['read_key']!=READ_KEY:raise ValueError('challenge_or_schema_mismatch')
        if c['production']!='BLOCKED' or c['promotion_authorized'] is not False or c['fencing_executed'] is not False:raise ValueError('unsafe_state_claim')
        if c['linearizable_read_succeeded'] is not True:raise ValueError('linearizable_read_not_observed')
        if type(c['observed_at']) is not int or c['observed_at']<now-300 or c['observed_at']>now+30:raise ValueError('stale_witness')
        if not isinstance(c['phase80_receipt'],dict):raise ValueError('missing_phase80_receipt')
        baseline=c['phase80_receipt']
        b=e.verify_receipt(baseline,pins[host],now=now)
        if b['host']!=host or b['endpoint']!=c['endpoint']:raise ValueError('cross_host_claim_mismatch')
        if c['linearizable_read_header'] != {'cluster_id':b['cluster_id'],'member_id':b['member_id']}:raise ValueError('linearizable_header_mismatch')
        try:
            raw=bytes.fromhex(receipt['public_key_hex']);sig=bytes.fromhex(receipt['signature_hex'])
            pub=Ed25519PublicKey.from_public_bytes(raw)
            if len(sig)!=64 or e.key_pin(pub)!=pins[host]:raise ValueError('signer_pin_mismatch')
            pub.verify(sig,e.canonical(c))
        except (ValueError,TypeError):raise ValueError('witness_signature_or_pin_invalid')
        except Exception:raise ValueError('witness_bad_signature')
        origins.append(baseline);claims.append(c)
    result=assess_baseline(topology,origins,pins,now=now)
    if max(c['observed_at'] for c in claims)-min(c['observed_at'] for c in claims)>60:raise ValueError('read_witness_time_window_exceeded')
    return dict(status='SIGNED_LIVE_BASELINE_EVIDENCE_CONSISTENT',three_signed_witnesses_verified=True,
      linearizable_reads_reported=3,three_baseline_receipts_verified=True,
      read_only=True,challenge_matched=True,baseline_evidence_status=result['status'],
      operator_supplied_pins_matched=True,out_of_band_pin_provenance_verified=False,
      network_observations_reported_by_collectors=True,independent_physical_hosts_proven=False,
      independent_fault_domains_proven=False,real_cross_host_quorum_resilience_proven=False,
      real_failure_injection_executed=False,external_fencing_executed=False,
      promotion_authorized=False,ha='NOT_PROVEN',rto='NOT_PROVEN',rpo='NOT_PROVEN',production='BLOCKED')
