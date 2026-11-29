"""Phase 81: signed staged READ-ONLY etcd observations.

No fault injection, host attestation, quorum guarantee, or HA authorization.
Network errors are observations, NEVER conclusive evidence of why a host failed.
"""
from __future__ import annotations
import copy
import hashlib
import json
import re
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from milestones.phase80.evidence import canonical, validate_manifest, strict_private_endpoint

SCHEMA='prooflayer-phase81-stage-readonly-v1'
STAGES=('baseline','one_member_unreachable','two_members_unreachable','restored')
HOSTS=('etcd-a','etcd-b','etcd-c')
SIGNER_RE=re.compile(r'^[a-z][a-z0-9-]{2,31}$')
RUN_RE=re.compile(r'^[a-zA-Z0-9_-]{12,80}$')
MAX_SKEW_SECONDS=1800
MAX_STAGE_SPAN=3600
SUCCESS='RESPONDED'
FAIL='UNAVAILABLE_OBSERVED'


def pin_for_pub(pub:Ed25519PublicKey)->str:
    return hashlib.sha256(pub.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).hexdigest()


def _validate_observations(observations,topology):
    if not isinstance(observations,list) or len(observations)!=3:raise ValueError('exactly_three_observations_required')
    nodes={n['id']:n for n in topology['members']}
    if {o.get('host') for o in observations if isinstance(o,dict)}!=set(nodes):raise ValueError('missing_or_duplicate_target')
    for o in observations:
        if not isinstance(o,dict) or set(o)!={'host','endpoint','status','linearizable_read','member_id','cluster_id','leader_id','detail'}:
            raise ValueError('observation_shape')
        n=nodes[o['host']]
        if o['endpoint']!=f"https://{n['advertise_ip']}:{n['client_port']}":raise ValueError('endpoint_topology_mismatch')
        strict_private_endpoint(o['endpoint'])
        if o['status'] not in (SUCCESS,FAIL) or o['linearizable_read'] not in (SUCCESS,FAIL):raise ValueError('invalid_observation_state')
        if o['detail'] not in ('OK','NETWORK_OR_QUORUM_UNAVAILABLE','NO_QUORUM_RESPONSE'):
            raise ValueError('invalid_detail')
        if o['status']==SUCCESS:
            if not all(type(o[k]) is int and o[k]>0 for k in ('member_id','cluster_id','leader_id')):raise ValueError('missing_raft_identity')
        elif not all(o[k] is None for k in ('member_id','cluster_id','leader_id')):raise ValueError('fabricated_raft_identity')
        if o['linearizable_read']==SUCCESS and o['status']!=SUCCESS:raise ValueError('read_without_endpoint')
        if o['status']==SUCCESS and o['linearizable_read']==SUCCESS and o['detail']!='OK':raise ValueError('inconsistent_detail')
        if o['detail']=='OK' and o['linearizable_read']!=SUCCESS:raise ValueError('false_ok_detail')


def claim(*,stage,observer,run_id,challenge,observations,topology,at=None,source='fixture'):
    validate_manifest(topology)
    if stage not in STAGES or observer not in HOSTS or not RUN_RE.fullmatch(run_id):raise ValueError('invalid_phase81_identity')
    if not isinstance(challenge,str) or not re.fullmatch('[0-9a-f]{64}',challenge):raise ValueError('invalid_challenge')
    if source not in ('fixture','etcdctl_remote_readonly'):raise ValueError('invalid_source')
    _validate_observations(observations,topology)
    return dict(schema=SCHEMA,stage=stage,observer=observer,run_id=run_id,challenge=challenge,
        observed_at=int(time.time()) if at is None else at,source=source,
        observations=copy.deepcopy(observations),production='BLOCKED',
        promotion_authorized=False,fencing_executed=False,host_independence_proven=False)


def sign(c,key):
    if not isinstance(key,Ed25519PrivateKey):raise ValueError('ed25519_key_required')
    p=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    return {'claim':c,'public_key_hex':p.hex(),'signature_hex':key.sign(canonical(c)).hex()}


def verify(receipt,pin,topology,*,now=None):
    if not isinstance(receipt,dict) or set(receipt)!={'claim','public_key_hex','signature_hex'}:raise ValueError('invalid_receipt_shape')
    try:
        pubbytes=bytes.fromhex(receipt['public_key_hex']);sig=bytes.fromhex(receipt['signature_hex'])
        pub=Ed25519PublicKey.from_public_bytes(pubbytes)
        if len(sig)!=64:raise ValueError('bad_sig_len')
    except (ValueError,TypeError,KeyError):raise ValueError('invalid_public_or_signature')
    if pin_for_pub(pub)!=pin:raise ValueError('pin_mismatch')
    try:pub.verify(sig,canonical(receipt['claim']))
    except Exception:raise ValueError('invalid_signature')
    c=receipt['claim']
    if not isinstance(c,dict) or set(c)!={'schema','stage','observer','run_id','challenge','observed_at','source','observations','production','promotion_authorized','fencing_executed','host_independence_proven'}:raise ValueError('invalid_claim_shape')
    if (c['schema']!=SCHEMA or c['production']!='BLOCKED' or c['promotion_authorized'] is not False
        or c['fencing_executed'] is not False or c['host_independence_proven'] is not False):raise ValueError('unsafe_claim')
    if type(c['observed_at']) is not int:raise ValueError('invalid_timestamp')
    delta=(time.time() if now is None else now)-c['observed_at']
    if delta < -60 or delta>MAX_SKEW_SECONDS:raise ValueError('stale_or_future')
    if c['stage'] not in STAGES or c['observer'] not in HOSTS or not isinstance(c['run_id'],str) or not RUN_RE.fullmatch(c['run_id']):raise ValueError('invalid_identity')
    if not isinstance(c['challenge'],str) or not re.fullmatch('[0-9a-f]{64}',c['challenge']):raise ValueError('invalid_challenge')
    if c['source'] not in ('fixture','etcdctl_remote_readonly'):raise ValueError('invalid_source')
    _validate_observations(c['observations'],topology)
    return c


def _evaluate_stage(stage,receipts):
    # Cross-observer convergence: all three independently signed reports must agree
    # on per-target outcomes. This is evidence consistency, not verified host independence.
    first=receipts[0]['observations']
    norm=lambda obs:sorted(obs,key=lambda o:o['host'])
    if any(norm(c['observations'])!=norm(first) for c in receipts[1:]):raise ValueError('observer_views_disagree')
    observations=norm(first)
    responded=[o for o in observations if o['status']==SUCCESS]
    read_ok=[o for o in observations if o['linearizable_read']==SUCCESS]
    ids=[o['member_id'] for o in responded]
    if len(set(ids))!=len(ids):raise ValueError('duplicate_raft_id')
    if len({o['cluster_id'] for o in responded})>1:raise ValueError('cluster_id_mismatch')
    if stage in ('baseline','restored'):
        if len(responded)!=3 or len(read_ok)!=3:raise ValueError('full_cluster_readonly_evidence_missing')
        if len({o['leader_id'] for o in responded})!=1:raise ValueError('leader_disagreement')
    elif stage=='one_member_unreachable':
        if len(responded)!=2 or len(read_ok)!=2:raise ValueError('one_failure_pattern_not_observed')
        if len({o['leader_id'] for o in responded})!=1:raise ValueError('leader_disagreement')
    elif stage=='two_members_unreachable':
        if len(responded)!=1 or len(read_ok)!=0:raise ValueError('minority_pattern_not_observed')
    return {'stage':stage,'status':'CONSISTENT_SIGNED_OBSERVATIONS',
        'endpoints_responded':len(responded),'linearizable_reads_succeeded':len(read_ok),
        'reported_unavailable':3-len(responded),
        'cause_of_unavailability_proven':False}


def assess(topology,receipts,pins,*,now=None,require_live=False):
    validate_manifest(topology)
    if not isinstance(pins,dict) or set(pins)!=set(HOSTS) or any(not isinstance(v,str) or not re.fullmatch('[0-9a-f]{64}',v) for v in pins.values()):raise ValueError('pinned_three_observers_required')
    if not isinstance(receipts,list) or len(receipts)!=12:raise ValueError('twelve_signed_reports_required')
    selected={}
    for r in receipts:
        if not isinstance(r,dict) or not isinstance(r.get('claim'),dict):raise ValueError('invalid_receipt')
        raw=r['claim'];observer=raw.get('observer');stage=raw.get('stage')
        if observer not in pins or stage not in STAGES:raise ValueError('unknown_observer_or_stage')
        pair=(stage,observer)
        if pair in selected:raise ValueError('duplicate_receipt')
        selected[pair]=verify(r,pins[observer],topology,now=now)
    if set(selected)!={(s,h) for s in STAGES for h in HOSTS}:raise ValueError('missing_stage_observer')
    allclaims=list(selected.values())
    if len({c['run_id'] for c in allclaims})!=1 or len({c['challenge'] for c in allclaims})!=1:raise ValueError('mixed_deployment_or_challenge')
    if len({c['source'] for c in allclaims})!=1:raise ValueError('mixed_fixture_live_evidence')
    source=allclaims[0]['source']
    if require_live and source!='etcdctl_remote_readonly':raise ValueError('real_observations_required')
    ts=[max(selected[(stage,host)]['observed_at'] for host in HOSTS) for stage in STAGES]
    if ts!=sorted(ts) or max(ts)-min(ts)>MAX_STAGE_SPAN:raise ValueError('stage_time_order_or_span')
    stages=[_evaluate_stage(s,[selected[(s,h)] for h in HOSTS]) for s in STAGES]
    # Same cluster IDs, including among restored and degraded respondents.
    clusterids={o['cluster_id'] for c in allclaims for o in c['observations'] if o['cluster_id'] is not None}
    if len(clusterids)!=1:raise ValueError('cluster_change_across_stages')
    return {'status':'SIGNED_STAGED_READONLY_OBSERVATIONS_CONSISTENT','source':source,
        'run_id':allclaims[0]['run_id'],'stages':stages,'receipts_verified':12,
        'live_queries_reported':source=='etcdctl_remote_readonly',
        'actual_independent_hosts_proven':False,'fault_domain_independence_proven':False,
        'root_cause_of_failures_proven':False,'external_fencing_executed':False,
        'promotion_authorized':False,'ha':'NOT_PROVEN','rto':'NOT_PROVEN','rpo':'NOT_PROVEN','production':'BLOCKED'}
