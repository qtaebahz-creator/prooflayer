"""Fail-closed local evidence validation for Phase 76's disposable trials.

SHA-256 links detect accidental modifications to exported evidence. They are not
signed attestations, durable external anchoring, or production-grade audit logs.
"""
from __future__ import annotations
import hashlib
import json
import math
import statistics

MODES=('pre','post','delay','stress')

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')

def sha(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def validate_trial(trial):
    if set(trial)!={'status','matrix','elapsed_ms','reconcile_rpc_ms'} or trial['status']!='PASS':
        raise ValueError('trial_shape_or_status_invalid')
    matrix=trial['matrix'];elapsed=trial['elapsed_ms']
    if set(matrix)!=set(MODES) or set(elapsed)!=set(MODES):
        raise ValueError('incomplete_trial_modes')
    if set(trial['reconcile_rpc_ms'])!=set(('pre','post','delay')):
        raise ValueError('missing_reconciliation_rpc_metrics')
    for mode in ('pre','post','delay'):
        v=trial['reconcile_rpc_ms'][mode]
        if isinstance(v,bool) or not isinstance(v,(int,float)) or not math.isfinite(v) or v<0 or v>180000:
            raise ValueError('invalid_reconciliation_rpc_metric')
    for mode in MODES:
        item=matrix[mode]
        if not isinstance(item,dict) or item.get('status')!='PASS' or item.get('promotion_authorized') is not False:
            raise ValueError('unsafe_trial_result_'+mode)
        t=elapsed[mode]
        if isinstance(t,bool) or not isinstance(t,(int,float)) or not math.isfinite(t) or t<=0 or t>180000:
            raise ValueError('invalid_time_measurement_'+mode)
    pre=matrix['pre']
    if pre.get('forwarded') is not False or pre.get('commit_observed') is not False or pre.get('reconciliation')!='NOT_CONSUMED_OBSERVED' or pre.get('retry_attempted') is not False:
        raise ValueError('pre_commit_safety_failed')
    for mode in ('post','delay'):
        x=matrix[mode]
        if x.get('forwarded') is not True or x.get('commit_observed') is not True or x.get('reconciliation')!='CONSUMED_OBSERVED_NO_AUTHORIZATION' or x.get('replay_rejected') is not True:
            raise ValueError('commit_recovery_safety_failed_'+mode)
    s=matrix['stress']
    if s.get('independent_processes')!=8 or s.get('accepted')!=1 or s.get('replay_rejected')!=7:
        raise ValueError('not_one_stress_winner')
    return True

def seal_trial(index,trial,previous_digest='0'*64):
    if not isinstance(index,int) or isinstance(index,bool) or index<1:raise ValueError('invalid_trial_index')
    if not isinstance(previous_digest,str) or len(previous_digest)!=64 or any(c not in '0123456789abcdef' for c in previous_digest):
        raise ValueError('invalid_previous_digest')
    validate_trial(trial)
    record={'trial':index,'result':trial,'previous_sha256':previous_digest}
    record['sha256']=sha(record)
    return record

def verify_chain(records):
    if not isinstance(records,list) or not records:return {'verified':False,'count':0}
    previous='0'*64
    for i,row in enumerate(records,1):
        try:
            if row['trial']!=i or row['previous_sha256']!=previous:raise ValueError('broken_chain')
            validate_trial(row['result'])
            unsigned={k:v for k,v in row.items() if k!='sha256'}
            if set(row)!=set(unsigned)|{'sha256'} or sha(unsigned)!=row['sha256']:raise ValueError('digest_mismatch')
            previous=row['sha256']
        except (KeyError,TypeError,ValueError):return {'verified':False,'count':i-1}
    return {'verified':True,'count':len(records),'last_sha256':previous,'evidence_scope':'local_unanchored_sha256_chain_not_attestation'}

def aggregate(records):
    if not verify_chain(records).get('verified'):raise ValueError('unverified_trial_chain')
    samples={mode:[r['result']['elapsed_ms'][mode] for r in records] for mode in MODES}
    def summarize(vals):
        vals=sorted(vals)
        return {'count':len(vals),'min_ms':min(vals),'median_ms':round(statistics.median(vals),3),
            'p95_nearest_rank_ms':vals[math.ceil(.95*len(vals))-1],
            'max_ms':max(vals),'mean_ms':round(statistics.mean(vals),3)}
    rpc={mode:[r['result']['reconcile_rpc_ms'][mode] for r in records]
         for mode in ('pre','post','delay')}
    return {'scope':'single_host_probe_observed_elapsed_times_not_rto_rpo',
            'reconciliation_range_rpc_ms':{mode:summarize(rpc[mode]) for mode in rpc},
            'trial_count':len(records),'per_mode':{mode:summarize(samples[mode]) for mode in MODES},
            'stress_total_accepted':len(records),'stress_total_rejected':7*len(records)}

def decision():
    return {'phase':76,'scope':'disposable-single-docker-host-repeated-fault-trials-and-local-evidence',
            'independent_hosts':False,'real_fencing_executed':False,'real_promotion_authorized':False,
            'real_network_packet_loss_executed':False,'ha':'NOT_PROVEN','rpo_proven':'NOT_PROVEN',
            'rto_proven':'NOT_PROVEN','production':'BLOCKED','production_ready':False,
            'external_audit_anchor':False,'external_attestation':False}
