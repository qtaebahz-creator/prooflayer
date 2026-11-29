"""Real disposable etcd KV integrity test and controlled follower restart.

Exactly one uniquely named test key is created; it is retained deliberately as
lab evidence. Never delete existing keys, erase data, change membership, or
recreate containers. Operator must explicitly approve write + follower restart.
"""
from __future__ import annotations
import base64
import hashlib
import json
import os
import pathlib
import secrets
import subprocess
import time
from datetime import datetime, timezone
from milestones.phase87 import lab as L
from milestones.phase88 import trial as P

NODES=tuple(L.NODES)
PREFIX='/prooflayer/disposable/phase90/'

def policy():
    return dict(phase=90,scope='single_docker_host_three_etcd_containers_scoped_kv_and_follower_restart',
                independent_physical_hosts_proven=False, external_fencing_executed=False,
                promotion_authorized=False, ha='NOT_PROVEN',rpo='NOT_PROVEN',rto='NOT_PROVEN',
                production='BLOCKED',production_ready=False)

def _stamp():return datetime.now(timezone.utc).isoformat()

def _persist(report,path):
    p=pathlib.Path(path)
    # Prevent report symlink redirection and prefer previously reserved path.
    if p.is_symlink():raise ValueError('report_symlink_refused')
    p.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n',encoding='utf-8')

def _event(report,stage,**details):
    report['events'].append(dict(stage=stage,time_utc=_stamp(),**details))

def _check_target(node):
    if node not in NODES:raise ValueError('invalid_node')
    return node

def _json_cmd(node, action, key, value=None):
    """Explicit command allowlist, never shell; no arbitrary keys or data reads."""
    _check_target(node)
    if not isinstance(key,str) or not key.startswith(PREFIX) or len(key)>120 or \
       not key[len(PREFIX):].isalnum():raise ValueError('out_of_scope_key')
    if action not in ('get','put'):raise ValueError('only_scoped_get_or_put')
    if action=='put' and (not isinstance(value,str) or not value.startswith('phase90-test-') or
                           len(value)>120 or not value.isascii()):raise ValueError('unapproved_test_value')
    args=['docker','exec',f'{L.PROJECT}-{node}-1','/usr/local/bin/etcdctl',
          f'--endpoints=https://{node}:2379','--cacert=/tls/ca.crt',
          '--cert=/tls/observer.crt','--key=/tls/observer.key',
          '--dial-timeout=3s','--command-timeout=8s','-w','json']
    args+= ['get',key,'--consistency=l'] if action=='get' else ['put',key,value]
    out=P.run(args,timeout=15)
    try:obj=json.loads(out)
    except (ValueError,TypeError):raise ValueError('etcdctl_invalid_json')
    if not isinstance(obj,dict) or not isinstance(obj.get('header') or obj.get('Header'),dict):
        raise ValueError('etcdctl_missing_header')
    return obj

def _ident(node, obj, baseline):
    h=obj.get('header') or obj.get('Header')
    cluster=P._identity(h.get('cluster_id') or h.get('clusterId'))
    member=P._identity(h.get('member_id') or h.get('memberId'))
    if cluster!=baseline[node]['cluster_id'] or member!=baseline[node]['member_id']:
        raise ValueError('kv_cluster_or_member_identity_changed')
    return h

def get_value(node,key,baseline):
    obj=_json_cmd(node,'get',key)
    _ident(node,obj,baseline)
    kvs=obj.get('kvs') or obj.get('Kvs') or []
    if not isinstance(kvs,list) or len(kvs)>1:raise ValueError('unexpected_kv_cardinality')
    if not kvs:return None
    try:
        rawkey=base64.b64decode(kvs[0]['key'],validate=True).decode('utf-8')
        rawval=base64.b64decode(kvs[0]['value'],validate=True).decode('utf-8')
    except (KeyError,ValueError,UnicodeDecodeError,TypeError):raise ValueError('invalid_kv_encoding')
    if rawkey!=key:raise ValueError('returned_wrong_key')
    return rawval

def put_test_value(node,key,value,baseline):
    obj=_json_cmd(node,'put',key,value)
    _ident(node,obj,baseline)
    return True

def verify_all(key,value,baseline,nodes=NODES):
    for node in nodes:
        if get_value(node,key,baseline)!=value:raise ValueError('test_value_missing_or_changed')
    return True

def dry_run(lab,target):
    _check_target(target)
    L.verify(lab)
    return dict(status='OFFLINE_PLAN_PASS_NO_DOCKER_CALLED',target=target,
                stages=['baseline','unique_disposable_kv_put','read_all_three','stop_one_follower',
                        'survivor_kv_reads','restore_original_follower','read_all_three_after_recovery'],
                warning='Real trial creates and retains one unique disposable test key; stops one follower only',
                **policy())

def _lock(lab):
    p=pathlib.Path(lab)/'.phase90-active.lock'
    # Lock is advisory only. Refuse concurrent Phase90 trials; do not delete stale lock automatically.
    try:fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    except FileExistsError:raise ValueError('phase90_trial_lock_exists_manual_review_required')
    os.write(fd,b'phase90 trial in progress; do not remove while trial active\n')
    os.close(fd)
    return p

def trial(lab,target,report_path,*,recovery_wait_seconds=75):
    _check_target(target)
    if not 5<=recovery_wait_seconds<=240:raise ValueError('invalid_wait_seconds')
    dest=pathlib.Path(report_path)
    if dest.exists() or dest.is_symlink():raise ValueError('report_exists_refuse_overwrite')
    if not dest.parent.is_dir():raise ValueError('report_parent_missing')
    initial=P.inventory(lab,require_all_running=True)
    baseline=P.verify_baseline(lab)
    if baseline[target]['member_id']==baseline[target]['leader_id']:
        raise ValueError('refuse_restart_of_leader')
    survivor=tuple(n for n in NODES if n!=target)
    key=PREFIX+secrets.token_hex(16)
    value='phase90-test-'+secrets.token_hex(24)
    digest=hashlib.sha256(value.encode()).hexdigest()
    lock=_lock(lab)
    report=dict(status='RUNNING',target=target,disposable_test_key=key,
                test_value_sha256=digest,test_value_retained=True,baseline=baseline,
                initial_container_ids={n:initial[n]['container_id'] for n in NODES},
                events=[],**policy())
    stop_attempted=False
    try:
        # Reserve evidence file before first KV mutation; atomic exclusive creation.
        with dest.open('x',encoding='utf-8') as f:
            f.write(json.dumps(report,indent=2,sort_keys=True)+'\n')
        _event(report,'baseline',voting_members=3,linearizable_reads=3)
        _persist(report,dest)
        for n in NODES:
            if get_value(n,key,baseline) is not None:raise ValueError('random_test_key_already_exists')
        put_test_value(target,key,value,baseline)
        _event(report,'disposable_kv_created',key=key,sha256=digest)
        _persist(report,dest)
        verify_all(key,value,baseline)
        _event(report,'pre_restart_value_verified',successful_reads=3)
        _persist(report,dest)
        stop_attempted=True
        P.run(L.compose_argv(lab,['stop','--timeout','15',target]),timeout=45)
        P._stopped_identity(target,initial[target])
        for n in survivor:
            now=P.docker_inspect(n)
            if not now['running'] or now['container_id']!=initial[n]['container_id']:
                raise ValueError('unexpected_survivor_state')
        remaining=P.observe(survivor)
        for n in survivor:
            if remaining[n]['cluster_id']!=baseline[n]['cluster_id'] or \
               remaining[n]['member_id']!=baseline[n]['member_id']:
                raise ValueError('survivor_identity_changed')
        verify_all(key,value,baseline,survivor)
        _event(report,'follower_stopped',target=target,linearizable_reads=2,kv_reads=2)
        _persist(report,dest)
        P._start_original(lab,target,initial[target])
        _event(report,'restart_requested',target=target)
        _persist(report,dest)
        end=time.monotonic()+recovery_wait_seconds
        while True:
            try:
                current=P.inventory(lab,require_all_running=True)
                if any(current[n]['container_id']!=initial[n]['container_id'] for n in NODES):
                    raise ValueError('container_replaced')
                states=P.verify_baseline(lab)
                if any(states[n]['cluster_id']!=baseline[n]['cluster_id'] or
                       states[n]['member_id']!=baseline[n]['member_id'] for n in NODES):
                    raise ValueError('recovered_identity_changed')
                verify_all(key,value,states)
                break
            except (RuntimeError,ValueError):
                if time.monotonic()>=end:raise ValueError('recovery_or_kv_integrity_not_verified')
                time.sleep(2)
        _event(report,'recovered',members=3,linearizable_reads=3,kv_reads=3,member_ids_preserved=True)
        report.update(status='SCOPED_KV_INTEGRITY_AND_FOLLOWER_RESTART_PASS',
                      real_follower_restart_tested=True,recovered=True,scoped_kv_integrity_verified=True)
        _persist(report,dest)
        return report
    except BaseException as e:
        report['status']='FAILED_RECOVERY_RECHECK_REQUIRED'
        report['failure_kind']=type(e).__name__
        if stop_attempted:
            try:
                P._start_original(lab,target,initial[target])
                report['recovery_start_requested']=True
            except BaseException as re:
                report['recovery_start_requested']=False
                report['recovery_failure_kind']=type(re).__name__
        _event(report,'failure',manual_health_and_key_review_required=True)
        if dest.exists() and not dest.is_symlink():_persist(report,dest)
        raise
    finally:
        try:lock.unlink()
        except OSError:pass

def inspect_key(lab,report_path):
    p=pathlib.Path(report_path)
    evidence=json.loads(p.read_text(encoding='utf-8-sig'))
    if evidence.get('phase')!=90 or evidence.get('status')!='SCOPED_KV_INTEGRITY_AND_FOLLOWER_RESTART_PASS':
        raise ValueError('successful_phase90_report_required')
    key=evidence.get('disposable_test_key')
    if not isinstance(key,str) or not key.startswith(PREFIX):raise ValueError('invalid_test_key')
    baseline=P.verify_baseline(lab)
    if any(baseline[n]['member_id']!=evidence['baseline'][n]['member_id'] or
           baseline[n]['cluster_id']!=evidence['baseline'][n]['cluster_id'] for n in NODES):
        raise ValueError('cluster_identity_changed_since_trial')
    actual=[]
    for n in NODES:
        value=get_value(n,key,baseline)
        if value is None or hashlib.sha256(value.encode()).hexdigest()!=evidence['test_value_sha256']:
            raise ValueError('retained_test_key_integrity_failed')
        actual.append(n)
    return dict(status='RETAINED_TEST_KEY_VERIFIED_LIVE',tested_nodes=actual,
                key=key,sha256=evidence['test_value_sha256'],**policy())
