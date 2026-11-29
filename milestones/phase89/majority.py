"""Operator-gated two-follower loss trial on Phase87 single Docker host lab.

Mutates ONLY the two explicitly named disposable etcd containers. No Docker-wide
operations, volumes, membership changes, fencing, database writes or promotion.
Failed tests initiate restoration of BOTH targets. If the process itself is
killed/power lost, run `recover` explicitly; recovery is not guaranteed.
"""
from __future__ import annotations
import json
import pathlib
import subprocess
import time
from datetime import datetime, timezone
from milestones.phase87 import lab as L
from milestones.phase88 import trial as P

NODES=tuple(L.NODES)
PROBE_KEY='/prooflayer/phase89/never-written-readonly-probe'


def policy():
    return dict(phase=89,scope='controlled_two_follower_loss_single_docker_host_disposable',
                majority_loss_tested=False,independent_physical_hosts_proven=False,
                external_fencing_executed=False,promotion_authorized=False,
                ha='NOT_PROVEN',rto='NOT_PROVEN',rpo='NOT_PROVEN',
                production='BLOCKED',production_ready=False)


def check_targets(targets):
    if len(targets)!=2 or len(set(targets))!=2 or any(n not in NODES for n in targets):
        raise ValueError('exactly_two_distinct_etcd_targets_required')
    return next(n for n in NODES if n not in targets)


def dry_run(lab,targets):
    survivor=check_targets(targets)
    L.verify(lab)
    return dict(status='OFFLINE_PLAN_PASS_NO_DOCKER_CALLED',targets=list(targets),survivor=survivor,
                commands=[f'docker compose stop --timeout 15 {n}' for n in targets]+
                         [f'docker compose start {n}' for n in reversed(targets)],
                warning='This is a disruptive disposable lab-only trial, not production HA proof',**policy())


def _stamp():return datetime.now(timezone.utc).isoformat()

def event(report,stage,**details):
    report['events'].append(dict(stage=stage,time_utc=_stamp(),**details))

def persist(report,path):
    path=pathlib.Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n',encoding='utf-8')


def inspect_all(lab,*,require_running=False):
    return P.inventory(lab,require_all_running=require_running)


def _status_baseline(lab,targets):
    snap=inspect_all(lab,require_running=True)
    state=P.verify_baseline(lab)
    survivor=check_targets(targets)
    leader=state[survivor]['leader_id']
    # Keep leader as the sole survivor; we are testing losing quorum, not leader-failover.
    if state[survivor]['member_id']!=leader:
        raise ValueError('survivor_must_be_current_leader_refuse_disruption')
    if any(state[n]['member_id']==leader for n in targets):
        raise ValueError('refuse_stopping_leader')
    return snap,state,survivor


def _checked_container(node,original,*,running):
    now=P.docker_inspect(node)
    if now['container_id']!=original['container_id'] or now['running'] is not running:
        raise ValueError('container_state_or_identity_changed')


def _linearizable_probe_once(node):
    """Probe using only read-only etcdctl. Return 'SUCCESS', 'QUORUM_TIMEOUT' or raise.

    A quorum timeout is evidence that this client request did not complete in its
    bounded window, NOT proof that the physical root cause was quorum loss.
    TLS, authentication, DNS, Docker exec errors must NOT count as PASS.
    """
    args=['docker','exec',f'{L.PROJECT}-{node}-1','/usr/local/bin/etcdctl',
          f'--endpoints=https://{node}:2379','--cacert=/tls/ca.crt',
          '--cert=/tls/observer.crt','--key=/tls/observer.key',
          '--dial-timeout=3s','--command-timeout=5s','-w','json',
          'get',PROBE_KEY,'--consistency=l','--keys-only']
    try:
        proc=subprocess.run(args,capture_output=True,text=True,check=False,timeout=11)
    except subprocess.TimeoutExpired:
        # We cannot distinguish a stuck Docker command from a quorum timeout.
        raise ValueError('docker_exec_host_timeout_unclassified')
    if proc.returncode==0:
        try:
            obj=json.loads(proc.stdout)
        except (ValueError,TypeError):raise ValueError('successful_read_invalid_json')
        if not isinstance(obj,dict) or not isinstance(obj.get('header') or obj.get('Header'),dict):
            raise ValueError('successful_read_missing_header')
        if obj.get('kvs') or obj.get('Kvs'):raise ValueError('unexpected_probe_key_exists')
        return 'SUCCESS'
    err=(proc.stderr or '').lower()
    # A timeout to the surviving RUNNING endpoint may reflect lost quorum.
    # Do not classify authentication, TLS, DNS, or Docker runtime failures as quorum.
    rejected=('certificate','tls','permission denied','unauthenticated','authentication',
              'connection refused','no such file','executable file','docker daemon',
              'container is not running','lookup ','name resolution','x509',
              'transport: error while dialing')
    if any(x in err for x in rejected):raise ValueError('probe_failed_non_quorum_or_auth_network')
    allowed=('context deadline exceeded','deadline exceeded','etcdserver: request timed out',
             'etcdserver: no leader','etcdserver: leader changed',
             'etcdserver: timeout','timed out waiting for')
    if any(x in err for x in allowed):return 'QUORUM_TIMEOUT'
    raise ValueError('unclassified_etcdctl_failure_refuse_quorum_claim')


def _restore(lab,targets,initial):
    result={}
    for n in reversed(targets):
        try:
            P._start_original(lab,n,initial[n])
            result[n]='START_REQUESTED'
        except BaseException as e:
            result[n]='FAILED_'+type(e).__name__
    return result


def wait_healthy(lab,initial,baseline,seconds):
    end=time.monotonic()+seconds
    while True:
        try:
            snap=inspect_all(lab,require_running=True)
            if any(snap[n]['container_id']!=initial[n]['container_id'] for n in NODES):
                raise ValueError('container_replaced')
            final=P.verify_baseline(lab)
            if any(final[n]['cluster_id']!=baseline[n]['cluster_id'] or
                   final[n]['member_id']!=baseline[n]['member_id'] for n in NODES):
                raise ValueError('member_identity_changed')
            return final
        except (ValueError,RuntimeError):
            if time.monotonic()>=end:raise ValueError('full_cluster_recovery_not_verified_within_window')
            time.sleep(2)


def trial(lab,targets,report_path,*,recovery_wait_seconds=75):
    survivor=check_targets(targets)
    if not 0<=recovery_wait_seconds<=180:raise ValueError('invalid_recovery_wait')
    dest=pathlib.Path(report_path)
    if dest.exists() or dest.is_symlink():raise ValueError('report_exists_refuse_overwrite')
    # Safety gates run before first mutation.
    initial,baseline,survivor=_status_baseline(lab,targets)
    report=dict(status='RUNNING',targets=list(targets),survivor=survivor,
                initial_container_ids={n:initial[n]['container_id'] for n in NODES},
                baseline=baseline,events=[],**policy())
    event(report,'baseline',linearizable_reads=3,member_count=3)
    persist(report,dest)
    attempts=[]
    try:
        # First stop remains quorum-healthy; verify before proceeding to second.
        first=targets[0];attempts.append(first)
        P.run(L.compose_argv(lab,['stop','--timeout','15',first]),timeout=45)
        _checked_container(first,initial[first],running=False)
        remaining=[n for n in NODES if n!=first]
        if any(not P.docker_inspect(n)['running'] for n in remaining):
            raise ValueError('unexpected_other_member_stopped')
        partial=P.observe(remaining)
        if any(partial[n]['cluster_id']!=baseline[n]['cluster_id'] or
               partial[n]['member_id']!=baseline[n]['member_id'] for n in remaining):
            raise ValueError('identity_changed_after_first_stop')
        event(report,'one_follower_stopped',stopped=first,linearizable_reads=2)
        persist(report,dest)
        # Second stop intentionally removes majority; no membership mutation.
        second=targets[1];attempts.append(second)
        P.run(L.compose_argv(lab,['stop','--timeout','15',second]),timeout=45)
        _checked_container(second,initial[second],running=False)
        _checked_container(first,initial[first],running=False)
        _checked_container(survivor,initial[survivor],running=True)
        # Repeat bounded read twice; a single transient timeout is insufficient.
        outcomes=[_linearizable_probe_once(survivor),_linearizable_probe_once(survivor)]
        if outcomes!=['QUORUM_TIMEOUT','QUORUM_TIMEOUT']:
            raise ValueError('minority_linearizable_read_not_consistently_blocked')
        event(report,'majority_lost',stopped=list(targets),survivor=survivor,
              successful_linearizable_reads=0,read_probes=2,
              outcomes=outcomes,root_cause_independently_proven=False)
        persist(report,dest)
        restoration=_restore(lab,targets,initial)
        event(report,'restore_requested',restoration=restoration)
        persist(report,dest)
        if any(v!='START_REQUESTED' for v in restoration.values()):
            raise ValueError('member_restore_command_failed')
        final=wait_healthy(lab,initial,baseline,recovery_wait_seconds)
        event(report,'recovered',linearizable_reads=3,member_count=3,states=final)
        report.update(status='CONTROLLED_MAJORITY_LOSS_AND_RECOVERY_PASS',
                      majority_loss_tested=True,recovered=True)
        persist(report,dest)
        return report
    except BaseException as e:
        report['status']='FAILED_RECOVERY_CHECK_REQUIRED'
        report['failure_kind']=type(e).__name__
        event(report,'trial_failure',recovery_required=True)
        # Both attempted targets may have been stopped. Request restoration of both.
        if attempts:
            restoration=_restore(lab,targets,initial)
            event(report,'emergency_restore_requested',restoration=restoration)
            report['recovery_start_requested']=all(v=='START_REQUESTED' for v in restoration.values())
        persist(report,dest)
        raise


def recover(lab,targets):
    """Idempotent operator recovery for exactly the two intended lab targets.

    Scope verified via Phase87 manifest and Docker identity. Does not stop nodes.
    It never treats a start request alone as proof of recovery.
    """
    survivor=check_targets(targets)
    current=inspect_all(lab,require_running=False)
    if not current[survivor]['running']:
        raise ValueError('survivor_not_running_manual_intervention_required')
    restored=_restore(lab,targets,current)
    return dict(status='RESTORE_COMMANDS_REQUESTED_HEALTH_NOT_PROVEN',
                restored=restored,targets=list(targets),survivor=survivor,**policy())
