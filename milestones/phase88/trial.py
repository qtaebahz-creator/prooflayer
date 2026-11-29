"""One-follower etcd loss/recovery on a PRE-EXISTING disposable Phase87 Docker lab.

Scope: one Docker Desktop host. Operator-triggered ONLY. No fencing, host actions,
production claims, member manipulation, network disconnect, or persistent KV writes.
"""
from __future__ import annotations
import json
import pathlib
import subprocess
import time
from datetime import datetime,timezone
from milestones.phase87 import lab as L

NODES=L.NODES
PROBE_KEY='/prooflayer/phase88/absent-readonly-probe'
EVIDENCE='phase88-evidence.json'


def policy():
    return dict(phase=88,scope='one_disposable_docker_host_three_etcd_containers',
        single_member_failure_tested=False,real_physical_host_independence_proven=False,
        external_fencing_executed=False,promotion_authorized=False,
        ha='NOT_PROVEN',rpo='NOT_PROVEN',rto='NOT_PROVEN',production='BLOCKED',production_ready=False)


def run(argv,timeout=20):
    """Run only hard-coded argv. Never spawn a shell or interpolate external commands."""
    p=subprocess.run(argv,text=True,capture_output=True,check=False,timeout=timeout)
    if p.returncode:
        # Never expose arbitrary stderr: may contain secrets. Docker detail via L redactor.
        msg=L._safe_docker_error(p.stderr)
        raise RuntimeError(f'command_failed_exit_{p.returncode}: {msg}')
    return p.stdout


def docker_inspect(node):
    if node not in NODES:raise ValueError('invalid_node')
    name=f'{L.PROJECT}-{node}-1'
    data=json.loads(run(['docker','inspect',name]))
    if not isinstance(data,list) or len(data)!=1:raise ValueError('docker_inspect_invalid')
    obj=data[0]
    labels=obj['Config'].get('Labels') or {}
    if labels.get('com.docker.compose.project')!=L.PROJECT or labels.get('com.docker.compose.service')!=node:
        raise ValueError('docker_identity_mismatch')
    if labels.get('prooflayer.scope')!='disposable-phase87' or labels.get('prooflayer.production')!='blocked':
        raise ValueError('docker_safety_label_mismatch')
    return {'node':node,'container_id':obj['Id'],'running':obj['State']['Running'],
            'image':obj['Config']['Image'],'project':labels['com.docker.compose.project']}


def inventory(lab, *, require_all_running=True):
    """Refuse ANY mutation if ownership, plan, image, or other members differ."""
    m=L.verify(lab)
    p=pathlib.Path(lab)
    manifest=json.loads((p/'manifest.json').read_text(encoding='utf-8-sig'))
    result={n:docker_inspect(n) for n in NODES}
    if any(x['image']!=manifest['image'] for x in result.values()):raise ValueError('docker_image_mismatch')
    if len({x['container_id'] for x in result.values()})!=3:raise ValueError('duplicate_container')
    if require_all_running and not all(x['running'] for x in result.values()):raise ValueError('cluster_not_fully_running')
    return result


def etcd(node,subargs):
    if node not in NODES:raise ValueError('invalid_node')
    allowed = (subargs==['endpoint','status'] or subargs==['member','list'] or
               subargs==['get',PROBE_KEY,'--consistency=l','--keys-only'])
    if not allowed:raise ValueError('read_only_etcd_commands_only')
    argv=['docker','exec',f'{L.PROJECT}-{node}-1','/usr/local/bin/etcdctl',
          f'--endpoints=https://{node}:2379','--cacert=/tls/ca.crt',
          '--cert=/tls/observer.crt','--key=/tls/observer.key',
          '--dial-timeout=3s','--command-timeout=6s','-w','json',*subargs]
    return json.loads(run(argv,timeout=12))


def _identity(value):
    if isinstance(value,bool):raise ValueError('bad_raft_identity')
    if isinstance(value,int) and value>0:return value
    if isinstance(value,str) and value.isdecimal() and int(value)>0:return int(value)
    raise ValueError('bad_raft_identity')


def observe(nodes):
    """Read-only status and linearizable GET from EACH named running endpoint."""
    if not nodes or len(set(nodes))!=len(nodes) or any(n not in NODES for n in nodes):
        raise ValueError('invalid_observers')
    states={}
    for node in nodes:
        status=etcd(node,['endpoint','status'])
        if not isinstance(status,list) or len(status)!=1:raise ValueError('bad_endpoint_status')
        status=status[0].get('Status') or status[0].get('status')
        if not isinstance(status,dict):raise ValueError('bad_status_payload')
        h=status.get('header') or status.get('Header')
        if not isinstance(h,dict):raise ValueError('missing_header')
        cluster=_identity(h.get('cluster_id') or h.get('clusterId'))
        member=_identity(h.get('member_id') or h.get('memberId'))
        leader=_identity(status.get('leader'))
        term=_identity(status.get('raftTerm') or status.get('raft_term'))
        result=etcd(node,['get',PROBE_KEY,'--consistency=l','--keys-only'])
        rh=result.get('header') or result.get('Header')
        if not isinstance(rh,dict):raise ValueError('linearizable_read_missing')
        if _identity(rh.get('cluster_id') or rh.get('clusterId'))!=cluster:raise ValueError('read_cluster_mismatch')
        if _identity(rh.get('member_id') or rh.get('memberId'))!=member:raise ValueError('read_member_mismatch')
        if result.get('kvs') or result.get('Kvs'):raise ValueError('probe_key_must_be_absent')
        states[node]={'cluster_id':cluster,'member_id':member,'leader_id':leader,'raft_term':term,
                      'linearizable_read':True}
    if len({s['cluster_id'] for s in states.values()})!=1:raise ValueError('cluster_disagreement')
    if len({s['leader_id'] for s in states.values()})!=1:raise ValueError('leader_disagreement')
    if len({s['member_id'] for s in states.values()})!=len(nodes):raise ValueError('duplicate_members')
    # Raft terms can advance during benign leader election; no stringent equality
    # required, but missing/invalid term is always rejected.
    return states


def check_members(node):
    obj=etcd(node,['member','list'])
    members=obj.get('members') or obj.get('Members') or []
    if len(members)!=3:raise ValueError('three_member_cluster_required')
    if any(x.get('isLearner',x.get('is_learner',False)) for x in members):raise ValueError('learner_refused')
    ids={_identity(x.get('ID') or x.get('id')) for x in members}
    if len(ids)!=3:raise ValueError('duplicate_raft_ids')
    return ids


def verify_baseline(lab):
    inventory(lab)
    states=observe(list(NODES))
    if not set(x['member_id'] for x in states.values())==check_members('etcd-a'):
        raise ValueError('membership_disagreement')
    leader=next(iter(states.values()))['leader_id']
    if leader not in {v['member_id'] for v in states.values()}:raise ValueError('leader_not_in_members')
    return states


def _append_event(report,stage,details):
    report['events'].append({'stage':stage,'time_utc':datetime.now(timezone.utc).isoformat(),**details})


def _write(report,path):
    pathlib.Path(path).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(path).write_text(json.dumps(report,indent=2,sort_keys=True)+'\n',encoding='utf-8')


def _stopped_identity(target,original):
    state=docker_inspect(target)
    if state['container_id']!=original['container_id'] or state['running']:
        raise ValueError('target_not_stopped_as_expected')


def _start_original(lab,target,original):
    # Resume only original named container; refuse changed identity/project.
    current=docker_inspect(target)
    if current['container_id']!=original['container_id']:
        raise ValueError('refuse_recovery_changed_container_identity')
    if not current['running']:
        run(L.compose_argv(lab,['start',target]),timeout=75)


def recover(lab,target):
    """Explicit idempotent manual recovery; no other services or data touched."""
    if target not in NODES:raise ValueError('invalid_node')
    inventory(lab,require_all_running=False)
    snap=docker_inspect(target)
    if not all(docker_inspect(n)['running'] for n in NODES if n!=target):
        raise ValueError('recovery_refused_more_than_one_stopped')
    _start_original(lab,target,snap)
    return {'status':'TARGET_START_REQUESTED','target':target,'needs_live_health_recheck':True,**policy()}


def trial(lab,target,report_path, *, recovery_wait_seconds=30):
    if target not in NODES:raise ValueError('invalid_node')
    if not 0<=recovery_wait_seconds<=120:raise ValueError('invalid_wait')
    # Refuse to overwrite a previous trial report; evidence should remain immutable.
    if pathlib.Path(report_path).exists():raise ValueError('report_exists_refuse_overwrite')
    full=inventory(lab)
    baseline=verify_baseline(lab)
    if baseline[target]['member_id']==baseline[target]['leader_id']:
        raise ValueError('refuse_stopping_leader_choose_follower')
    remaining=[n for n in NODES if n!=target]
    if len(remaining)!=2:raise ValueError('exactly_one_member_only')
    report={'status':'RUNNING','target':target,'baseline':baseline,
            'initial_container_ids':{n:full[n]['container_id'] for n in NODES},
            'events':[],**policy()}
    _append_event(report,'baseline',{'members':3,'linearizable_reads':3})
    _write(report,report_path)
    stop_attempted=False
    try:
        # docker compose stop targets one service only; never down or remove volume.
        stop_attempted=True
        run(L.compose_argv(lab,['stop','--timeout','15',target]),timeout=45)
        _stopped_identity(target,full[target])
        if not all(docker_inspect(n)['running'] for n in remaining):
            raise ValueError('other_member_stopped_abort')
        during=observe(remaining)
        if not all(v['cluster_id']==baseline[target]['cluster_id'] for v in during.values()):
            raise ValueError('cluster_changed')
        if not all(v['member_id']==baseline[n]['member_id'] for n,v in during.items()):
            raise ValueError('member_identity_changed')
        _append_event(report,'one_follower_stopped',{'stopped':target,'survivors':remaining,
                          'linearizable_reads':2,'survivor_states':during})
        _write(report,report_path)
        _start_original(lab,target,full[target])
        # Bounded eventual recovery; never stop/restart additional members.
        end=time.monotonic()+recovery_wait_seconds
        last_error=''
        while True:
            try:
                final=verify_baseline(lab)
                if any(final[n]['cluster_id']!=baseline[n]['cluster_id'] or
                       final[n]['member_id']!=baseline[n]['member_id'] for n in NODES):
                    raise ValueError('identity_changed_after_recovery')
                break
            except (RuntimeError,ValueError) as e:
                last_error=type(e).__name__
                if time.monotonic()>=end:
                    raise ValueError('recovery_not_verified_within_window:'+last_error)
                time.sleep(2)
        _append_event(report,'recovered',{'members':3,'linearizable_reads':3,'states':final})
        report.update({'status':'SINGLE_FOLLOWER_LOSS_AND_RECOVERY_PASS',
                       'single_member_failure_tested':True,
                       'recovered':True})
        _write(report,report_path)
        return report
    except BaseException as e:
        report['status']='FAILED_RECOVERY_REQUIRED'
        report['failure_kind']=type(e).__name__
        _append_event(report,'trial_error',{'recovery_attempted':stop_attempted})
        if stop_attempted:
            try:
                _start_original(lab,target,full[target])
                report['recovery_start_requested']=True
                _append_event(report,'auto_recovery_start_requested',{'target':target})
            except BaseException as recovery_error:
                report['recovery_start_requested']=False
                report['recovery_error_kind']=type(recovery_error).__name__
                _append_event(report,'recovery_failed_manual_intervention_required',{'target':target})
        _write(report,report_path)
        raise


def dry_run(lab,target):
    if target not in NODES:raise ValueError('invalid_node')
    manifest=L.verify(lab)
    return {'status':'OFFLINE_PLAN_PASS_NO_DOCKER_CALLED', 'target':target,
            'commands':['docker compose stop --timeout 15 '+target,
                        'docker compose start '+target],
            'note':'Live baseline, follower determination, Docker identity and 3-member health MUST pass before stop',
            **policy()}
