"""Phase92: disposable isolated etcd v3.6 snapshot and restore; NOT production DR.

Capture reads an existing Phase87 Docker cluster (three healthy members) and creates
an etcdctl streaming snapshot in a NEW workspace. Restore uses etcdutl offline
and a dedicated single-member, internal-only Docker network with fresh TLS CA.
The source cluster's Docker containers, network, data volumes and keys are never
stopped, modified, recreated, or deleted. No host ports are exposed.

Snapshot bytes and temporary private keys are sensitive: never share workspace.
"""
from __future__ import annotations
import base64,datetime,hashlib,json,os,pathlib,re,secrets,shutil,subprocess,time
from cryptography.hazmat.primitives import serialization
from milestones.phase87 import lab as L
from milestones.phase88 import trial as P
from milestones.phase90 import integrity as I
from milestones.phase91 import evidence as E

PREFIX='prooflayer-phase92-restore-'
NODES=tuple(L.NODES)
SCHEMA='prooflayer-phase92-isolated-restore-v1'

def policy():
    return dict(phase=92,scope='single_docker_host_disposable_isolated_etcd_snapshot_restore',
        source_cluster_modified_by_phase92=False,independent_physical_hosts_proven=False,
        storage_loss_recovery_proven=False,independent_off_host_backup_proven=False,
        external_fencing_executed=False,promotion_authorized=False,ha='NOT_PROVEN',
        rto='NOT_PROVEN',rpo='NOT_PROVEN',production='BLOCKED',production_ready=False)

def digest(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for buf in iter(lambda:f.read(1024*1024),b''):h.update(buf)
    return h.hexdigest()

def _atomic_new(path,obj):
    p=pathlib.Path(path)
    if p.exists() or p.is_symlink() or not p.parent.is_dir():raise ValueError('unsafe_or_existing_report_path')
    flags=os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_NOFOLLOW',0)
    with os.fdopen(os.open(p,flags,0o600),'w',encoding='utf-8') as f:
        json.dump(obj,f,sort_keys=True,indent=2);f.write('\n')

def load(path):
    p=pathlib.Path(path)
    if p.is_symlink() or not p.is_file():raise ValueError('missing_or_symlink_file')
    try:return json.loads(p.read_text(encoding='utf-8-sig'))
    except (UnicodeError,ValueError):raise ValueError('invalid_json')

def exec_checked(argv,timeout=90):
    """Never shell out; do not include secrets in errors or reports."""
    result=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          text=True,timeout=timeout,check=False)
    if result.returncode:
        raise ValueError('docker_or_etcd_command_failed_exit_'+str(result.returncode))
    return result.stdout

def _realpath_arg(folder):
    p=pathlib.Path(folder).resolve(strict=True)
    if not p.is_dir() or pathlib.Path(folder).is_symlink():raise ValueError('unsafe_workspace')
    return p

def _source(lab,report90,first91,follow91):
    L.verify(lab)
    result=E.offline_verify(first91,follow91)
    if result['checked']!=2:raise ValueError('two_phase91_evidence_required')
    source=E.load(report90)
    key,valhash,original=E.validate_phase90(source)
    first=E.load(first91)
    if first['snapshot']['kv_key']!=key or first['snapshot']['kv_value_sha256']!=valhash:
        raise ValueError('phase91_report_does_not_match_phase90')
    current=P.verify_baseline(lab)
    for n in NODES:
        if current[n]['cluster_id']!=original[n]['cluster_id'] or current[n]['member_id']!=original[n]['member_id']:
            raise ValueError('source_identity_changed')
        actual=I.get_value(n,key,current)
        if actual is None or hashlib.sha256(actual.encode()).hexdigest()!=valhash:
            raise ValueError('source_retained_key_missing_or_changed')
    return dict(key=key,value_sha256=valhash,cluster_id=current['etcd-a']['cluster_id'],
                member_ids={n:current[n]['member_id'] for n in NODES},
                image=L.verify(lab)['phase'] if False else load(pathlib.Path(lab)/'manifest.json')['image'])

def source_network():
    """Only the exact Phase87 container's internal Compose network is allowed."""
    raw=exec_checked(['docker','inspect','--format','{{json .NetworkSettings.Networks}}',
                      f'{L.PROJECT}-etcd-a-1'],timeout=15)
    try:obj=json.loads(raw)
    except ValueError:raise ValueError('invalid_docker_network_inspect')
    expected=L.PROJECT+'_p87-internal'
    if not isinstance(obj,dict) or expected not in obj:
        raise ValueError('source_internal_network_not_found')
    if len(obj)!=1:raise ValueError('unexpected_source_networks')
    raw_network=exec_checked(['docker','network','inspect','--format','{{json .Internal}}',expected],timeout=15).strip()
    if raw_network!='true':raise ValueError('source_network_not_internal')
    return expected

def _mount(src,dst,readonly=False):
    s=str(pathlib.Path(src).resolve())
    if ',' in s or '\n' in s or '\r' in s:raise ValueError('unsafe_mount_path')
    return 'type=bind,source='+s+',target='+dst+(',readonly' if readonly else '')

def _sidecar(image,network,mounts,executable,argv,timeout=180):
    L.image_check(image)
    cmd=['docker','run','--rm','--network',network,'--read-only',
         '--cap-drop=ALL','--security-opt','no-new-privileges',
         '--pids-limit','128','--memory','512m']
    for m in mounts:cmd+=['--mount',m]
    return exec_checked([*cmd,image,executable,*argv],timeout)

def _stage_tls(lab,workspace):
    source=pathlib.Path(lab)/'tls'
    stage=workspace/'observer-tls'
    stage.mkdir()
    for name in ('ca.crt','observer.crt','observer.key'):
        path=source/name
        if path.is_symlink():raise ValueError('symlink_source_tls_refused')
        shutil.copyfile(path,stage/name)
    try:os.chmod(stage/'observer.key',0o600)
    except OSError:pass
    return stage

def snapshot(lab,report90,first91,follow91,workspace):
    """One live snapshot using a sidecar; never write into source member data dirs."""
    w=pathlib.Path(workspace)
    if w.exists() or w.is_symlink():raise ValueError('workspace_exists_refuse_overwrite')
    source=_source(lab,report90,first91,follow91)
    net=source_network()
    w.mkdir(parents=True)
    try:
        stage=_stage_tls(lab,w)
        _sidecar(source['image'],net,[_mount(stage,'/tls',True),_mount(w,'/capture')],
            '/usr/local/bin/etcdctl',
            ['--endpoints=https://etcd-a:2379','--cacert=/tls/ca.crt',
             '--cert=/tls/observer.crt','--key=/tls/observer.key',
             '--dial-timeout=5s','--command-timeout=60s','snapshot','save','/capture/snapshot.db'],180)
        snap=w/'snapshot.db'
        if snap.is_symlink() or not snap.is_file() or snap.stat().st_size<1000:
            raise ValueError('missing_or_empty_snapshot')
        snap_hash=digest(snap)
        status=_sidecar(source['image'],'none',[_mount(snap,'/snap/snapshot.db',True)],
            '/usr/local/bin/etcdutl',['snapshot','status','/snap/snapshot.db','-w','json'],60)
        try:status_data=json.loads(status)
        except ValueError:raise ValueError('snapshot_status_invalid_json')
        if not isinstance(status_data,dict):raise ValueError('invalid_snapshot_status')
        report={'schema':SCHEMA,'stage':'snapshot','snapshot_file':'snapshot.db',
            'snapshot_sha256':snap_hash,'snapshot_size':snap.stat().st_size,
            'snapshot_status':status_data,'source_cluster_id':source['cluster_id'],
            'source_member_ids':source['member_ids'],'disposable_key':source['key'],
            'test_value_sha256':source['value_sha256'],'image':source['image'],
            'original_lab':str(pathlib.Path(lab).resolve()),
            'created_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),**policy()}
        _atomic_new(w/'snapshot-evidence.json',report)
        return report
    except BaseException:
        # Leave workspace for diagnosis; never delete potentially sensitive evidence.
        raise

def _restore_tls(w):
    tls=w/'restore-tls'
    tls.mkdir()
    ca_key,ca_cert,ca_pem,ca_key_pem=L.make_cert(None,None,'Phase92 Disposable Restore CA',[],ca=True)
    (tls/'ca.crt').write_bytes(ca_pem)
    # Do not export CA private key: it is not needed after issuing leaf certs.
    for name in ('restore-a','observer'):
        _,_,cert,key=L.make_cert(ca_key,ca_cert.subject,name,[name],server=name=='restore-a',client=True)
        (tls/(name+'.crt')).write_bytes(cert)
        (tls/(name+'.key')).write_bytes(key)
        try:os.chmod(tls/(name+'.key'),0o600)
        except OSError:pass
    return tls

def restore(workspace):
    """Offline restore to new empty data dir, isolated network, new single member."""
    w=_realpath_arg(workspace)
    src=load(w/'snapshot-evidence.json')
    if src.get('schema')!=SCHEMA or src.get('stage')!='snapshot':raise ValueError('invalid_snapshot_report')
    snap=w/'snapshot.db'
    if snap.is_symlink() or digest(snap)!=src['snapshot_sha256']:
        raise ValueError('snapshot_digest_mismatch')
    if (w/'restore-data').exists() or (w/'restore-tls').exists() or (w/'restore-evidence.json').exists():
        raise ValueError('restore_already_prepared_refuse_overwrite')
    image=L.image_check(src['image'])
    rid=secrets.token_hex(8)
    name=PREFIX+rid
    network=name+'-net'
    restore_root=w/'restore-root'
    restore_root.mkdir()
    restored=restore_root/'etcd-data'  # MUST NOT exist: etcdutl creates this fresh directory
    _restore_tls(w)
    # etcdutl uses an offline container with NO network access.
    _sidecar(image,'none',[_mount(snap,'/snap/snapshot.db',True),_mount(restore_root,'/restore-root')],
        '/usr/local/bin/etcdutl', ['snapshot','restore','/snap/snapshot.db',
        '--data-dir=/restore-root/etcd-data','--name=restore-a',
        '--initial-cluster=restore-a=https://restore-a:2380',
        '--initial-advertise-peer-urls=https://restore-a:2380',
        '--initial-cluster-token='+name],180)
    if not (restored/'member').is_dir():raise ValueError('restore_data_member_missing')
    # Exclusive disposable Docker network, with NO connectivity to the original.
    exec_checked(['docker','network','create','--internal',
       '--label','prooflayer.scope=disposable-phase92',network],timeout=25)
    tls=w/'restore-tls'
    cmd=['docker','run','-d','--name',name,'--network',network,'--network-alias','restore-a',
         '--read-only','--cap-drop=ALL','--security-opt','no-new-privileges',
         '--label','prooflayer.scope=disposable-phase92',
         '--label','prooflayer.production=blocked',
         '--mount',_mount(restored,'/etcd-data'),
         '--mount',_mount(tls,'/tls',True),image,'/usr/local/bin/etcd',
         '--name=restore-a','--data-dir=/etcd-data',
         '--listen-client-urls=https://0.0.0.0:2379',
         '--advertise-client-urls=https://restore-a:2379',
         '--listen-peer-urls=https://0.0.0.0:2380',
         '--initial-advertise-peer-urls=https://restore-a:2380',
         '--initial-cluster=restore-a=https://restore-a:2380',
         '--initial-cluster-state=new',
         '--client-cert-auth=true','--trusted-ca-file=/tls/ca.crt',
         '--cert-file=/tls/restore-a.crt','--key-file=/tls/restore-a.key',
         '--peer-client-cert-auth=true','--peer-trusted-ca-file=/tls/ca.crt',
         '--peer-cert-file=/tls/restore-a.crt','--peer-key-file=/tls/restore-a.key',
         '--auto-tls=false','--peer-auto-tls=false','--log-level=warn']
    exec_checked(cmd,timeout=65)
    report={'schema':SCHEMA,'stage':'restored_started',
            'source_snapshot_sha256':src['snapshot_sha256'],
            'restored_container':name,'restored_network':network,
            'restored_tls_ca_sha256':digest(tls/'ca.crt'),
            'started_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            **policy()}
    _atomic_new(w/'restore-evidence.json',report)
    return report

def _restored_get(container,key):
    """Use only the isolated container name from protected local report."""
    if not re.fullmatch(PREFIX+r'[0-9a-f]{16}',container):raise ValueError('invalid_restore_container')
    cmd=['docker','exec',container,'/usr/local/bin/etcdctl',
        '--endpoints=https://restore-a:2379','--cacert=/tls/ca.crt',
        '--cert=/tls/observer.crt','--key=/tls/observer.key',
        '--dial-timeout=3s','--command-timeout=8s','-w','json','get',key,'--consistency=l']
    raw=exec_checked(cmd,timeout=18)
    try:obj=json.loads(raw)
    except ValueError:raise ValueError('restored_read_invalid_json')
    if not isinstance(obj,dict) or not isinstance(obj.get('header'),dict):raise ValueError('restored_read_missing_header')
    kvs=obj.get('kvs') or []
    if not isinstance(kvs,list) or len(kvs)!=1:raise ValueError('restored_key_missing_or_duplicate')
    try:
        keyout=base64.b64decode(kvs[0]['key'],validate=True).decode()
        value=base64.b64decode(kvs[0]['value'],validate=True)
    except (ValueError,UnicodeError,KeyError):raise ValueError('invalid_restored_kv_encoding')
    if keyout!=key:raise ValueError('restored_unexpected_key')
    return obj['header'],hashlib.sha256(value).hexdigest()

def verify_live(workspace):
    w=_realpath_arg(workspace)
    snap=load(w/'snapshot-evidence.json')
    restore_report=load(w/'restore-evidence.json')
    if restore_report.get('schema')!=SCHEMA or restore_report.get('stage')!='restored_started' or \
       restore_report.get('source_snapshot_sha256')!=snap.get('snapshot_sha256'):
        raise ValueError('restore_evidence_mismatch')
    if digest(w/'snapshot.db')!=snap['snapshot_sha256']:
        raise ValueError('snapshot_changed')
    container=restore_report['restored_container']
    net=restore_report['restored_network']
    if net!=container+'-net':raise ValueError('unexpected_restore_network')
    ins=exec_checked(['docker','inspect','--format','{{json .}}',container],timeout=15)
    try:obj=json.loads(ins)
    except ValueError:raise ValueError('invalid_docker_inspect')
    if obj.get('Name')!='/'+container or not obj.get('State',{}).get('Running') or \
       obj.get('Config',{}).get('Labels',{}).get('prooflayer.scope')!='disposable-phase92':
        raise ValueError('restored_container_identity_failed')
    networks=obj.get('NetworkSettings',{}).get('Networks',{})
    if set(networks)!={net}:raise ValueError('restore_has_external_network')
    if exec_checked(['docker','network','inspect','--format','{{json .Internal}}',net],timeout=15).strip()!='true':
        raise ValueError('restored_network_not_internal')
    header,kvhash=_restored_get(container,snap['disposable_key'])
    raw_members=exec_checked(['docker','exec',container,'/usr/local/bin/etcdctl',
        '--endpoints=https://restore-a:2379','--cacert=/tls/ca.crt',
        '--cert=/tls/observer.crt','--key=/tls/observer.key',
        '--dial-timeout=3s','--command-timeout=8s','-w','json',
        'member','list'],timeout=18)
    try:members=json.loads(raw_members).get('members')
    except (ValueError,AttributeError):raise ValueError('restored_membership_invalid')
    if not isinstance(members,list) or len(members)!=1 or members[0].get('name')!='restore-a':
        raise ValueError('restored_membership_not_isolated_one_member')
    if kvhash!=snap['test_value_sha256']:raise ValueError('restored_value_digest_mismatch')
    restored_cluster=P._identity(header.get('cluster_id') or header.get('clusterId'))
    original=P._identity(snap['source_cluster_id'])
    if restored_cluster==original:raise ValueError('restored_cluster_id_not_new')
    verdict={'schema':SCHEMA,'stage':'restored_key_verified','status':'PASS',
             'snapshot_sha256':snap['snapshot_sha256'],
             'test_value_sha256':kvhash,'disposable_key':snap['disposable_key'],
             'source_cluster_id':original,'restored_cluster_id':restored_cluster,
             'restored_container':container,
             'verified_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),**policy()}
    path=w/'verification-evidence.json'
    if not path.exists():_atomic_new(path,verdict)
    return verdict

def dry_run():
    return dict(status='OFFLINE_PLAN_PASS_NO_DOCKER_CALLED',
         stages=['validate_phase90_and_phase91','live_snapshot_from_existing_etcd',
                 'etcdutl_snapshot_status','isolated_offline_etcdutl_restore',
                 'start_one_member_in_separate_internal_network','read_restored_key_and_compare_digest'],
         destructive_source_actions=False,automatic_cleanup=False,**policy())
