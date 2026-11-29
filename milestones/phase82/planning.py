"""Phase 82: deterministic, offline, lab-only, per-host etcd deployment blueprints.

Never starts containers, provisions hosts, disrupts a cluster, promotes databases,
performs fencing or asserts physical independence or quorum. Review before use.
"""
from __future__ import annotations
import copy
import hashlib
import json
import re
from pathlib import Path
from milestones.phase80.evidence import canonical,validate_manifest

SCHEMA='prooflayer-phase82-offline-three-host-plan-v1'
IMAGE_RE=re.compile(r'^[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}$')
DEPLOY_RE=re.compile(r'^[a-z][a-z0-9-]{3,40}$')
NODES=('etcd-a','etcd-b','etcd-c')
FILES=('etcd-a.compose.json','etcd-b.compose.json','etcd-c.compose.json','topology.snapshot.json')
DISCLAIMERS={'real_hosts_verified':False,'fault_domains_attested':False,
    'real_cross_host_mtls_executed':False,'live_quorum_proven':False,
    'real_failure_injection_executed':False,'external_fencing_executed':False,
    'promotion_authorized':False,'ha':'NOT_PROVEN','rto':'NOT_PROVEN',
    'rpo':'NOT_PROVEN','production':'BLOCKED'}


def sha256_bytes(data):return hashlib.sha256(data).hexdigest()
def json_bytes(obj):return json.dumps(obj,indent=2,sort_keys=True,ensure_ascii=True,allow_nan=False).encode('utf-8')+b'\n'

def preflight(topo,image,deployment):
    base=validate_manifest(topo)
    if set(topo)!={'schema','members','fencing','promotion','production'}:raise ValueError('strict_topology_fields_required')
    if not DEPLOY_RE.fullmatch(deployment):raise ValueError('invalid_deployment_id')
    if not IMAGE_RE.fullmatch(image) or image.endswith('0'*64):raise ValueError('real_digest_pinned_image_required')
    nodes={x['id']:x for x in topo['members']}
    if set(nodes)!=set(NODES):raise ValueError('exact_three_expected_ids_required')
    if len({x['advertise_ip'] for x in nodes.values()})!=3:raise ValueError('duplicate_ips')
    if len({x['fault_domain'] for x in nodes.values()})!=3:raise ValueError('distinct_fault_domain_labels_required')
    if any(n['client_port']==n['peer_port'] for n in nodes.values()):raise ValueError('overlapping_ports')
    if any(n['advertise_ip']=='127.0.0.1' for n in nodes.values()):raise ValueError('loopback_forbidden')
    if topo['fencing']!='DISABLED' or topo['promotion']!='DISABLED' or topo['production']!='BLOCKED':raise ValueError('unsafe_topology')
    return base


def compose_for(node,topo,image,deployment):
    nodes={n['id']:n for n in topo['members']}
    me=nodes[node]
    cluster=','.join(f"{n['id']}=https://{n['advertise_ip']}:{n['peer_port']}" for n in [nodes[x] for x in NODES])
    ip=me['advertise_ip'];client=me['client_port'];peer=me['peer_port']
    # Not executable on Windows Docker Desktop. Host-mode Linux only, private IP binds.
    flags=[
        '--name='+node,'--data-dir=/var/lib/etcd',
        '--listen-client-urls='+f'https://{ip}:{client}',
        '--advertise-client-urls='+f'https://{ip}:{client}',
        '--listen-peer-urls='+f'https://{ip}:{peer}',
        '--initial-advertise-peer-urls='+f'https://{ip}:{peer}',
        '--initial-cluster='+cluster,
        '--initial-cluster-token='+deployment+'-disposable',
        '--initial-cluster-state=new',
        '--client-cert-auth=true','--trusted-ca-file=/tls/ca.crt',
        '--cert-file=/tls/server.crt','--key-file=/tls/server.key',
        '--peer-client-cert-auth=true','--peer-trusted-ca-file=/tls/ca.crt',
        '--peer-cert-file=/tls/peer.crt','--peer-key-file=/tls/peer.key',
        '--auto-tls=false','--peer-auto-tls=false',
        '--logger=zap','--log-level=info']
    path=f'/srv/prooflayer-phase82/{deployment}/{node}'
    return {'name':f'prooflayer-p82-{node}', 'services':{'etcd':{
        'image':image,'network_mode':'host','command':flags,'restart':'no',
        'read_only':True,'cap_drop':['ALL'],'security_opt':['no-new-privileges:true'],
        'volumes':[f'{path}/data:/var/lib/etcd:rw',f'{path}/tls:/tls:ro'],
        'environment':{'ETCD_UNSUPPORTED_ARCH':'', 'ETCD_LOG_LEVEL':'info'}
    }}}


def plan_files(topo,image,deployment):
    preflight(topo,image,deployment)
    out={node+'.compose.json':json_bytes(compose_for(node,topo,image,deployment)) for node in NODES}
    out['topology.snapshot.json']=json_bytes(topo)
    return out


def make_manifest(topo,image,deployment,files):
    return dict(schema=SCHEMA,deployment_id=deployment,image=image,
         topology_sha256=sha256_bytes(canonical(topo)),
         file_sha256={name:sha256_bytes(files[name]) for name in FILES},
         safety=copy.deepcopy(DISCLAIMERS),
         package_scope='OFFLINE_BLUEPRINTS_ONLY_NOT_A_DEPLOYMENT_OR_HOST_ATTESTATION')


def build_plan(folder,topo,image,deployment):
    folder=Path(folder)
    if folder.exists():raise ValueError('refuse_overwrite_existing_plan_directory')
    if folder.is_symlink():raise ValueError('symlink_plan_directory_refused')
    files=plan_files(topo,image,deployment)
    manifest=make_manifest(topo,image,deployment,files)
    folder.mkdir(parents=True)
    try:
        for name,data in files.items():
            with (folder/name).open('xb') as f:f.write(data)
        with (folder/'manifest.json').open('xb') as f:f.write(json_bytes(manifest))
    except Exception:
        # Keep partial artifacts for inspection; never silently overwrite evidence.
        raise
    return manifest


def verify_plan(folder):
    folder=Path(folder)
    if not folder.is_dir() or folder.is_symlink():raise ValueError('invalid_plan_directory')
    if {p.name for p in folder.iterdir()}!=set(FILES)|{'manifest.json'}:raise ValueError('unexpected_plan_files')
    for p in folder.iterdir():
        if not p.is_file() or p.is_symlink():raise ValueError('non_regular_file_refused')
        if p.stat().st_size>100_000:raise ValueError('oversized_plan_file')
    manifest=json.loads((folder/'manifest.json').read_text(encoding='utf-8'))
    if set(manifest)!={'schema','deployment_id','image','topology_sha256','file_sha256','safety','package_scope'}:raise ValueError('manifest_shape')
    if manifest['schema']!=SCHEMA or manifest['safety']!=DISCLAIMERS or manifest['package_scope']!='OFFLINE_BLUEPRINTS_ONLY_NOT_A_DEPLOYMENT_OR_HOST_ATTESTATION':raise ValueError('unsafe_claim')
    topo=json.loads((folder/'topology.snapshot.json').read_text(encoding='utf-8'))
    expected=plan_files(topo,manifest['image'],manifest['deployment_id'])
    if manifest['topology_sha256']!=sha256_bytes(canonical(topo)):raise ValueError('topology_digest_mismatch')
    if set(manifest['file_sha256'])!=set(FILES):raise ValueError('file_digests_incomplete')
    for n in FILES:
        blob=(folder/n).read_bytes()
        if blob!=expected[n] or sha256_bytes(blob)!=manifest['file_sha256'][n]:raise ValueError('plan_contents_changed:'+n)
    if make_manifest(topo,manifest['image'],manifest['deployment_id'],expected)!=manifest:raise ValueError('manifest_modified')
    return {'status':'OFFLINE_PLAN_INTEGRITY_PASS','deployment_id':manifest['deployment_id'],
        'members':3,'signed_attestation':False,**copy.deepcopy(DISCLAIMERS)}
