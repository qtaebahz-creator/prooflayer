"""Phase91: read-only, local SHA-256 chained evidence across distinct operator sessions.

Does NOT independently attest physical hosts, external time, or key provenance.
Never modifies etcd or Docker. Requires existing Phase90 successful report and
an existing disposable Phase87 lab. Evidence captures only fingerprints/IDs.
"""
from __future__ import annotations
import hashlib,json,pathlib,secrets,datetime,os
from milestones.phase87 import lab as L
from milestones.phase88 import trial as P
from milestones.phase90 import integrity as I

NODES=tuple(L.NODES)
DOMAIN='prooflayer-phase91-evidence-v1'

def policy():
    return dict(phase=91,scope='single_docker_host_readonly_retained_phase90_kv_cross_session_evidence',
        independent_physical_hosts_proven=False,external_fencing_executed=False,
        promotion_authorized=False,ha='NOT_PROVEN',rpo='NOT_PROVEN',rto='NOT_PROVEN',
        production='BLOCKED',production_ready=False,storage_loss_recovery_proven=False,
        cryptographic_independent_attestation_proven=False,external_anchor_proven=False)

def canon(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('utf-8')

def sha(obj):return hashlib.sha256(DOMAIN.encode()+b'\n'+canon(obj)).hexdigest()

def load(path):
    p=pathlib.Path(path)
    if p.is_symlink() or not p.is_file():raise ValueError('missing_or_symlink_json')
    try:return json.loads(p.read_text(encoding='utf-8-sig'))
    except (UnicodeError,ValueError):raise ValueError('invalid_json')

def validate_phase90(report):
    if not isinstance(report,dict) or report.get('phase')!=90 or report.get('status')!='SCOPED_KV_INTEGRITY_AND_FOLLOWER_RESTART_PASS' or report.get('scoped_kv_integrity_verified') is not True or report.get('recovered') is not True:
        raise ValueError('successful_phase90_report_required')
    key=report.get('disposable_test_key')
    if not isinstance(key,str) or not key.startswith(I.PREFIX) or len(key)>120 or not key[len(I.PREFIX):].isalnum():
        raise ValueError('unapproved_test_key')
    digest=report.get('test_value_sha256')
    if not isinstance(digest,str) or len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest):
        raise ValueError('invalid_test_value_digest')
    base=report.get('baseline')
    if not isinstance(base,dict) or set(base)!=set(NODES):raise ValueError('invalid_phase90_baseline')
    for n in NODES:
        if not isinstance(base[n],dict):raise ValueError('invalid_phase90_member')
        P._identity(base[n].get('cluster_id'));P._identity(base[n].get('member_id'))
    if len({base[n]['member_id'] for n in NODES})!=3:raise ValueError('duplicate_phase90_members')
    return key,digest,base

def live_snapshot(lab,phase90_path):
    L.verify(lab)
    src=load(phase90_path)
    key,digest,original=validate_phase90(src)
    current=P.verify_baseline(lab)
    if any(current[n]['cluster_id']!=original[n]['cluster_id'] or current[n]['member_id']!=original[n]['member_id'] for n in NODES):
        raise ValueError('cluster_identity_changed')
    if len({current[n]['leader_id'] for n in NODES})!=1:raise ValueError('leader_disagreement')
    if next(iter(current.values()))['leader_id'] not in {current[n]['member_id'] for n in NODES}:
        raise ValueError('leader_absent')
    # Raw values stay inside this process; never put them in the evidence.
    for n in NODES:
        value=I.get_value(n,key,current)
        if value is None or hashlib.sha256(value.encode()).hexdigest()!=digest:raise ValueError('retained_kv_mismatch')
    members={n:{'cluster_id':current[n]['cluster_id'],'member_id':current[n]['member_id'],
                'leader_id':current[n]['leader_id'],'raft_term':current[n]['raft_term'],
                'linearizable_read':current[n]['linearizable_read']} for n in NODES}
    return {'cluster_id':current[NODES[0]]['cluster_id'],'members':members,
            'kv_key':key,'kv_value_sha256':digest,'kv_verified_nodes':list(NODES),
            'source_phase90_report_sha256':hashlib.sha256(pathlib.Path(phase90_path).read_bytes()).hexdigest(),
            'source_phase90_report_content_digest':sha(src)}

def _write_exclusive(path,obj):
    target=pathlib.Path(path)
    if target.is_symlink() or not target.parent.is_dir():raise ValueError('unsafe_report_path')
    # No overwrite, no inadvertent follow of symlink, no auto directory creation.
    flags=os.O_CREAT|os.O_EXCL|os.O_WRONLY
    flags|=getattr(os,'O_NOFOLLOW',0)
    fd=os.open(target,flags,0o600)
    with os.fdopen(fd,'w',encoding='utf-8',newline='\n') as f:
        json.dump(obj,f,sort_keys=True,indent=2);f.write('\n')

def record_first(lab,phase90_path,output_path):
    if pathlib.Path(output_path).exists():raise ValueError('evidence_already_exists')
    snap=live_snapshot(lab,phase90_path)
    evidence={'schema':DOMAIN,'kind':'baseline','capture_id':secrets.token_hex(16),
              'captured_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'snapshot':snap,'source':'LIVE_DOCKER_ETCD_READONLY',**policy()}
    evidence['seal_sha256']=sha({k:v for k,v in evidence.items() if k!='seal_sha256'})
    _write_exclusive(output_path,evidence)
    return evidence

def verify_seal(obj):
    if not isinstance(obj,dict) or obj.get('schema')!=DOMAIN or obj.get('kind') not in ('baseline','followup'):
        raise ValueError('invalid_evidence_schema')
    seal=obj.get('seal_sha256')
    if not isinstance(seal,str) or len(seal)!=64 or seal!=sha({k:v for k,v in obj.items() if k!='seal_sha256'}):
        raise ValueError('evidence_tampered')
    if obj.get('ha')!='NOT_PROVEN' or obj.get('production')!='BLOCKED' or obj.get('external_anchor_proven') is not False:
        raise ValueError('unsafe_evidence_claim')
    snap=obj.get('snapshot')
    if not isinstance(snap,dict) or set(snap.get('members',{}))!=set(NODES):raise ValueError('invalid_snapshot')
    if snap.get('kv_verified_nodes')!=list(NODES):raise ValueError('incomplete_kv_checks')
    if any(snap['members'][n].get('linearizable_read') is not True for n in NODES):
        raise ValueError('not_three_linearizable_reads')
    return obj

def offline_verify(first_path,followup_path=None):
    first=verify_seal(load(first_path))
    if first['kind']!='baseline':raise ValueError('expected_baseline')
    if followup_path is None:return {'status':'OFFLINE_SHA256_SEAL_VERIFIED_NOT_EXTERNAL_ATTESTATION','checked':1,**policy()}
    later=verify_seal(load(followup_path))
    if later['kind']!='followup' or later.get('previous_seal_sha256')!=first['seal_sha256'] or later.get('baseline_capture_id')!=first['capture_id']:
        raise ValueError('chain_link_mismatch')
    a,b=first['snapshot'],later['snapshot']
    if a['kv_key']!=b['kv_key'] or a['kv_value_sha256']!=b['kv_value_sha256'] or a['cluster_id']!=b['cluster_id'] or a['source_phase90_report_content_digest']!=b['source_phase90_report_content_digest']:
        raise ValueError('kv_or_cluster_chain_changed')
    if any(a['members'][n]['member_id']!=b['members'][n]['member_id'] for n in NODES):
        raise ValueError('member_identity_changed')
    if later.get('captured_utc','')<=first.get('captured_utc',''):
        raise ValueError('invalid_capture_order')
    return {'status':'TWO_SESSIONS_SHA256_CHAIN_VERIFIED_NOT_EXTERNAL_ATTESTATION','checked':2,**policy()}

def record_followup(lab,phase90_path,first_path,output_path):
    if pathlib.Path(output_path).exists():raise ValueError('evidence_already_exists')
    first=verify_seal(load(first_path))
    if first['kind']!='baseline':raise ValueError('expected_baseline')
    snap=live_snapshot(lab,phase90_path)
    a=first['snapshot']
    if snap['kv_key']!=a['kv_key'] or snap['kv_value_sha256']!=a['kv_value_sha256'] or snap['cluster_id']!=a['cluster_id'] or snap['source_phase90_report_content_digest']!=a['source_phase90_report_content_digest']:
        raise ValueError('live_kv_or_cluster_changed')
    if any(a['members'][n]['member_id']!=snap['members'][n]['member_id'] for n in NODES):raise ValueError('live_member_changed')
    evidence={'schema':DOMAIN,'kind':'followup','capture_id':secrets.token_hex(16),
              'captured_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'snapshot':snap,'source':'LIVE_DOCKER_ETCD_READONLY',
              'previous_seal_sha256':first['seal_sha256'],'baseline_capture_id':first['capture_id'],**policy()}
    evidence['seal_sha256']=sha({k:v for k,v in evidence.items() if k!='seal_sha256'})
    _write_exclusive(output_path,evidence)
    offline_verify(first_path,output_path)
    return evidence
