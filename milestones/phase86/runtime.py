"""Phase 86: non-disruptive, opt-in TLS and etcd cluster probes.

No infrastructure deployment, DNS or inventory attestation, mutable etcd operations,
service start/stop, fencing or PostgreSQL promotion in this module.
"""
from __future__ import annotations
import datetime, hashlib, ipaddress, json, os, pathlib, socket, ssl, subprocess, time
from milestones.phase82.planning import verify_plan
from milestones.phase80.evidence import validate_manifest

def topology_check(path):
    topo=json.loads(pathlib.Path(path).read_text(encoding='utf8'))
    validate_manifest(topo)
    members=topo['members']
    if len(members)!=3 or len(set(m['advertise_ip'] for m in members))!=3:raise ValueError('exactly_three_distinct_endpoints_required')
    if len(set(m['fault_domain'] for m in members))!=3:raise ValueError('different_fault_domain_labels_required')
    for m in members:
        ip=ipaddress.ip_address(m['advertise_ip'])
        if not ip.is_private or ip.is_loopback or ip.is_link_local:raise ValueError('private_non_loopback_ip_required')
    return topo

def expected_urls(topo):
    return [f"https://{m['advertise_ip']}:{m['client_port']}" for m in topo['members']]

def ensure_files(ca,cert,key):
    for p in (ca,cert,key):
        path=pathlib.Path(p)
        if not path.is_file() or path.is_symlink() or path.stat().st_size==0:raise ValueError('missing_or_unsafe_tls_file')

def tls_probe(topo,ca,cert,key,connect_timeout=4,connection_factory=None):
    ensure_files(ca,cert,key)
    if not 1<=connect_timeout<=10:raise ValueError('invalid_timeout')
    ctx=ssl.create_default_context(cafile=str(ca))
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert),keyfile=str(key))
    ctx.check_hostname=True;ctx.verify_mode=ssl.CERT_REQUIRED
    result=[]
    for m in topo['members']:
        host=m['advertise_ip'];port=m['client_port'];start=time.monotonic()
        try:
            # Do not silently let proxies or a DNS rewrite replace the provided IP.
            conn=(connection_factory or socket.create_connection)((host,port),timeout=connect_timeout)
            with conn:
                with ctx.wrap_socket(conn,server_hostname=host) as stream:
                    cert_der=stream.getpeercert(binary_form=True)
                    if not cert_der:raise ssl.SSLError('no_remote_certificate')
                    result.append({'node':m['id'],'endpoint':f'https://{host}:{port}',
                        'status':'TLS_HANDSHAKE_OK','peer_leaf_sha256':hashlib.sha256(cert_der).hexdigest(),
                        'tls_version':stream.version(), 'elapsed_ms':round((time.monotonic()-start)*1000)})
        except (OSError,ssl.SSLError,ValueError) as ex:
            result.append({'node':m['id'],'endpoint':f'https://{host}:{port}',
                'status':'TLS_FAILED','error_type':type(ex).__name__})
    return {'status':'TLS_HANDSHAKES_OK' if all(x['status']=='TLS_HANDSHAKE_OK' for x in result) else 'BLOCKED',
       'observations':result,'trusted_ca_operator_supplied':True,
       'independent_hosts_proven':False,'physical_fault_domains_proven':False,
       'etcd_quorum_proven':False,'ha':'NOT_PROVEN','production':'BLOCKED'}

def commands(etcdctl,urls,ca,cert,key):
    # No commands that can mutate etcd. Output only allowlisted metadata.
    common=[etcdctl,'--endpoints='+','.join(urls),'--cacert='+str(ca),'--cert='+str(cert),
         '--key='+str(key),'--dial-timeout=4s','--command-timeout=8s','-w','json']
    return [common+['endpoint','status'],common+['member','list']]

def assess_status(status,members,topo):
    if not isinstance(status,list) or len(status)!=3:raise ValueError('exactly_three_endpoint_statuses_required')
    if not isinstance(members,dict) or not isinstance(members.get('members'),list):raise ValueError('invalid_member_list')
    ids=[];leaders=[];cluster=[];terms=[];seen_endpoints=[]
    for item in status:
        meta=item['Status'];header=meta['header'];ids.append(int(header['member_id']));leaders.append(int(meta['leader']))
        cluster.append(int(header['cluster_id']));terms.append(int(meta.get('raftTerm',header.get('raft_term',0))))
        seen_endpoints.append(item['Endpoint'])
    if set(seen_endpoints)!=set(expected_urls(topo)) or len(set(ids))!=3:raise ValueError('endpoint_status_mismatch')
    if len(set(cluster))!=1 or len(set(leaders))!=1 or not leaders[0] or leaders[0] not in ids:raise ValueError('cluster_or_leader_inconsistent')
    if len(set(terms))!=1 or terms[0]<=0:raise ValueError('raft_terms_disagree')
    actual=members['members'];expected={m['id'] for m in topo['members']}
    if len(actual)!=3 or {m['name'] for m in actual}!=expected or any(m.get('isLearner',False) for m in actual):raise ValueError('membership_inconsistent')
    if {int(m['ID']) for m in actual}!=set(ids):raise ValueError('member_ids_disagree')
    for m in actual:
        n=next(x for x in topo['members'] if x['id']==m['name'])
        if f"https://{n['advertise_ip']}:{n['client_port']}" not in m.get('clientURLs',[]):raise ValueError('member_endpoint_inconsistent')
    return {'status':'BASELINE_STATUS_CONSISTENT','member_count':3,'leader_agreed':True,
       'raft_term_agreed':True,'cluster_id_agreed':True,'etcd_quorum_resilience_proven':False,
       'cross_host_failure_test_executed':False,'ha':'NOT_PROVEN','production':'BLOCKED'}

def etcd_probe(topo,etcdctl,ca,cert,key,runner=subprocess.run):
    ensure_files(ca,cert,key)
    cmds=commands(etcdctl,expected_urls(topo),ca,cert,key)
    env=dict(os.environ,ETCDCTL_API='3',HTTP_PROXY='',HTTPS_PROXY='',ALL_PROXY='',http_proxy='',https_proxy='',all_proxy='')
    results=[]
    for cmd in cmds:
        try:
            proc=runner(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=12,check=False)
            if proc.returncode or len(proc.stdout)>1024*1024:raise ValueError('readonly_etcdctl_failed')
            results.append(json.loads(proc.stdout))
        except Exception as ex:raise ValueError('readonly_etcdctl_query_failed') from None
    return assess_status(results[0],results[1],topo)

def report_stub():
    return {'phase':86,'scope':'operator_initiated_real_host_tls_and_etcd_readonly_baseline',
        'status':'OFFLINE_PASS_RUNTIME_NOT_EXECUTED','real_hosts_provisioned':False,
        'real_cross_host_mtls_executed':False,'real_three_host_quorum_executed':False,
        'independent_physical_hosts_proven':False,'independent_fault_domains_proven':False,
        'real_failure_injection_executed':False,'external_fencing_executed':False,
        'promotion_authorized':False,'ha':'NOT_PROVEN','rto':'NOT_PROVEN','rpo':'NOT_PROVEN',
        'production':'BLOCKED','production_ready':False}
