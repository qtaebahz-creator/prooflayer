"""Phase 83: local-host certificate and deployment inspection; no infrastructure changes."""
from __future__ import annotations
import hashlib, ipaddress, json, os, re, ssl, stat, subprocess
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from milestones.phase82.planning import NODES, verify_plan

ROLE_FILES=('ca.crt','server.crt','server.key','peer.crt','peer.key')
HEX64=re.compile(r'^[a-f0-9]{64}$')

def digest_bytes(blob): return hashlib.sha256(blob).hexdigest()
def _plain_file(path, *, max_bytes=2_000_000):
    path=Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size>max_bytes: raise ValueError('invalid_or_oversized_file')
    return path.read_bytes()

def verify_cert_bundle(tls_dir, node, topo, now=None):
    if node not in NODES: raise ValueError('unknown_node')
    m={x['id']:x for x in topo['members']}[node]
    d=Path(tls_dir)
    if d.is_symlink() or not d.is_dir(): raise ValueError('tls_directory_invalid')
    if any(not (d/n).is_file() for n in ROLE_FILES): raise ValueError('missing_tls_file')
    blobs={name:_plain_file(d/name) for name in ROLE_FILES}
    ca=x509.load_pem_x509_certificate(blobs['ca.crt'])
    now=now or datetime.now(timezone.utc)
    if ca.not_valid_before_utc>now or ca.not_valid_after_utc<=now: raise ValueError('ca_not_valid')
    for prefix in ('server','peer'):
        cert=x509.load_pem_x509_certificate(blobs[prefix+'.crt'])
        key=serialization.load_pem_private_key(blobs[prefix+'.key'],password=None)
        if cert.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo):raise ValueError(prefix+'_key_mismatch')
        if cert.issuer!=ca.subject: raise ValueError(prefix+'_issuer_mismatch')
        from cryptography.hazmat.primitives.asymmetric import rsa,ec,ed25519,ed448,padding
        ca_pub=ca.public_key()
        try:
            if isinstance(ca_pub,rsa.RSAPublicKey):ca_pub.verify(cert.signature,cert.tbs_certificate_bytes,padding.PKCS1v15(),cert.signature_hash_algorithm)
            elif isinstance(ca_pub,ec.EllipticCurvePublicKey):ca_pub.verify(cert.signature,cert.tbs_certificate_bytes,ec.ECDSA(cert.signature_hash_algorithm))
            elif isinstance(ca_pub,(ed25519.Ed25519PublicKey,ed448.Ed448PublicKey)):ca_pub.verify(cert.signature,cert.tbs_certificate_bytes)
            else: raise ValueError('unsupported_ca_key')
        except Exception as exc: raise ValueError(prefix+'_bad_chain') from exc
        if cert.not_valid_before_utc>now or cert.not_valid_after_utc<=now:raise ValueError(prefix+'_expired_or_not_yet_valid')
        san=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        ips=san.get_values_for_type(x509.IPAddress)
        if ipaddress.ip_address(m['advertise_ip']) not in ips:raise ValueError(prefix+'_missing_private_ip_san')
        if prefix=='peer' and m['peer_dns_san'] not in san.get_values_for_type(x509.DNSName):raise ValueError('peer_missing_dns_san')
        usages=cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        needed={ExtendedKeyUsageOID.SERVER_AUTH,ExtendedKeyUsageOID.CLIENT_AUTH} if prefix=='peer' else {ExtendedKeyUsageOID.SERVER_AUTH}
        if not needed.issubset(set(usages)):raise ValueError(prefix+'_eku_invalid')
        # On POSIX reject unprotected private keys; Windows ACLs require manual review.
        if os.name=='posix' and ((d/(prefix+'.key')).stat().st_mode & 0o077):raise ValueError(prefix+'_insecure_key_permissions')
    return {'status':'LOCAL_CERTIFICATE_PREFLIGHT_PASS','node':node,'certificate_pins_sha256':{p:digest_bytes(x509.load_pem_x509_certificate(blobs[p+'.crt']).public_bytes(serialization.Encoding.DER)) for p in ('server','peer')},'ca_sha256':digest_bytes(ca.public_bytes(serialization.Encoding.DER)),'windows_acl_independently_verified':False,'on_wire_cross_host_mtls':False}

def inspect_host(plan_dir,node,tls_dir,data_dir,*,now=None):
    plan=verify_plan(plan_dir)
    if node not in NODES:raise ValueError('unknown_node')
    root=Path(plan_dir)
    topo=json.loads(_plain_file(root/'topology.snapshot.json'))
    raw=json.loads(_plain_file(root/(node+'.compose.json')))
    svc=raw['services']['etcd']
    if svc['restart']!='no' or svc['network_mode']!='host' or svc.get('ports') or svc['image']!=json.loads(_plain_file(root/'manifest.json'))['image']:raise ValueError('unsafe_compose')
    d=Path(data_dir)
    if d.is_symlink() or not d.exists() or not d.is_dir():raise ValueError('data_dir_must_exist')
    if any(d.iterdir()):raise ValueError('nonempty_data_dir_refused_new_cluster')
    crt=verify_cert_bundle(tls_dir,node,topo,now=now)
    return {'status':'LOCAL_HOST_PREFLIGHT_PASS','node':node,'deployment_id':plan['deployment_id'], 'plan_integrity':'PASS', 'certificates':crt,'empty_data_dir':True,'independent_host_proven':False,'real_cross_host_mtls_executed':False,'real_quorum_proven':False,'production':'BLOCKED'}

def read_only_observation(endpoint,ca,cert,key,timeout=8):
    # Operates only when an operator intentionally invokes it against a disposable, running etcd cluster.
    from milestones.phase80.evidence import strict_private_endpoint
    strict_private_endpoint(endpoint)
    if type(timeout) not in (int,float) or not 1<=timeout<=30:raise ValueError('timeout_out_of_bounds')
    for path in (ca,cert,key): _plain_file(path)
    base=['etcdctl','--endpoints='+endpoint,'--cacert='+str(ca),'--cert='+str(cert),'--key='+str(key)]
    env=dict(os.environ,ETCDCTL_API='3')
    outputs={}
    for name,args in (('status',['endpoint','status','-w','json']),('members',['member','list','-w','json'])):
        proc=subprocess.run(base+args,env=env,capture_output=True,text=True,timeout=timeout,check=False)
        if proc.returncode:raise ValueError('read_only_etcdctl_failed_'+name)
        try:outputs[name]=json.loads(proc.stdout)
        except json.JSONDecodeError as exc:raise ValueError('invalid_etcdctl_json') from exc
    from milestones.phase80.evidence import _status,_members
    cid,mid,leader,term=_status(outputs['status'])
    members=_members(outputs['members'])
    if len(members)!=3 or mid not in members or leader not in members:raise ValueError('invalid_cluster_membership')
    return {'status':'LIVE_READ_ONLY_OBSERVATION_COLLECTED','cluster_id':cid,'member_id':mid,'leader_id':leader,'raft_term':term,'three_members_reported':True,'cross_host_independence_proven':False,'quorum_failure_resilience_proven':False,'production':'BLOCKED'}
