"""Phase73 disposable secure etcd recovery helpers; NEVER authorizes fencing/promotion."""
from __future__ import annotations
import hashlib, json, os, ssl, urllib.request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from milestones.phase71.consensus_registry import ConsensusReplayRegistry, evidence69
from milestones.phase72.security import AuthenticatedGateway

TOKEN_FILE='/tmp/phase73-preauth-token.json'  # ephemeral private container tmpfs

def scenario(run):
    if not isinstance(run,str) or not run.isalnum() or not run.isascii() or len(run)>32:
        raise ValueError('invalid_disposable_run')
    # Lab-only deterministic key so independent processes can reconstruct same
    # signed test evidence. NOT an operational signing key or attestation.
    key=Ed25519PrivateKey.from_private_bytes(hashlib.sha256(('phase73-DISPOSABLE:'+run).encode()).digest())
    e=evidence69.make_simulated_evidence(key,request_id='p73-'+run,nonce='n73-'+run,
       target_id='phase73-simulated-node',leader_epoch=73,now=1000)
    trust={'test-key-1':{'public_key':evidence69.public_key_bytes(key),
      'controller_id':'sim-controller','revoked':False,'not_before':900,'not_after':2000}}
    return e,{'request_id':'p73-'+run,'target_id':'phase73-simulated-node','leader_epoch':73},trust

def client(certs,password,endpoint='https://etcd1:2379'):
    return AuthenticatedGateway(endpoint,certs/'ca.crt',certs/'probe.crt',certs/'probe.key','phase72-writer',password,timeout=2)

def save_preauth_token(token,run, path=TOKEN_FILE):
    if not isinstance(token,str) or not token or len(token)>16384:raise ValueError('invalid_token')
    data=json.dumps({'run':run,'token':token},separators=(',',':'))
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,'w',encoding='utf8') as f:f.write(data)
    except BaseException:
        try:os.unlink(path)
        except OSError:pass
        raise

def load_preauth_token(run,path=TOKEN_FILE):
    if os.path.islink(path):raise ValueError('symlink_refused')
    # The token reader is only used inside the Linux disposable Docker probe.
    # Windows st_mode exposes synthetic mode bits, not an authoritative ACL check.
    # Refuse Windows token reads rather than silently treating chmod(0600) as secure.
    if os.name == 'nt':raise ValueError('windows_token_acl_not_verified')
    st=os.stat(path)
    if st.st_mode & 0o077:raise ValueError('insecure_token_permissions')
    with open(path,encoding='utf8') as f: obj=json.load(f)
    if obj.get('run')!=run or not isinstance(obj.get('token'),str) or not obj['token']:
        raise ValueError('invalid_token_binding')
    return obj['token']

def from_existing_token(certs,token,endpoint='https://etcd1:2379',timeout=2):
    """No authentication RPC: use an existing token after quorum loss."""
    if endpoint not in ('https://etcd1:2379','https://etcd2:2379','https://etcd3:2379'):
        raise ValueError('unapproved_endpoint')
    if not isinstance(token,str) or not token:raise ValueError('missing_token')
    s=object.__new__(AuthenticatedGateway)
    s.endpoint=endpoint;s.timeout=timeout;s.token=token
    s.ctx=ssl.create_default_context(cafile=str(certs/'ca.crt'))
    s.ctx.load_cert_chain(certfile=str(certs/'probe.crt'),keyfile=str(certs/'probe.key'))
    s.ctx.check_hostname=True;s.ctx.verify_mode=ssl.CERT_REQUIRED
    s.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),
                         urllib.request.HTTPSHandler(context=s.ctx))
    return s

def during_with_token(transport,run):
    e,expected,trust=scenario(run)
    class ObservedTransport:
        def __init__(self,real):self.real=real;self.attempts=[]
        def call(self,path,body):
            self.attempts.append(path)
            return self.real.call(path,body)
    observed=ObservedTransport(transport)
    reg=ConsensusReplayRegistry(observed)
    read=reg.reconcile(e)
    write=reg.consume(e,expected,trust,1000)
    # Fail closed. Never infer that calls happened just because return values
    # are blocked; cryptographic/schema rejection might avoid etcd entirely.
    did_read='/v3/kv/range' in observed.attempts
    did_write='/v3/kv/txn' in observed.attempts
    if not (did_read and did_write):
        raise AssertionError('direct_kv_operations_not_attempted')
    if read!='BLOCK_UNAVAILABLE_OR_UNKNOWN' or write!='BLOCK_UNAVAILABLE_OR_UNKNOWN':
        raise AssertionError('quorum_loss_did_not_fail_closed:'+read+':'+write)
    return {'pre_authenticated_token_used':True,'kv_read_attempted':did_read,
      'kv_write_attempted':did_write,'missing_quorum_read':read,'missing_quorum_write':write}

def decision(**details):
    return {'phase':73,'scope':'disposable-single-docker-host-secure-consensus-recovery-lab-only',
      'independent_hosts':False,'real_fencing_executed':False,'real_promotion_authorized':False,
      'real_network_response_packet_loss_executed':False,
      'ha':'NOT_PROVEN','rpo_proven':'NOT_PROVEN','production':'BLOCKED',
      'production_ready':False,**details}
