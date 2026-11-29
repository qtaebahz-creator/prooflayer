"""Phase75 isolated fault-matrix verification; NEVER production authority."""
import hashlib,json,ssl,urllib.request,urllib.error
from pathlib import Path
from milestones.phase71.consensus_registry import ConsensusReplayRegistry, _key,b64,encode_json,evidence69
from milestones.phase72.security import SecureUnavailable

MODES=('pre','post','delay')
class MatrixTransport:
    def __init__(self,certdir,token,mode,timeout=0.75):
        if mode not in MODES:raise ValueError('invalid_fault_mode')
        if not isinstance(token,str) or not token:raise ValueError('missing_auth_token')
        self.mode=mode;self.endpoint='https://p75-'+mode+':8443'
        self.ctx=ssl.create_default_context(cafile=str(Path(certdir)/'ca.crt'))
        self.ctx.load_cert_chain(str(Path(certdir)/'probe.crt'),str(Path(certdir)/'probe.key'))
        self.ctx.check_hostname=True;self.ctx.verify_mode=ssl.CERT_REQUIRED
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=self.ctx))
        self.timeout=timeout;self.token=token
    def call(self,path,body):
        if path!='/v3/kv/txn':raise ValueError('only_txn_allowed')
        req=urllib.request.Request(self.endpoint+path,data=encode_json(body),headers={'Content-Type':'application/json','Authorization':self.token},method='POST')
        try:
            with self.opener.open(req,timeout=self.timeout) as response:return json.loads(response.read(1048576))
        except (OSError,TimeoutError,ssl.SSLError,urllib.error.URLError,urllib.error.HTTPError,ValueError):
            raise SecureUnavailable('TRANSPORT_UNAVAILABLE_OR_UNKNOWN') from None
    def status(self):
        with self.opener.open(self.endpoint+'/phase75/status',timeout=4) as response:
            return json.loads(response.read(4096))

def expected_txn_hash(e,expected,trust,now):
    status,digest=evidence69._check(e,expected,trust,now)
    if status!='CRYPTOGRAPHICALLY_VERIFIED_SIMULATION_ONLY':raise ValueError('bad_signed_evidence')
    p=e['payload'];n=_key('nonce',p['nonce']);r=_key('request',p['request_id'])
    marker=b64(encode_json({'digest':digest,'request_id':p['request_id'],'nonce':p['nonce'],'audience':'prooflayer-phase71-disposable-simulation'}))
    body={'compare':[{'target':'VERSION','result':'EQUAL','key':n,'version':'0'}, {'target':'VERSION','result':'EQUAL','key':r,'version':'0'}], 'success':[{'request_put':{'key':n,'value':marker}},{'request_put':{'key':r,'value':marker}}],'failure':[]}
    return hashlib.sha256(encode_json(body)).hexdigest()

def verify_fault(mode,e,expected,trust,transport,direct):
    if mode not in MODES:raise ValueError('invalid_mode')
    result=ConsensusReplayRegistry(transport).consume(e,expected,trust,1000)
    if result!='BLOCK_UNAVAILABLE_OR_UNKNOWN':raise AssertionError('fault_did_not_block')
    state=transport.status()
    if state.get('mode')!=mode or state.get('dropped')!=1 or state.get('request_digest')!=expected_txn_hash(e,expected,trust,1000):
        raise AssertionError('fault_not_bound_to_exact_cas')
    observed=ConsensusReplayRegistry(direct).reconcile(e)
    if mode=='pre':
        if state.get('forwarded')!=0 or state.get('upstream_commit_observed') is not False or observed!='NOT_CONSUMED_OBSERVED':
            raise AssertionError('pre_commit_fault_mismatch')
        # Only observation, no retry/consume on a precommit failure.
        return {'mode':mode,'status':'PASS','forwarded':False,'commit_observed':False,'reconciliation':observed,'retry_attempted':False,'promotion_authorized':False}
    if state.get('forwarded')!=1 or state.get('upstream_commit_observed') is not True or observed!='CONSUMED_OBSERVED_NO_AUTHORIZATION':
        raise AssertionError('post_commit_fault_mismatch')
    replay=ConsensusReplayRegistry(direct).consume(e,expected,trust,1000)
    if replay!='BLOCK_REPLAY':raise AssertionError('replay_not_blocked')
    return {'mode':mode,'status':'PASS','forwarded':True,'commit_observed':True,'reconciliation':observed,'replay_rejected':True,'promotion_authorized':False}

def decision():
    return {'phase':75,'scope':'single-docker-host-disposable-mtls-transport-fault-matrix-only',
     'independent_hosts':False,'real_fencing_executed':False,'real_promotion_authorized':False,
     'real_network_packet_loss_executed':False,'ha':'NOT_PROVEN','rpo_proven':'NOT_PROVEN',
     'production':'BLOCKED','production_ready':False,'real_distributed_hosts_tested':False}
