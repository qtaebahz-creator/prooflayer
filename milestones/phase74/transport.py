"""Phase74 real disposable TLS/TCP socket interruption; never authorizes promotion."""
import json
import hashlib
from milestones.phase71.consensus_registry import _key,b64,encode_json,evidence69
import ssl
import urllib.request
import urllib.error
from pathlib import Path
from milestones.phase71.consensus_registry import ConsensusReplayRegistry
from milestones.phase72.security import SecureUnavailable

ENDPOINT='https://p74-proxy:8443'

class FaultProxyTransport:
    def __init__(self,cert_dir,token,endpoint=ENDPOINT,timeout=4):
        if endpoint!=ENDPOINT:raise ValueError('unapproved_proxy_endpoint')
        if not isinstance(token,str) or not token:raise ValueError('missing_pre_authenticated_token')
        self.token=token;self.endpoint=endpoint;self.timeout=timeout
        self.ctx=ssl.create_default_context(cafile=str(Path(cert_dir)/'ca.crt'))
        self.ctx.load_cert_chain(str(Path(cert_dir)/'probe.crt'),str(Path(cert_dir)/'probe.key'))
        self.ctx.check_hostname=True;self.ctx.verify_mode=ssl.CERT_REQUIRED
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=self.ctx))
    def call(self,path,body):
        if path not in ('/v3/kv/txn','/v3/kv/range'):raise ValueError('forbidden_endpoint')
        request=urllib.request.Request(self.endpoint+path,data=json.dumps(body,sort_keys=True,separators=(',',':')).encode('utf8'),headers={'Authorization':self.token,'Content-Type':'application/json'},method='POST')
        try:
            with self.opener.open(request,timeout=self.timeout) as response:
                if response.status!=200:raise SecureUnavailable('proxy_upstream_failed')
                return json.loads(response.read(1048576))
        except (OSError,ValueError,TimeoutError,ssl.SSLError,urllib.error.URLError,urllib.error.HTTPError):
            raise SecureUnavailable('TRANSPORT_RESPONSE_UNAVAILABLE') from None
    def fault_status(self):
        req=urllib.request.Request(self.endpoint+'/phase74/status')
        with self.opener.open(req,timeout=self.timeout) as response:return json.loads(response.read(4096))

def verify_transport_fault(e,expected,trust,now,transport,direct_transport):
    """Fault is a *blocked* outcome; only independent etcd read-only reconciliation follows."""
    attempt=ConsensusReplayRegistry(transport).consume(e,expected,trust,now)
    if attempt!='BLOCK_UNAVAILABLE_OR_UNKNOWN':raise AssertionError('dropped_tcp_was_not_blocked')
    evidence=transport.fault_status()
    # Bind the proxy's fault event to the exact expected atomic etcd transaction,
    # rather than treating any recorded socket close as evidence for this request.
    status,digest=evidence69._check(e,expected,trust,now)
    if status!='CRYPTOGRAPHICALLY_VERIFIED_SIMULATION_ONLY':
        raise AssertionError('unsigned_or_untrusted_evidence')
    p=e['payload']
    nonce=_key('nonce',p['nonce']);request=_key('request',p['request_id'])
    marker=b64(encode_json({'digest':digest,'request_id':p['request_id'],'nonce':p['nonce'],
                            'audience':'prooflayer-phase71-disposable-simulation'}))
    body={'compare':[{'target':'VERSION','result':'EQUAL','key':nonce,'version':'0'},
                     {'target':'VERSION','result':'EQUAL','key':request,'version':'0'}],
          'success':[{'request_put':{'key':nonce,'value':marker}},
                     {'request_put':{'key':request,'value':marker}}], 'failure':[]}
    expected_hash=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode('utf8')).hexdigest()
    if evidence.get('dropped')!=1 or evidence.get('committed_request_digest')!=expected_hash:
        raise AssertionError('proxy_has_no_matching_upstream_commit_record')
    reconciliation=ConsensusReplayRegistry(direct_transport).reconcile(e)
    if reconciliation!='CONSUMED_OBSERVED_NO_AUTHORIZATION':raise AssertionError('independent_reconciliation_failed')
    replay=ConsensusReplayRegistry(direct_transport).consume(e,expected,trust,now)
    if replay!='BLOCK_REPLAY':raise AssertionError('replay_was_not_blocked')
    return {'socket_interruption_attempted':True,'proxy_upstream_commit_observed':True,
            'client_response_lost':True,'independent_reconciliation':reconciliation,
            'replay_rejected':True,'real_network_packet_loss':False,
            'real_fencing_executed':False,'promotion_authorized':False}

def decision(**details):
    return {'phase':74,'scope':'single-docker-host-disposable-https-tcp-response-interruption',
      'real_tcp_socket_interruption_executed':False,'real_network_packet_loss_executed':False,
      'independent_hosts':False,'real_fencing_executed':False,'real_promotion_authorized':False,
      'ha':'NOT_PROVEN','rpo_proven':'NOT_PROVEN','production':'BLOCKED','production_ready':False,**details}
