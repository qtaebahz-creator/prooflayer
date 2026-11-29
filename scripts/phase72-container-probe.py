#!/usr/bin/env python3
"""Disposable Phase72 probe, private HTTPS/RBAC only. No promotion/fencing."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ROOT=Path('/work')
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
sys.path.insert(0,str(ROOT))
from milestones.phase71 import consensus_registry as m71
from milestones.phase72 import security as m72

def envelope():
    private=Ed25519PrivateKey.generate();run=os.environ['PHASE72_RUN_ID']
    if not run.isascii() or not run.isalnum() or len(run)>32:raise ValueError('bad_run_id')
    request='p72-'+run;nonce='n72-'+run
    e=m71.evidence69.make_simulated_evidence(private,request_id=request,nonce=nonce,
       target_id='phase72-simulated-node',leader_epoch=72,now=1000)
    trust={'test-key-1':{'public_key':m71.evidence69.public_key_bytes(private),'controller_id':'sim-controller',
       'revoked':False,'not_before':900,'not_after':2000}}
    return e,{'request_id':request,'target_id':'phase72-simulated-node','leader_epoch':72},trust

# An unavailable auth endpoint during quorum loss is a valid fail-closed gate,
# but must be reported honestly as an unavailable authentication attempt.
# A credential/TLS error is NOT equivalent to quorum loss and must fail the lab.
TRANSIENT_QUORUM_AUTH_FAILURES = frozenset((
    'secure_connection_unavailable', 'secure_connection_timeout',
    'secure_http_status_503', 'secure_http_status_504',
))

def during_quorum_gate(connect):
    try:
        sec = connect()
    except m72.SecureUnavailable as exc:
        if str(exc) not in TRANSIENT_QUORUM_AUTH_FAILURES:
            raise
        return {'auth_during_quorum_loss': 'BLOCK_UNAVAILABLE_OR_UNKNOWN',
                'kv_read_attempted': False, 'kv_write_attempted': False,
                'missing_quorum_read': 'NOT_ATTEMPTED_AUTH_UNAVAILABLE',
                'missing_quorum_write': 'NOT_ATTEMPTED_AUTH_UNAVAILABLE'}
    reg = m71.ConsensusReplayRegistry(sec)
    e, expected, trust = envelope()
    read_result = reg.reconcile(e)
    write_result = reg.consume(e, expected, trust, 1000)
    assert read_result == 'BLOCK_UNAVAILABLE_OR_UNKNOWN', read_result
    assert write_result == 'BLOCK_UNAVAILABLE_OR_UNKNOWN', write_result
    return {'auth_during_quorum_loss': 'AUTH_SUCCEEDED',
            'kv_read_attempted': True, 'kv_write_attempted': True,
            'missing_quorum_read': read_result, 'missing_quorum_write': write_result}

def main():
    action=os.environ['PHASE72_ACTION']
    if action not in ('before','during','after'):raise ValueError('bad_action')
    password=os.environ['PHASE72_WRITER_PASSWORD']
    certs=ROOT/'milestones/phase72'/'runtime-certs'
    # Under quorum loss etcd may be unable to authenticate a NEW client.
    # That is a safe denial, but NOT evidence that KV reads or writes were attempted.
    if action == 'during':
        details=during_quorum_gate(lambda: m72.AuthenticatedGateway(
            'https://etcd1:2379',certs/'ca.crt',certs/'probe.crt',
            certs/'probe.key','phase72-writer',password,timeout=2))
        print('PHASE72_PROBE_RESULT='+json.dumps({'action':action,'status':'PASS',**details},sort_keys=True))
        return
    sec=m72.AuthenticatedGateway('https://etcd1:2379',certs/'ca.crt',certs/'probe.crt',certs/'probe.key','phase72-writer',password,timeout=2)
    reg=m71.ConsensusReplayRegistry(sec)
    e,expected,trust=envelope()
    if action=='before':
        for i in range(25):
            s=reg.reconcile(e)
            if s=='NOT_CONSUMED_OBSERVED':break
            if s!='BLOCK_UNAVAILABLE_OR_UNKNOWN':raise AssertionError(s)
            time.sleep(1)
        else:raise AssertionError('quorum_not_ready')
        # A wrong password must not yield an authenticated token.
        try:
            m72.AuthenticatedGateway('https://etcd1:2379',certs/'ca.crt',certs/'probe.crt',certs/'probe.key',
                'phase72-writer',password+'-invalid',timeout=2)
            raise AssertionError('WRONG_PASSWORD_AUTHENTICATED')
        except m72.SecureUnavailable:pass
        # The server requires client certificates, including during authentication.
        import ssl,urllib.request,urllib.error
        uncredentialed_context=ssl.create_default_context(cafile=str(certs/'ca.crt'))
        uncredentialed_request=urllib.request.Request('https://etcd1:2379/v3/auth/authenticate',
            data=json.dumps({'name':'phase72-writer','password':'invalid'}).encode(),
            headers={'Content-Type':'application/json'},method='POST')
        try:
            urllib.request.urlopen(uncredentialed_request,context=uncredentialed_context,timeout=2)
            raise AssertionError('MISSING_CLIENT_CERT_ACCEPTED')
        except (urllib.error.URLError,ssl.SSLError,ConnectionError,TimeoutError):pass
        # Denied: writer cannot modify unrelated tenant namespace.
        try:
            sec.call('/v3/kv/txn',{'compare':[], 'success':[{'request_put':{'key':m71.b64('/unrelated/outside-prefix'), 'value':m71.b64('no')}}], 'failure':[]})
            raise AssertionError('RBAC_DID_NOT_DENY_OUTSIDE_PREFIX')
        except m72.SecureUnavailable:pass
        # Inject a dropped HTTP client response AFTER a real etcd commit.
        # It is not real packet loss; only application-level reply drop.
        dropped=m71.ConsensusReplayRegistry(m72.DropFirstConfirmedResponse(sec))
        result=dropped.consume(e,expected,trust,1000)
        assert result=='BLOCK_UNAVAILABLE_OR_UNKNOWN',result
        assert reg.reconcile(e)=='CONSUMED_OBSERVED_NO_AUTHORIZATION'
        assert reg.consume(e,expected,trust,1000)=='BLOCK_REPLAY'
        details={'real_etcd_commit_and_injected_lost_reply':True,'reconciliation':'CONSUMED_OBSERVED_NO_AUTHORIZATION',
                 'rbac_outside_prefix_denied':True,'wrong_password_denied':True,'missing_client_cert_denied':True,'replay_rejected':True}
    else:
        for attempt in range(25):
            s=reg.reconcile(e)
            if s=='CONSUMED_OBSERVED_NO_AUTHORIZATION':break
            if s!='BLOCK_UNAVAILABLE_OR_UNKNOWN':raise AssertionError(s)
            time.sleep(1)
        else:raise AssertionError('quorum_not_restored')
        assert reg.consume(e,expected,trust,1000)=='BLOCK_REPLAY'
        details={'consumed_after_quorum_recovery':True,'repeat_blocked':True}
    print('PHASE72_PROBE_RESULT='+json.dumps({'action':action,'status':'PASS',**details},sort_keys=True))

if __name__=='__main__':
    try:main()
    except Exception as exc:
        print('PHASE72_PROBE_FAILURE='+type(exc).__name__+':'+str(exc),file=sys.stderr)
        sys.exit(1)
