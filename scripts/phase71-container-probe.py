#!/usr/bin/env python3
"""PHASE71 disposable Docker-only etcd-v3 client. No fencing and no promotion."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path('/work')
spec=importlib.util.spec_from_file_location('phase71_registry',ROOT/'milestones/phase71'/'consensus_registry.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)


def make_evidence():
    private=Ed25519PrivateKey.generate()
    run=os.environ['PHASE71_RUN_ID']
    assert len(run)<80 and run.isascii() and run.replace('-','').isalnum()
    req='phase71-request-'+run
    nonce='phase71-nonce-'+run
    evidence=m.evidence69.make_simulated_evidence(private,request_id=req,nonce=nonce,
        target_id='phase71-simulated-node',leader_epoch=71,now=1000)
    trust={'test-key-1':{'public_key':m.evidence69.public_key_bytes(private),'controller_id':'sim-controller',
        'revoked':False,'not_before':900,'not_after':2000}}
    expected={'request_id':req,'target_id':'phase71-simulated-node','leader_epoch':71}
    return evidence,expected,trust


def main():
    action=os.environ['PHASE71_ACTION']
    if action not in ('before','during','after'):raise ValueError('invalid_action')
    envelope,expected,trust=make_evidence()
    registry=m.ConsensusReplayRegistry(m.Gateway(timeout=2))
    if action=='before':
        # Retry initial cluster boot without ever converting UNKNOWN to SUCCESS.
        for attempt in range(25):
            status=registry.reconcile(envelope)
            if status=='NOT_CONSUMED_OBSERVED':break
            if status!='BLOCK_UNAVAILABLE_OR_UNKNOWN':raise AssertionError(status)
            time.sleep(1)
        else:raise AssertionError('etcd_cluster_not_ready')
        with ThreadPoolExecutor(max_workers=8) as ex:
            statuses=list(ex.map(lambda _:registry.consume(envelope,expected,trust,1000),range(8)))
        assert statuses.count(m.ACCEPTED)==1,statuses
        assert all(x in (m.ACCEPTED,'BLOCK_REPLAY') for x in statuses),statuses
        assert registry.reconcile(envelope)=='CONSUMED_OBSERVED_NO_AUTHORIZATION'
        status='PASS'
        details={'accepted':1,'replay_rejected':7,'reconciled':True}
    elif action=='during':
        # An independent fresh request must be UNAVAILABLE with no majority.
        other=m.evidence69.make_simulated_evidence(Ed25519PrivateKey.generate(),request_id='fresh-'+os.environ['PHASE71_RUN_ID'],
          nonce='fresh-nonce-'+os.environ['PHASE71_RUN_ID'],target_id='phase71-simulated-node',leader_epoch=71,now=1000)
        # Testing store outage, not signature trust: same request signed by expected key instead.
        result=registry.reconcile(other)
        assert result=='BLOCK_UNAVAILABLE_OR_UNKNOWN',result
        result2=registry.consume(envelope,expected,trust,1000)
        assert result2=='BLOCK_UNAVAILABLE_OR_UNKNOWN',result2
        status='PASS';details={'no_quorum_read':'BLOCK_UNAVAILABLE_OR_UNKNOWN','no_quorum_consume':result2}
    else:
        for attempt in range(25):
            result=registry.reconcile(envelope)
            if result=='CONSUMED_OBSERVED_NO_AUTHORIZATION':break
            if result!='BLOCK_UNAVAILABLE_OR_UNKNOWN':raise AssertionError(result)
            time.sleep(1)
        else:raise AssertionError('quorum_not_restored')
        assert registry.consume(envelope,expected,trust,1000)=='BLOCK_REPLAY'
        status='PASS';details={'consumed_after_quorum_recovery':True,'repeat_blocked':True}
    print('PHASE71_PROBE_RESULT='+json.dumps({'action':action,'status':status,**details},sort_keys=True))


if __name__=='__main__':
    try:main()
    except Exception as e:
        print('PHASE71_PROBE_FAILURE='+type(e).__name__+':'+str(e),file=sys.stderr)
        sys.exit(1)
