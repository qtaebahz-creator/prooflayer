#!/usr/bin/env python3
"""Disposable phase73 one-shot process/restart probe. No fencing or promotion."""
import json, os, sys, time
from pathlib import Path
sys.path.insert(0,'/work')
from milestones.phase71.consensus_registry import ConsensusReplayRegistry
from milestones.phase72.security import DropFirstConfirmedResponse, SecureUnavailable
from milestones.phase73.recovery import scenario, client

def main():
    action=os.environ['PHASE73_ACTION'];run=os.environ['PHASE73_RUN_ID']
    if action not in ('before','after'):raise ValueError('unsupported_action')
    certs=Path('/work/phase74/runtime-certs');password=os.environ['PHASE73_WRITER_PASSWORD']
    transport=client(certs,password);reg=ConsensusReplayRegistry(transport)
    e,expected,trust=scenario(run)
    if action=='before':
        for _ in range(30):
            status=reg.reconcile(e)
            if status=='NOT_CONSUMED_OBSERVED':break
            if status!='BLOCK_UNAVAILABLE_OR_UNKNOWN':raise AssertionError(status)
            time.sleep(1)
        else:raise AssertionError('quorum_not_ready')
        dropped=ConsensusReplayRegistry(DropFirstConfirmedResponse(transport))
        if dropped.consume(e,expected,trust,1000)!='BLOCK_UNAVAILABLE_OR_UNKNOWN':
            raise AssertionError('drop_must_block')
        if reg.reconcile(e)!='CONSUMED_OBSERVED_NO_AUTHORIZATION':
            raise AssertionError('reconciliation_failed')
        result={'commit_real_etcd':True,'application_response_injection':True,
                'reconciliation':'CONSUMED_OBSERVED_NO_AUTHORIZATION','promotion_authorized':False}
    else:
        for _ in range(30):
            status=reg.reconcile(e)
            if status=='CONSUMED_OBSERVED_NO_AUTHORIZATION':break
            if status!='BLOCK_UNAVAILABLE_OR_UNKNOWN':raise AssertionError(status)
            time.sleep(1)
        else:raise AssertionError('no_quorum_recovery')
        if reg.consume(e,expected,trust,1000)!='BLOCK_REPLAY':
            raise AssertionError('replay_after_restart_not_blocked')
        # RBAC still applies after the failed quorum & independent process.
        from milestones.phase71.consensus_registry import b64
        try:
            transport.call('/v3/kv/txn',{'compare':[],
             'success':[{'request_put':{'key':b64('/unrelated/outside-prefix'), 'value':b64('no')}}],
             'failure':[]})
            raise AssertionError('out_of_scope_write_accepted')
        except SecureUnavailable:pass
        result={'separate_client_process':True,'replay_rejected_after_restart':True,
                'rbac_outside_prefix_denied':True,'promotion_authorized':False}
    print('PHASE73_PROBE_RESULT='+json.dumps({'status':'PASS','action':action,**result},sort_keys=True))
if __name__=='__main__':
    try:main()
    except Exception as exc:
        print('PHASE73_PROBE_FAILURE='+type(exc).__name__+':'+str(exc),file=sys.stderr);sys.exit(1)
