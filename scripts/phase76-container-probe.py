#!/usr/bin/env python3
"""Phase75 one-shot authenticated disposable Docker fault matrix and process stress."""
import concurrent.futures,json,os,sys,time
from pathlib import Path
sys.path.insert(0,'/work')
from milestones.phase73.recovery import scenario,client
from milestones.phase75.matrix import MatrixTransport,verify_fault
from milestones.phase71.consensus_registry import ConsensusReplayRegistry

CERT=Path('/work/phase74/runtime-certs')
def concurrent_worker(inp):
    run,password=inp
    e,expected,trust=scenario('S'+run)
    transport=client(CERT,password)
    return ConsensusReplayRegistry(transport).consume(e,expected,trust,1000)

def main():
    run=os.environ['PHASE73_RUN_ID'];password=os.environ['PHASE73_WRITER_PASSWORD']
    direct=client(CERT,password)
    stages={}
    timings={}
    reconcile_rpc_ms={}
    class TimedDirect:
        def __init__(self,inner):
            self.inner=inner;self.range_ns=0
        def call(self,path,body):
            t=time.perf_counter_ns()
            try:return self.inner.call(path,body)
            finally:
                if path=='/v3/kv/range':self.range_ns+=time.perf_counter_ns()-t

    for mode in ('pre','post','delay'):
        scenario_id={'pre':'P','post':'Q','delay':'D'}[mode]+run
        e,expected,trust=scenario(scenario_id)
        transport=MatrixTransport(CERT,direct.token,mode,timeout=0.7)
        for attempt in range(20):
            try: transport.status();break
            except Exception:
                if attempt==19:raise
                time.sleep(0.5)
        t0=time.perf_counter_ns()
        observed_direct=TimedDirect(direct)
        stages[mode]=verify_fault(mode,e,expected,trust,transport,observed_direct)
        timings[mode]=round((time.perf_counter_ns()-t0)/1e6,3)
        reconcile_rpc_ms[mode]=round(observed_direct.range_ns/1e6,3)
    t0=time.perf_counter_ns()
    with concurrent.futures.ProcessPoolExecutor(max_workers=8) as pool:
        results=list(pool.map(concurrent_worker,[(run,password)]*8))
    timings['stress']=round((time.perf_counter_ns()-t0)/1e6,3)
    wins=results.count('VERIFIED_AND_CONSUMED_ETCD_LAB_ONLY')
    rejects=results.count('BLOCK_REPLAY')
    if wins!=1 or rejects!=7: raise AssertionError('concurrent_results_not_single_winner:'+str(results))
    e,_,_=scenario('S'+run)
    if ConsensusReplayRegistry(direct).reconcile(e)!='CONSUMED_OBSERVED_NO_AUTHORIZATION':
        raise AssertionError('stress_state_not_committed')
    stages['stress']={'status':'PASS','independent_processes':8,'accepted':wins,'replay_rejected':rejects,
                      'promotion_authorized':False}
    print('PHASE76_TRIAL_RESULT='+json.dumps({'status':'PASS','matrix':stages,'elapsed_ms':timings,'reconcile_rpc_ms':reconcile_rpc_ms},sort_keys=True),flush=True)
if __name__=='__main__':
    try:main()
    except Exception as ex:
        print('PHASE76_TRIAL_FAILURE='+type(ex).__name__+':'+str(ex),file=sys.stderr);sys.exit(1)
