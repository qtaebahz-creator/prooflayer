#!/usr/bin/env python3
"""Phase74 disposable transport interruption client. No production authority."""
import json,os,sys,time
from pathlib import Path
sys.path.insert(0,'/work')
from milestones.phase73.recovery import scenario,client
from milestones.phase74.transport import FaultProxyTransport,verify_transport_fault

def main():
    run=os.environ['PHASE73_RUN_ID']
    certs=Path('/work/phase74/runtime-certs')
    direct=client(certs,os.environ['PHASE73_WRITER_PASSWORD'])
    # A unique scenario; Phase73 uses the original run, so there are no key collisions.
    e,expected,trust=scenario('T'+run)
    proxy=FaultProxyTransport(certs,direct.token)
    for attempt in range(15):
        try:
            proxy.fault_status();break
        except Exception:
            if attempt==14:raise
            time.sleep(1)
    result=verify_transport_fault(e,expected,trust,1000,proxy,direct)
    print('PHASE74_PROBE_RESULT='+json.dumps({'status':'PASS','action':'transport',**result},sort_keys=True))
if __name__=='__main__':
    try:main()
    except Exception as exc:
        print('PHASE74_PROBE_FAILURE='+type(exc).__name__+':'+str(exc),file=sys.stderr)
        sys.exit(1)
