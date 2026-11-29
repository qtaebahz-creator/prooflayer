#!/usr/bin/env python3
"""Phase 70 offline only: no live fencing, network, TLS or promotion."""
import argparse
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('prooflayer_phase70_lifecycle', ROOT/'milestones/phase70'/'key_lifecycle.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['validate'])
    p.add_argument('--output',type=Path,default=ROOT/'milestones/phase70'/'local-reports'/'phase70-decision.json')
    opts=p.parse_args(argv)
    try:
        with tempfile.TemporaryDirectory(prefix='prooflayer-p70-offline-') as folder:
            report=module.decision(folder)
    except Exception as e:
        report={'phase':70,'key_lifecycle':'BLOCKED','shared_local_replay_gate':'BLOCKED',
                'ha':'NOT_PROVEN','production':'BLOCKED','production_ready':False,
                'error_type':type(e).__name__}
    opts.output.parent.mkdir(parents=True,exist_ok=True)
    opts.output.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('PHASE70_KEY_LIFECYCLE: '+report['key_lifecycle'])
    print('PHASE70_SHARED_LOCAL_REPLAY_GATE: '+report['shared_local_replay_gate'])
    print('PHASE70_DISTRIBUTED_CONSENSUS: NOT_EXECUTED')
    print('PHASE70_LIVE_FENCING: NOT_EXECUTED')
    print('PHASE70_MULTI_HOST_HA: NOT_PROVEN')
    print('PRODUCTION: BLOCKED')
    print('REPORT: '+str(opts.output.resolve()))
    return 0 if (report['key_lifecycle']=='PASS' and report['shared_local_replay_gate']=='PASS') else 1

if __name__=='__main__':sys.exit(main())
