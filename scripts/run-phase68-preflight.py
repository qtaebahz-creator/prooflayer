#!/usr/bin/env python3
"""Phase68 offline preflight and fencing simulation; no network or fencing execution."""
import argparse
import importlib.util
import json
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
P68=ROOT/'milestones/phase68'
P67=ROOT/'milestones/phase67'
spec=importlib.util.spec_from_file_location('prooflayer_phase68_preflight',P68/'preflight.py')
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action',choices=['validate'])
    ap.add_argument('--inventory',type=Path,default=P67/'inventory-template.json')
    ap.add_argument('--security',type=Path,default=P67/'security-template.json')
    ap.add_argument('--fencing',type=Path,default=P67/'fencing-contract.json')
    ap.add_argument('--output',type=Path,default=P68/'local-reports'/'phase68-decision.json')
    a=ap.parse_args(argv)
    try:
        docs=[json.loads(getattr(a,k).read_text(encoding='utf-8')) for k in ('inventory','security','fencing')]
        report=mod.decision(*docs)
    except (OSError,ValueError,TypeError) as e:
        report={'phase':68,'configuration_policy':'BLOCKED','fencing_simulator':'NOT_RUN','preflight_readiness':'BLOCKED',
                'ha':'NOT_PROVEN','production':'BLOCKED','production_ready':False,'policy_findings':['input_error:'+type(e).__name__]}
    a.output.parent.mkdir(parents=True,exist_ok=True)
    a.output.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('PHASE68_CONFIGURATION_POLICY: '+report['configuration_policy'])
    print('PHASE68_FENCING_SIMULATOR: '+report['fencing_simulator'])
    print('PHASE68_LIVE_PREFLIGHT: BLOCKED')
    print('PHASE68_MULTI_HOST_HA: NOT_PROVEN')
    print('PRODUCTION: BLOCKED')
    print('REPORT: '+str(a.output.resolve()))
    return 0 if report['configuration_policy']=='PASS' and report['fencing_simulator']=='PASS' else 1
if __name__=='__main__':sys.exit(main())
