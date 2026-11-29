#!/usr/bin/env python3
"""Test helper: one independent PROCESS consuming the same signed simulation evidence."""
import importlib.util
import json
import sys
from pathlib import Path
root=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('p70_worker',root/'milestones/phase70'/'key_lifecycle.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
if __name__=='__main__':
    if len(sys.argv)!=4:sys.exit(2)
    evidence=json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))
    payload=evidence['payload']
    exp={k:payload[k] for k in ('request_id','target_id','leader_epoch')}
    print(m.LocalSimulationLedger(sys.argv[1]).verify_and_consume(evidence,exp,int(sys.argv[3])))
