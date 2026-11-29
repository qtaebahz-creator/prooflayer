#!/usr/bin/env python3
"""Rerun isolated Phase33 Docker+fresh Trivy first, then Phase34 offline evidence gate."""
import argparse
from pathlib import Path
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1]
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--ack-disposable',action='store_true')
    ap.add_argument('--ack-local-scan',action='store_true')
    a=ap.parse_args()
    if not (a.ack_disposable and a.ack_local_scan):
        ap.error('--ack-disposable and --ack-local-scan both required')
    p=subprocess.run([sys.executable,str(ROOT/'scripts/run-phase33-disposable.py'),
                      '--ack-disposable','--ack-local-scan'],cwd=ROOT)
    if p.returncode: print('BLOCKED PHASE34_PARENT_REHEARSAL',flush=True);return 2
    q=subprocess.run([sys.executable,str(ROOT/'scripts/phase34_evidence_gate.py'),
                      '--ack-offline-evidence'],cwd=ROOT)
    return 0 if q.returncode==0 else 2
if __name__=='__main__':sys.exit(main())
