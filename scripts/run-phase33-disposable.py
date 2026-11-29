#!/usr/bin/env python3
"""Run Phase32's proven isolated integration before Phase33 local Trivy gate.

No production approval. Same tmpfs Postgres, loopback ingress and cleanup
implemented by the existing Phase32 runner. Gate fails closed on scanner errors.
"""
import argparse
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--ack-disposable', action='store_true')
    ap.add_argument('--ack-local-scan', action='store_true')
    a = ap.parse_args()
    if not a.ack_disposable or not a.ack_local_scan:
        ap.error('both --ack-disposable and --ack-local-scan required')
    integration = subprocess.run([sys.executable, str(ROOT / 'scripts/run-phase32-staging-rehearsal.py'),
                                  '--ack-disposable'], cwd=ROOT)
    if integration.returncode:
        print('BLOCKED PHASE33_INTEGRATION_FAILED; no scan approval', flush=True)
        return 2
    print('PASS PHASE33_DISPOSABLE_INTEGRATION', flush=True)
    scan = subprocess.run([sys.executable, str(ROOT / 'scripts/phase33_security_gate.py'),
                           '--ack-local-scan'], cwd=ROOT)
    return 0 if scan.returncode == 0 else 2

if __name__ == '__main__':
    sys.exit(main())
