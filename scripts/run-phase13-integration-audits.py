#!/usr/bin/env python3
"""Offline by default. --live requires separate explicit authorization.

Run from project root with PYTHONPATH=src. Never prints database DSN.
"""
import argparse
import json
import os
from pathlib import Path
from prooflayer.foundation.staging_integrations import evaluate

def main():
    parser = argparse.ArgumentParser(description='ProofLayer Phase 13 read-only audit coordinator')
    parser.add_argument('--live', action='store_true', help='Opt in to real read-only staging database audit')
    args = parser.parse_args()
    result = evaluate(Path(__file__).resolve().parents[1], os.environ, live=args.live)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result['status'] in ('READY_FOR_OPERATOR_REVIEW','PASSED_READ_ONLY_AUDITS') else 2

if __name__ == '__main__':
    raise SystemExit(main())
