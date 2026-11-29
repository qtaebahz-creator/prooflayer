#!/usr/bin/env python3
"""Offline safe preflight. No DB calls, no secrets in output."""
import json
import os
from pathlib import Path
from prooflayer.foundation.staging_readiness import assess

def main():
    root = Path(__file__).resolve().parents[1]
    result = assess(root, os.environ)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result['status'] == 'READY_FOR_MANUAL_AUDIT' else 2

if __name__ == '__main__':
    raise SystemExit(main())
