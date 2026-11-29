#!/usr/bin/env python3
"""Optional disposable Postgres boundary audit; does not print DSNs/credentials."""
import json
import os
import sys
from prooflayer.foundation.staging_boundary import run

def main():
    try:
        outcome = run(os.environ.get('PROOFLAYER_STAGING_DATABASE_URL', ''),
                      os.environ.get('PROOFLAYER_DISPOSABLE_STAGING', ''),
                      os.environ.get('PROOFLAYER_TEST_TENANT_A', ''),
                      os.environ.get('PROOFLAYER_TEST_TENANT_B', ''))
    except Exception as exc:
        print('REFUSED/UNAVAILABLE: ' + type(exc).__name__, file=sys.stderr)
        return 2
    print(json.dumps(outcome, sort_keys=True, indent=2))
    return 0 if outcome['status'] == 'PASS' else 1

if __name__ == '__main__':
    raise SystemExit(main())
