#!/usr/bin/env python3
"""Explicit opt-in, read-only audit; prints no credential strings or table rows."""
import json
import os
import sys

from prooflayer.foundation.staging_audit import run, StagingRefused


def main():
    try:
        result = run(os.environ.get('PROOFLAYER_STAGING_DATABASE_URL', ''),
                     os.environ.get('PROOFLAYER_DISPOSABLE_STAGING', ''),
                     os.environ.get('PROOFLAYER_TEST_TENANT_A', ''),
                     os.environ.get('PROOFLAYER_TEST_TENANT_B', ''))
    except (StagingRefused, Exception) as exc:
        # Never print exception message from database driver: it could contain DSN.
        print('REFUSED/UNAVAILABLE: ' + type(exc).__name__, file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
