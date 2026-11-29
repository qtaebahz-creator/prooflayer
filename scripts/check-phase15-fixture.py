#!/usr/bin/env python3
"""Check staging template only. Never starts containers."""
import json
from pathlib import Path
from prooflayer.foundation.phase15_fixture_guard import review, FixtureRejected

def main():
    root=Path(__file__).resolve().parents[1]
    try:
        result=review(root/'compose.staging.phase15.yml')
    except (FixtureRejected, OSError, UnicodeError):
        result={'status':'BLOCKED','findings':['fixture unavailable or unsafe']}
    print(json.dumps(result,indent=2))
    return 0 if result['status']=='PASS_STATIC_ONLY' else 2
if __name__=='__main__':
    raise SystemExit(main())
