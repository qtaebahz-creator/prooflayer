#!/usr/bin/env python3
"""Static-only billing schema contract preflight; never connects to PostgreSQL."""
from __future__ import annotations
from pathlib import Path
import json, sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
from prooflayer.foundation.staging_schema_contract import review, ContractMismatch
try:
    result=review(ROOT)
except (ContractMismatch, OSError, UnicodeError):
    result={'phase':14,'status':'FAIL_STATIC','findings':['SQL input unavailable or invalid']}
print(json.dumps(result,indent=2,sort_keys=True))
sys.exit(0 if result['status']=='PASS_STATIC_ONLY' else 2)
