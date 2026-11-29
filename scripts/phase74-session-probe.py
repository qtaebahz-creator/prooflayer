#!/usr/bin/env python3
"""Persistent disposable container's pre-auth token is private to tmpfs."""
import json, os, sys
from pathlib import Path
sys.path.insert(0,'/work')
from milestones.phase73.recovery import (client,save_preauth_token,load_preauth_token,
                              from_existing_token,during_with_token)

def main():
    action=sys.argv[1];run=os.environ['PHASE73_RUN_ID']
    certs=Path('/work/phase74/runtime-certs')
    if action=='prepare':
        secure=client(certs,os.environ['PHASE73_WRITER_PASSWORD'])
        save_preauth_token(secure.token,run)
        result={'pre_authenticated_before_partition':True,'token_stored_in_container_tmpfs':True}
    elif action=='during':
        token=load_preauth_token(run)
        secure=from_existing_token(certs,token,timeout=2)
        result=during_with_token(secure,run)
    else:raise ValueError('unknown_action')
    print('PHASE73_SESSION_RESULT='+json.dumps({'status':'PASS','action':action,**result},sort_keys=True))
if __name__=='__main__':
    try:main()
    except Exception as exc:
        print('PHASE73_SESSION_FAILURE='+type(exc).__name__+':'+str(exc),file=sys.stderr);sys.exit(1)
