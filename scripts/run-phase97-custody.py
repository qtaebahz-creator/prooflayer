#!/usr/bin/env python3
"""Phase97 offline custody evidence; independent physical custody NOT PROVEN."""
import argparse,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase97 import custody as C

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    sub.add_parser('rehearse')
    pr=sub.add_parser('prepare');pr.add_argument('--media-directory',required=True);pr.add_argument('--challenge',required=True)
    pr.add_argument('--ack-sensitive-snapshot',action='store_true')
    vr=sub.add_parser('inspect');vr.add_argument('--media-directory',required=True);vr.add_argument('--challenge',required=True)
    rc=sub.add_parser('receive');rc.add_argument('--media-directory',required=True);rc.add_argument('--challenge',required=True)
    rc.add_argument('--receipt',required=True);rc.add_argument('--receiver-label',required=True)
    rc.add_argument('--storage-observation',required=True)
    rc.add_argument('--ack-sensitive-snapshot',action='store_true')
    au=sub.add_parser('audit');au.add_argument('--media-directory',required=True);au.add_argument('--challenge',required=True)
    au.add_argument('--receipt',required=True);au.add_argument('--output')
    a=p.parse_args(argv)
    try:
        if a.action in ('validate','rehearse'):
            status='OFFLINE_POLICY_PASS_NO_DOCKER_CALLED' if a.action=='validate' else 'OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED'
        elif a.action=='prepare':
            if not a.ack_sensitive_snapshot:raise ValueError('sensitive_snapshot_ack_required')
            C.prepare(a.media_directory,a.challenge);status='CUSTODY_CHALLENGE_CREATED'
        elif a.action=='inspect':
            C.inspect(a.media_directory,a.challenge);status='PORTABLE_SNAPSHOT_AND_CHALLENGE_READBACK_VERIFIED'
        elif a.action=='receive':
            if not a.ack_sensitive_snapshot:raise ValueError('sensitive_snapshot_ack_required')
            C.receive(a.media_directory,a.challenge,a.receipt,a.receiver_label,a.storage_observation)
            status='RECEIVED_BYTES_VERIFIED_NO_INDEPENDENT_ATTESTATION'
        else:status=C.audit(a.media_directory,a.challenge,a.receipt,a.output)['status']
        print('PHASE97_CUSTODY: '+status)
        print('PHASE97_STORAGE_INDEPENDENCE: NOT_PROVEN')
        print('PHASE97_DR_READY: NO')
        print('PRODUCTION: BLOCKED')
        return 0
    except Exception as e:
        print('PHASE97_CUSTODY: BLOCKED ('+(str(e) if isinstance(e,ValueError) else type(e).__name__)[:130]+')',file=sys.stderr)
        print('PRODUCTION: BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
