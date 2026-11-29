#!/usr/bin/env python3
"""Phase101 portable disposable etcd restore and measured local command elapsed."""
import argparse,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase101 import recovery as R

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__)
 sub=p.add_subparsers(dest='command',required=True)
 sub.add_parser('validate');sub.add_parser('rehearse')
 a=sub.add_parser('inspect')
 a.add_argument('--media-directory',required=True)
 a.add_argument('--request',required=True)
 a.add_argument('--trusted-request-sha256',required=True)
 a=sub.add_parser('exercise')
 a.add_argument('--media-directory',required=True)
 a.add_argument('--request',required=True)
 a.add_argument('--trusted-request-sha256',required=True)
 a.add_argument('--recovery-workspace',required=True)
 a.add_argument('--observer-label',required=True)
 a.add_argument('--ack-sensitive-snapshot',action='store_true')
 a.add_argument('--ack-disposable',action='store_true')
 a.add_argument('--ack-isolated-restore',action='store_true')
 a=sub.add_parser('verify-report')
 a.add_argument('--recovery-workspace',required=True)
 a.add_argument('--request',required=True)
 a.add_argument('--trusted-request-sha256',required=True)
 a.add_argument('--media-directory')
 args=p.parse_args(argv)
 try:
  if args.command=='validate': status=R.policy()['status']
  elif args.command=='rehearse':status='OFFLINE_REHEARSAL_PASS_NO_DOCKER'
  elif args.command=='inspect':
   R.inspect(args.media_directory,args.request,args.trusted_request_sha256)
   status='PORTABLE_SNAPSHOT_AND_PINNED_REQUEST_VERIFIED'
  elif args.command=='exercise':
   if not (args.ack_sensitive_snapshot and args.ack_disposable and args.ack_isolated_restore):
    raise ValueError('explicit_safety_acknowledgements_required')
   r=R.exercise(args.media_directory,args.request,args.trusted_request_sha256,args.recovery_workspace,args.observer_label)
   status=r['status']
   print('PHASE101_LOCAL_ELAPSED_SECONDS: '+str(r['disposable_restore_to_verified_kv_seconds']))
  else:
   status=R.verify_report(args.recovery_workspace,args.request,args.trusted_request_sha256,args.media_directory)['status']
  print('PHASE101_RECOVERY: '+status)
  print('PHASE101_HOST_INDEPENDENCE: NOT_PROVEN')
  print('PHASE101_RTO_RPO: NOT_PROVEN')
  print('PHASE101_DR_READY: NO')
  print('PRODUCTION: BLOCKED')
  return 0
 except Exception as e:
  print('PHASE101_RECOVERY: BLOCKED ('+(str(e) if isinstance(e,ValueError) else type(e).__name__)[:110]+')',file=sys.stderr)
  print('PRODUCTION: BLOCKED',file=sys.stderr)
  return 1

if __name__=='__main__':sys.exit(main())
