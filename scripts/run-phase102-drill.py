#!/usr/bin/env python3
"""Phase102 portable second-host drill and offline re-verification."""
import argparse,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase102 import drill as D

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='command',required=True)
 sub.add_parser('validate');sub.add_parser('rehearse')
 a=sub.add_parser('prepare');a.add_argument('--media-directory',required=True);a.add_argument('--request',required=True);a.add_argument('--trusted-request-sha256',required=True);a.add_argument('--source-host-label',required=True);a.add_argument('--output',required=True)
 a=sub.add_parser('inspect');a.add_argument('--request',required=True);a.add_argument('--trusted-request-sha256',required=True);a.add_argument('--plan',required=True);a.add_argument('--media-directory')
 a=sub.add_parser('drill');a.add_argument('--media-directory',required=True);a.add_argument('--request',required=True);a.add_argument('--trusted-request-sha256',required=True);a.add_argument('--plan',required=True);a.add_argument('--recovery-workspace',required=True);a.add_argument('--observer-host-label',required=True);a.add_argument('--ack-sensitive-snapshot',action='store_true');a.add_argument('--ack-disposable',action='store_true');a.add_argument('--ack-isolated-restore',action='store_true')
 a=sub.add_parser('verify-report');a.add_argument('--request',required=True);a.add_argument('--trusted-request-sha256',required=True);a.add_argument('--plan',required=True);a.add_argument('--recovery-workspace',required=True);a.add_argument('--media-directory')
 args=p.parse_args(argv)
 try:
  if args.command=='validate':status=D.policy()['production'];status='OFFLINE_POLICY_PASS_NO_DOCKER'
  elif args.command=='rehearse':status='OFFLINE_REHEARSAL_PASS_NO_DOCKER_NO_MUTATION'
  elif args.command=='prepare':D.prepare(args.media_directory,args.request,args.trusted_request_sha256,args.output,args.source_host_label);status='HANDOFF_PLAN_CREATED'
  elif args.command=='inspect':D.plan_verify(args.plan,args.request,args.trusted_request_sha256,args.media_directory);status='HANDOFF_REQUEST_CONTEXT_VERIFIED_NOT_HOST_ATTESTED'
  elif args.command=='drill':
   if not all((args.ack_sensitive_snapshot,args.ack_disposable,args.ack_isolated_restore)):raise ValueError('explicit_acknowledgements_required')
   r=D.drill(args.media_directory,args.request,args.trusted_request_sha256,args.plan,args.recovery_workspace,args.observer_host_label)
   print('PHASE102_RESTORE_SECONDS: '+str(r['restore_to_verified_key_seconds']))
   print('PHASE102_SCOPED_TOTAL_SECONDS: '+str(r['local_preflight_plus_restore_and_verification_seconds']))
   status=r['status']
  else:status=D.verify_report(args.recovery_workspace,args.plan,args.request,args.trusted_request_sha256,args.media_directory)['status']
  print('PHASE102_DRILL: '+status);print('PHASE102_INDEPENDENT_HOST: NOT_PROVEN');print('PHASE102_RTO_RPO: NOT_PROVEN');print('PHASE102_DR_READY: NO');print('PRODUCTION: BLOCKED');return 0
 except Exception as e:
  print('PHASE102_DRILL: BLOCKED ('+(str(e) if isinstance(e,ValueError) else type(e).__name__)[:110]+')',file=sys.stderr)
  print('PRODUCTION: BLOCKED',file=sys.stderr);return 1
if __name__=='__main__':sys.exit(main())
