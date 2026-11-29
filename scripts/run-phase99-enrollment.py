#!/usr/bin/env python3
"""Phase99 offline witness key enrollment and recovery evidence gating."""
import argparse,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase99 import enrollment as E

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__)
 s=p.add_subparsers(dest='action',required=True)
 s.add_parser('validate');s.add_parser('rehearse')
 a=s.add_parser('enroll');a.add_argument('--public-key',required=True);a.add_argument('--output',required=True)
 a.add_argument('--witness-id',required=True);a.add_argument('--verification-note',required=True)
 a.add_argument('--ack-local-pin',action='store_true')
 v=s.add_parser('verify-enrollment');v.add_argument('--enrollment',required=True);v.add_argument('--public-key',required=True)
 v.add_argument('--trusted-registry-sha256',required=True)
 for act in ('assess','verify-report'):
  t=s.add_parser(act)
  for arg in ('media-directory','challenge','receipt','attestation','public-key','enrollment','trusted-registry-sha256'):
   t.add_argument('--'+arg,required=True)
  t.add_argument('--phase98-report');t.add_argument('--recovery-workspace')
  if act=='assess':t.add_argument('--output',required=True)
  else:t.add_argument('--report',required=True)
 args=p.parse_args(argv)
 try:
  if args.action in ('validate','rehearse'):
   status=E.policy()['status'] if args.action=='validate' else 'OFFLINE_REHEARSAL_PASS_NO_DOCKER_NO_MUTATION'
  elif args.action=='enroll':
   h,_=E.enroll(args.public_key,args.output,args.witness_id,args.verification_note,args.ack_local_pin)
   print('PIN REGISTRY SHA256 THROUGH INDEPENDENT CONTROLLED CHANNEL: '+h)
   status='WITNESS_KEY_REGISTERED_OPERATOR_DECLARATION_ONLY'
  elif args.action=='verify-enrollment':
   status=E.verify_enrollment(args.enrollment,args.public_key,args.trusted_registry_sha256)['status']
  else:
   inputs=[args.media_directory,args.challenge,args.receipt,args.attestation,args.public_key,
           args.enrollment,args.trusted_registry_sha256,args.phase98_report,args.recovery_workspace]
   if args.action=='assess':status=E.assess(*inputs,output=args.output)['status']
   else:status=E.verify_report(args.report,*inputs)['status']
  print('PHASE99_ENROLLMENT: '+status)
  print('PHASE99_INDEPENDENT_HOST: NOT_PROVEN')
  print('PHASE99_DR_READY: NO')
  print('PRODUCTION: BLOCKED')
  return 0
 except Exception as ex:
  print('PHASE99_ENROLLMENT: BLOCKED ('+(str(ex) if isinstance(ex,ValueError) else type(ex).__name__)[:120]+')',file=sys.stderr)
  print('PRODUCTION: BLOCKED',file=sys.stderr)
  return 1
if __name__=='__main__':sys.exit(main())
