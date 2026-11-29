#!/usr/bin/env python3
"""Phase100 — offline external witness request and conservatively gated evidence."""
import argparse,getpass,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase100 import evidence as V

def common(p):
 for arg in ('phase99-report','media-directory','challenge','receipt','attestation','public-key','enrollment','trusted-registry-sha256'):
  p.add_argument('--'+arg,required=True)
 p.add_argument('--phase98-report');p.add_argument('--recovery-workspace')
def extra(p):
 for arg in ('request','observation','observer-public-key','observer-fingerprint'):
  p.add_argument('--'+arg,required=True)

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__)
 sub=p.add_subparsers(dest='cmd',required=True)
 sub.add_parser('validate');sub.add_parser('rehearse')
 a=sub.add_parser('prepare');common(a);a.add_argument('--output',required=True)
 a=sub.add_parser('inspect');a.add_argument('--media-directory',required=True);a.add_argument('--request',required=True)
 a=sub.add_parser('observe');a.add_argument('--media-directory',required=True);a.add_argument('--request',required=True)
 for x in ('private-key','output','observer-label','host-observation','custody-observation'):a.add_argument('--'+x,required=True)
 a.add_argument('--encryption-evidence');a.add_argument('--recovery-evidence')
 a.add_argument('--rto-seconds',type=float);a.add_argument('--rpo-seconds',type=float)
 a.add_argument('--ack-sensitive-snapshot',action='store_true')
 a=sub.add_parser('assess');common(a);extra(a);a.add_argument('--output',required=True)
 a=sub.add_parser('verify-report');common(a);extra(a);a.add_argument('--report',required=True)
 args=p.parse_args(argv)
 try:
  if args.cmd=='validate':status=V.policy()['status']
  elif args.cmd=='rehearse':
   status='OFFLINE_REHEARSAL_PASS_NO_DOCKER_OR_SNAPSHOT_MUTATION'
  elif args.cmd=='prepare':
   V.prepare(args.phase99_report,args.media_directory,args.challenge,args.receipt,args.attestation,
             args.public_key,args.enrollment,args.trusted_registry_sha256,args.output,
             args.phase98_report,args.recovery_workspace)
   status='INDEPENDENT_RECOVERY_EVIDENCE_REQUEST_CREATED'
  elif args.cmd=='inspect':status=V.inspect(args.media_directory,args.request)['status']
  elif args.cmd=='observe':
   if not args.ack_sensitive_snapshot:raise ValueError('ack_sensitive_snapshot_required')
   pw=getpass.getpass('Observer private-key passphrase: ')
   V.observe(args.media_directory,args.request,args.private_key,pw,args.output,args.observer_label,
             args.host_observation,args.custody_observation,args.encryption_evidence,
             args.recovery_evidence,args.rto_seconds,args.rpo_seconds)
   status='OBSERVER_SIGNED_READBACK_NOT_HOST_ATTESTATION'
  else:
   vals=[args.phase99_report,args.media_directory,args.challenge,args.receipt,args.attestation,
         args.public_key,args.enrollment,args.trusted_registry_sha256,args.request,args.observation,
         args.observer_public_key,args.observer_fingerprint]
   if args.cmd=='assess':
    status=V.assess(*vals,output=args.output,phase98_report=args.phase98_report,
                    recovery_workspace=args.recovery_workspace)['status']
   else:
    status=V.verify_report(args.report,*vals,phase98_report=args.phase98_report,
                           recovery_workspace=args.recovery_workspace)['status']
  print('PHASE100_EVIDENCE: '+status)
  print('PHASE100_INDEPENDENT_HOST: NOT_PROVEN')
  print('PHASE100_DR_READY: NO')
  print('PRODUCTION: BLOCKED')
  return 0
 except Exception as ex:
  print('PHASE100_EVIDENCE: BLOCKED ('+(str(ex) if isinstance(ex,ValueError) else type(ex).__name__)[:130]+')',file=sys.stderr)
  print('PRODUCTION: BLOCKED',file=sys.stderr)
  return 1
if __name__=='__main__':sys.exit(main())
