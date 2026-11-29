#!/usr/bin/env python3
"""Phase104 independent-host recovery evidence challenge and signing (offline)."""
import argparse,getpass,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase104 import external_recovery as E

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);subs=p.add_subparsers(dest='command',required=True)
 subs.add_parser('validate');subs.add_parser('rehearse')
 for cmd in ('prepare','inspect','sign','verify','verify-report'):
  q=subs.add_parser(cmd)
  for key in ('plan','request','trusted-request-sha256'):
   q.add_argument('--'+key,required=True)
  if cmd=='prepare':
   for key in ('original-workspace','original-attestation','original-public-key','original-fingerprint','original-report','output'):
    q.add_argument('--'+key,required=True)
   q.add_argument('--media-directory')
  else:
   q.add_argument('--challenge',required=True)
   q.add_argument('--trusted-challenge-sha256',required=True)
   if cmd!='inspect':
    q.add_argument('--workspace',required=True);q.add_argument('--media-directory')
   if cmd=='sign':
    for key in ('private-key','observer-label','observation','output'):q.add_argument('--'+key,required=True)
    q.add_argument('--ack-sensitive-recovery-evidence',action='store_true')
   if cmd in ('verify','verify-report'):
    for key in ('attestation','public-key','trusted-fingerprint'):q.add_argument('--'+key,required=True)
    q.add_argument('--output' if cmd=='verify' else '--report',required=True)
 a=p.parse_args(argv)
 try:
  if a.command=='validate':status='OFFLINE_POLICY_VALIDATED_NO_DOCKER'
  elif a.command=='rehearse':status='OFFLINE_REHEARSAL_NO_DOCKER_NO_MUTATION'
  elif a.command=='prepare':
   E.prepare(a.original_workspace,a.plan,a.request,a.trusted_request_sha256,
             a.original_attestation,a.original_public_key,a.original_fingerprint,a.original_report,a.output,a.media_directory)
   status='SECOND_RECOVERY_CHALLENGE_CREATED'
  elif a.command=='inspect':E._pin(a.challenge,a.trusted_challenge_sha256);E.inspect(a.challenge,a.request,a.trusted_request_sha256,a.plan);status='CHALLENGE_CONTEXT_VERIFIED'
  elif a.command=='sign':
   E._pin(a.challenge,a.trusted_challenge_sha256)
   if not a.ack_sensitive_recovery_evidence:raise ValueError('explicit_recovery_ack_required')
   E.sign(a.challenge,a.plan,a.request,a.trusted_request_sha256,a.workspace,a.private_key,
          getpass.getpass('SECOND host witness private-key passphrase: '),a.output,a.observer_label,a.observation,a.media_directory)
   status='SECOND_RECOVERY_RECEIPT_SIGNED_NOT_HOST_ATTESTED'
  elif a.command=='verify':
   E._pin(a.challenge,a.trusted_challenge_sha256)
   status=E.verify(a.challenge,a.plan,a.request,a.trusted_request_sha256,a.workspace,a.attestation,
                   a.public_key,a.trusted_fingerprint,a.media_directory,a.output)['status']
  else:
   E._pin(a.challenge,a.trusted_challenge_sha256)
   status=E.verify_report(a.report,a.challenge,a.plan,a.request,a.trusted_request_sha256,a.workspace,
                         a.attestation,a.public_key,a.trusted_fingerprint,a.media_directory)['status']
  print('PHASE104_EXTERNAL_RECOVERY: '+status)
  print('PHASE104_INDEPENDENT_HOST: NOT_PROVEN')
  print('PHASE104_DR_READY: NO')
  print('PRODUCTION: BLOCKED')
  return 0
 except (ValueError,KeyError,TypeError,OSError) as e:
  print('PHASE104_EXTERNAL_RECOVERY: BLOCKED ('+str(e)+')');print('PRODUCTION: BLOCKED');return 2
if __name__=='__main__':sys.exit(main())
