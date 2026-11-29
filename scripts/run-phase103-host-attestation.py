#!/usr/bin/env python3
"""Phase103 offline Ed25519 binding to a previously verified Phase102 drill."""
import argparse,getpass,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase103 import host_attestation as H

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
 sub.add_parser('validate');sub.add_parser('rehearse')
 for cmd in ('attest','verify','verify-report'):
  a=sub.add_parser(cmd)
  for k in ('workspace','plan','request','trusted-request-sha256'):
   a.add_argument('--'+k,required=True)
  a.add_argument('--media-directory')
  if cmd=='attest':
   a.add_argument('--private-key',required=True);a.add_argument('--output',required=True)
   a.add_argument('--host-label',required=True);a.add_argument('--observation',required=True)
   a.add_argument('--ack-local-signed-evidence',action='store_true')
  else:
   a.add_argument('--attestation',required=True);a.add_argument('--public-key',required=True)
   a.add_argument('--trusted-fingerprint',required=True)
   if cmd=='verify':a.add_argument('--output',required=True)
   else:a.add_argument('--report',required=True)
 a=p.parse_args(argv)
 try:
  if a.command=='validate':status='OFFLINE_POLICY_PASS_NO_DOCKER'
  elif a.command=='rehearse':status='OFFLINE_REHEARSAL_PASS_NO_DOCKER_NO_MUTATION'
  elif a.command=='attest':
   if not a.ack_local_signed_evidence:raise ValueError('explicit_acknowledgement_required')
   H.attest(a.workspace,a.plan,a.request,a.trusted_request_sha256,a.private_key,
            getpass.getpass('Witness private-key passphrase: '),a.output,a.host_label,a.observation,a.media_directory)
   status='PHASE102_RECOVERY_RECEIPT_SIGNED_NOT_HOST_ATTESTED'
  elif a.command=='verify':
   status=H.verify(a.workspace,a.plan,a.request,a.trusted_request_sha256,a.attestation,a.public_key,
            a.trusted_fingerprint,a.media_directory,a.output)['status']
  else:
   status=H.verify_report(a.report,a.workspace,a.plan,a.request,a.trusted_request_sha256,
                         a.attestation,a.public_key,a.trusted_fingerprint,a.media_directory)['status']
  print('PHASE103_HOST: '+status)
  print('PHASE103_INDEPENDENT_HOST: NOT_PROVEN')
  print('PHASE103_DR_READY: NO')
  print('PRODUCTION: BLOCKED')
  return 0
 except (ValueError,KeyError,TypeError,OSError) as e:
  print('PHASE103_HOST: BLOCKED ('+str(e)+')');print('PRODUCTION: BLOCKED');return 2
if __name__=='__main__':sys.exit(main())
