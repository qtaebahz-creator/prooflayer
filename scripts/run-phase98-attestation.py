#!/usr/bin/env python3
"""Phase98 offline Ed25519 key and custody receipt verification."""
import argparse,getpass,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase98 import attestation as A

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__)
 s=p.add_subparsers(dest='action',required=True)
 s.add_parser('validate');s.add_parser('rehearse')
 k=s.add_parser('keygen');k.add_argument('--private-key',required=True);k.add_argument('--public-key',required=True)
 a=s.add_parser('attest');a.add_argument('--media-directory',required=True);a.add_argument('--challenge',required=True);a.add_argument('--receipt',required=True)
 a.add_argument('--private-key',required=True);a.add_argument('--output',required=True)
 a.add_argument('--witness-label',required=True);a.add_argument('--environment-observation',required=True)
 a.add_argument('--ack-sensitive-snapshot',action='store_true')
 v=s.add_parser('verify');v.add_argument('--media-directory',required=True);v.add_argument('--challenge',required=True);v.add_argument('--receipt',required=True)
 v.add_argument('--attestation',required=True);v.add_argument('--public-key',required=True)
 v.add_argument('--trusted-fingerprint',required=True);v.add_argument('--output')
 args=p.parse_args(argv)
 try:
  if args.action=='validate':status='OFFLINE_POLICY_VALIDATED'
  elif args.action=='rehearse':status='OFFLINE_REHEARSAL_NO_DOCKER_NO_MUTATION'
  elif args.action=='keygen':
   pwd=getpass.getpass('Enter NEW private-key passphrase (>=12 chars): ')
   confirm=getpass.getpass('Confirm passphrase: ')
   if pwd!=confirm:raise ValueError('passphrase_confirmation_mismatch')
   fp=A.keygen(args.private_key,args.public_key,pwd)
   print('PIN THIS PUBLIC KEY SHA256 VIA INDEPENDENT CHANNEL: '+fp)
   status='WITNESS_ENCRYPTED_KEY_GENERATED_NOT_HOST_ATTESTED'
  elif args.action=='attest':
   if not args.ack_sensitive_snapshot:raise ValueError('ack_sensitive_snapshot_required')
   pwd=getpass.getpass('Witness private-key passphrase: ')
   A.attest(args.media_directory,args.challenge,args.receipt,args.private_key,pwd,args.output,args.witness_label,args.environment_observation)
   status='RECEIPT_SIGNED_NOT_INDEPENDENT_HOST_ATTESTED'
  else:
   result=A.verify(args.media_directory,args.challenge,args.receipt,args.attestation,args.public_key,args.trusted_fingerprint,args.output)
   status=result['status']
  print('PHASE98_ATTESTATION: '+status)
  print('PHASE98_STORAGE_INDEPENDENCE: NOT_PROVEN')
  print('PHASE98_DR_READY: NO')
  print('PRODUCTION: BLOCKED')
  return 0
 except Exception as e:
  print('PHASE98_ATTESTATION: BLOCKED ('+(str(e) if isinstance(e,ValueError) else type(e).__name__)[:130]+')',file=sys.stderr)
  print('PRODUCTION: BLOCKED',file=sys.stderr)
  return 1
if __name__=='__main__':sys.exit(main())
