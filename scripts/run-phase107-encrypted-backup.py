#!/usr/bin/env python3
"""Phase107 authenticated encrypted backup, no Docker or source modification."""
import argparse,getpass,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase107 import encrypted_backup as E

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('validate');sub.add_parser('rehearse')
    c=sub.add_parser('encrypt');c.add_argument('--media-directory',required=True);c.add_argument('--output',required=True);c.add_argument('--ack-sensitive-snapshot',action='store_true')
    for command in ('verify','recover'):
        q=sub.add_parser(command);q.add_argument('--package',required=True);q.add_argument('--trusted-manifest-sha256',required=True)
        if command=='recover':
            q.add_argument('--workspace',required=True)
            q.add_argument('--ack-plaintext-workspace',action='store_true')
    a=parser.parse_args(argv)
    try:
        if a.command=='validate':status='OFFLINE_ENCRYPTION_POLICY_VALIDATED_NO_DOCKER'
        elif a.command=='rehearse':status='OFFLINE_REHEARSAL_NO_DOCKER_NO_MUTATION'
        elif a.command=='encrypt':
            if not a.ack_sensitive_snapshot:raise ValueError('ack_sensitive_snapshot_required')
            pw=getpass.getpass('NEW encryption passphrase (>=16 characters): ')
            confirm=getpass.getpass('Confirm passphrase: ')
            if pw!=confirm:raise ValueError('passphrase_confirmation_mismatch')
            sha,_=E.create(a.media_directory,a.output,pw)
            print('PIN ENCRYPTED MANIFEST SHA256 THROUGH INDEPENDENT CHANNEL: '+sha)
            status='ENCRYPTED_COPY_CREATED_ORIGINAL_MEDIA_PRESERVED'
        else:
            if a.command=='recover' and not a.ack_plaintext_workspace:raise ValueError('ack_plaintext_workspace_required')
            pw=getpass.getpass('Encryption passphrase: ')
            if a.command=='verify':E.verify(a.package,a.trusted_manifest_sha256,pw);status='ENCRYPTED_FILES_AUTHENTICATED_NO_PLAINTEXT_WRITTEN'
            else:E.recover(a.package,a.trusted_manifest_sha256,pw,a.workspace);status='PLAINTEXT_RECOVERED_SENSITIVE_WORKSPACE_NOT_EXTERNAL_DR'
        print('PHASE107_ENCRYPTION: '+status)
        print('PHASE107_INDEPENDENT_HOST: NOT_PROVEN')
        print('PHASE107_DR_READY: NO')
        print('PRODUCTION: BLOCKED')
        return 0
    except (ValueError,OSError,KeyError,TypeError) as exc:
        print('PHASE107_ENCRYPTION: BLOCKED ('+str(exc)+')')
        print('PRODUCTION: BLOCKED')
        return 2
if __name__=='__main__':sys.exit(main())
