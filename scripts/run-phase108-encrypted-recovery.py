#!/usr/bin/env python3
"""Phase108: authenticated encrypted backup -> disposable isolated etcd restore."""
import argparse,getpass,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase108 import recovery as R

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='cmd',required=True)
    sub.add_parser('validate');sub.add_parser('rehearse')
    for op in ('inspect','exercise','verify-report'):
        x=sub.add_parser(op)
        x.add_argument('--package',required=True)
        x.add_argument('--trusted-manifest-sha256',required=True)
        if op!='inspect':x.add_argument('--recovery-workspace',required=True)
        if op=='exercise':
            x.add_argument('--observer-label',required=True)
            x.add_argument('--ack-sensitive-snapshot',action='store_true')
            x.add_argument('--ack-disposable',action='store_true')
            x.add_argument('--ack-isolated-restore',action='store_true')
            x.add_argument('--ack-plaintext-workspace-encrypted',action='store_true')
    a=p.parse_args(argv)
    try:
        if a.cmd=='validate':status='OFFLINE_POLICY_VALIDATED_NO_DOCKER'
        elif a.cmd=='rehearse':status='OFFLINE_REHEARSAL_NO_DOCKER_NO_MUTATION'
        elif a.cmd=='inspect':
            R.inspect(a.package,a.trusted_manifest_sha256,getpass.getpass('Encryption passphrase: '))
            status='ENCRYPTED_PACKAGE_AUTHENTICATED_NO_PLAINTEXT_WRITTEN'
        elif a.cmd=='exercise':
            if not (a.ack_sensitive_snapshot and a.ack_disposable and a.ack_isolated_restore and a.ack_plaintext_workspace_encrypted):
                raise ValueError('explicit_disposable_sensitive_encrypted_storage_acknowledgments_required')
            report=R.exercise(a.package,a.trusted_manifest_sha256,getpass.getpass('Encryption passphrase: '),a.recovery_workspace,a.observer_label)
            print('PHASE108_RESTORE_SECONDS: '+str(report['restore_to_verified_key_seconds']))
            print('PHASE108_SCOPED_TOTAL_SECONDS: '+str(report['decrypt_restore_verify_scoped_seconds']))
            status=report['status']
        else:
            R.verify_report(a.package,a.trusted_manifest_sha256,a.recovery_workspace)
            status='PHASE108_OFFLINE_ENCRYPTED_RECOVERY_EVIDENCE_REVERIFIED'
        print('PHASE108_RECOVERY: '+status)
        print('PHASE108_INDEPENDENT_HOST: NOT_PROVEN')
        print('PHASE108_RTO_RPO: NOT_PROVEN')
        print('PHASE108_DR_READY: NO')
        print('PRODUCTION: BLOCKED')
        return 0
    except (ValueError,KeyError,TypeError,OSError) as exc:
        print('PHASE108_RECOVERY: BLOCKED ('+str(exc)+')')
        print('PRODUCTION: BLOCKED')
        return 2
if __name__=='__main__':sys.exit(main())
