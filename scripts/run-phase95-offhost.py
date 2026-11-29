#!/usr/bin/env python3
"""Phase95 optional portable snapshot export and third isolated recovery, not production DR."""
import argparse,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase95 import offhost as M
DEFAULT=ROOT/'milestones/phase95'/'local-reports'/'phase95-decision.json'

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    r=sub.add_parser('rehearse');r.add_argument('--ack-disposable',action='store_true')
    ex=sub.add_parser('export')
    for name in ('phase92-workspace','phase93-workspace','phase94-report','destination'):
        ex.add_argument('--'+name,required=True)
    ex.add_argument('--ack-sensitive-snapshot',action='store_true')
    ex.add_argument('--ack-new-destination',action='store_true')
    ve=sub.add_parser('verify-export');ve.add_argument('--destination',required=True)
    rt=sub.add_parser('retrieve');rt.add_argument('--destination',required=True);rt.add_argument('--recovery-workspace',required=True)
    rt.add_argument('--ack-sensitive-snapshot',action='store_true');rt.add_argument('--ack-new-recovery',action='store_true')
    rs=sub.add_parser('restore');rs.add_argument('--recovery-workspace',required=True)
    rs.add_argument('--ack-disposable',action='store_true');rs.add_argument('--ack-isolated-restore',action='store_true')
    vl=sub.add_parser('verify-live');vl.add_argument('--recovery-workspace',required=True)
    vl.add_argument('--ack-disposable',action='store_true');vl.add_argument('--ack-readonly-live',action='store_true')
    rd=sub.add_parser('readiness');rd.add_argument('--destination',required=True);rd.add_argument('--recovery-workspace')
    a=p.parse_args(argv)
    try:
        if a.action=='validate':out={'status':'OFFLINE_POLICY_PASS_NO_DOCKER_CALLED',**M.policy()}
        elif a.action=='rehearse':
            if not a.ack_disposable:raise ValueError('disposable_ack_required')
            out=M.rehearse()
            print('PASS PHASE95_NO_SOURCE_MUTATION')
            print('PASS PHASE95_LOCAL_COPY_NOT_OFFHOST_PROOF')
            print('PASS PHASE95_NO_DOCKER_IN_REHEARSAL')
        elif a.action=='export':
            if not (a.ack_sensitive_snapshot and a.ack_new_destination):raise ValueError('explicit_sensitive_export_acks_required')
            out=M.export(a.phase92_workspace,a.phase93_workspace,a.phase94_report,a.destination)
        elif a.action=='verify-export':out=M.verify_export(a.destination)
        elif a.action=='retrieve':
            if not (a.ack_sensitive_snapshot and a.ack_new_recovery):raise ValueError('explicit_retrieval_acks_required')
            out=M.retrieve(a.destination,a.recovery_workspace)
        elif a.action=='restore':
            if not (a.ack_disposable and a.ack_isolated_restore):raise ValueError('isolated_restore_acks_required')
            out=M.restore(a.recovery_workspace)
        elif a.action=='verify-live':
            if not (a.ack_disposable and a.ack_readonly_live):raise ValueError('read_only_live_acks_required')
            out=M.verify_live(a.recovery_workspace)
        else:out=M.readiness(a.destination,a.recovery_workspace)
        if a.action in ('validate','rehearse'):
            DEFAULT.parent.mkdir(parents=True,exist_ok=True)
            DEFAULT.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n',encoding='utf-8')
        status={'export':'EXPORTED_COPY_VERIFIED_PATH_ONLY','verify-export':'EXPORT_READBACK_SHA256_VERIFIED',
                'retrieve':'RETRIEVED_COPY_VERIFIED','restore':'ISOLATED_RESTORE_STARTED_NOT_YET_VERIFIED',
                'verify-live':'RETRIEVED_SNAPSHOT_RESTORED_KEY_VERIFIED_LIVE'}.get(a.action) or out['status']
        print('PHASE95_OFFHOST: '+status)
        print('PHASE95_STORAGE_INDEPENDENCE: NOT_PROVEN')
        print('PHASE95_DR_READY: NO')
        print('PRODUCTION: BLOCKED')
        return 0
    except Exception as e:
        # No raw Docker stderr, snapshot values or sensitive paths.
        reason=str(e) if isinstance(e,ValueError) else type(e).__name__
        print('PHASE95_OFFHOST: BLOCKED ('+reason[:110]+')',file=sys.stderr)
        print('PRODUCTION: BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
