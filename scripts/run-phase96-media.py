#!/usr/bin/env python3
"""Phase96 independent-media operator workflow; physical independence NOT PROVEN."""
import argparse,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase96 import offhost_evidence as M


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    re=sub.add_parser('rehearse');re.add_argument('--ack-disposable',action='store_true')
    st=sub.add_parser('stage');st.add_argument('--source-export',required=True)
    st.add_argument('--media-directory',required=True);st.add_argument('--media-description',required=True)
    st.add_argument('--ack-sensitive-snapshot',action='store_true');st.add_argument('--ack-new-media-directory',action='store_true')
    vm=sub.add_parser('verify-media');vm.add_argument('--media-directory',required=True)
    vm.add_argument('--require-source',action='store_true')
    rt=sub.add_parser('retrieve');rt.add_argument('--media-directory',required=True)
    rt.add_argument('--recovery-workspace',required=True)
    rt.add_argument('--ack-sensitive-snapshot',action='store_true');rt.add_argument('--ack-new-recovery',action='store_true')
    rs=sub.add_parser('restore');rs.add_argument('--recovery-workspace',required=True)
    rs.add_argument('--ack-disposable',action='store_true');rs.add_argument('--ack-isolated-restore',action='store_true')
    vl=sub.add_parser('verify-live');vl.add_argument('--recovery-workspace',required=True)
    vl.add_argument('--ack-disposable',action='store_true');vl.add_argument('--ack-readonly-live',action='store_true')
    rd=sub.add_parser('readiness');rd.add_argument('--media-directory',required=True);rd.add_argument('--recovery-workspace')
    a=p.parse_args(argv)
    try:
        if a.action=='validate':out={'status':'OFFLINE_POLICY_PASS_NO_DOCKER_CALLED',**M.policy()}
        elif a.action=='rehearse':
            if not a.ack_disposable:raise ValueError('disposable_ack_required')
            out=M.rehearse()
            print('PASS PHASE96_NO_DELETION_OR_SOURCE_DOCKER_ACTIONS')
            print('PASS PHASE96_MEDIA_DESCRIPTION_NOT_PHYSICAL_ATTESTATION')
            print('PASS PHASE96_NO_DOCKER_IN_REHEARSAL')
        elif a.action=='stage':
            if not (a.ack_sensitive_snapshot and a.ack_new_media_directory):raise ValueError('sensitive_media_export_acks_required')
            out=M.stage(a.source_export,a.media_directory,a.media_description)
        elif a.action=='verify-media':out=M.verify_media(a.media_directory,a.require_source)
        elif a.action=='retrieve':
            if not (a.ack_sensitive_snapshot and a.ack_new_recovery):raise ValueError('retrieval_acks_required')
            out=M.retrieve(a.media_directory,a.recovery_workspace)
        elif a.action=='restore':
            if not (a.ack_disposable and a.ack_isolated_restore):raise ValueError('isolated_restore_acks_required')
            out=M.restore(a.recovery_workspace)
        elif a.action=='verify-live':
            if not (a.ack_disposable and a.ack_readonly_live):raise ValueError('read_only_live_acks_required')
            out=M.verify_live(a.recovery_workspace)
        else:out=M.readiness(a.media_directory,a.recovery_workspace)
        if a.action in ('validate','rehearse'):
            folder=ROOT/'milestones/phase96'/'local-reports'
            folder.mkdir(exist_ok=True)
            (folder/'phase96-decision.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n',encoding='utf-8')
        print('PHASE96_MEDIA: '+{'stage':'MEDIA_COPY_VERIFIED_IN_THIS_SESSION',
            'verify-media':'MEDIA_SHA256_READBACK_VERIFIED','retrieve':'MEDIA_SNAPSHOT_RETRIEVED_SHA256_VERIFIED',
            'restore':'ISOLATED_RESTORE_STARTED_NOT_YET_VERIFIED',
            'verify-live':'ISOLATED_MEDIA_RESTORE_KEY_VERIFIED_LIVE'}.get(a.action,out.get('status','UNKNOWN')))
        print('PHASE96_STORAGE_INDEPENDENCE: NOT_PROVEN')
        print('PHASE96_DR_READY: NO')
        print('PRODUCTION: BLOCKED')
        return 0
    except Exception as e:
        reason=str(e) if isinstance(e,ValueError) else type(e).__name__
        print('PHASE96_MEDIA: BLOCKED ('+reason[:110]+')',file=sys.stderr)
        print('PRODUCTION: BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
