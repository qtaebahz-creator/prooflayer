#!/usr/bin/env python3
"""Phase91: operator-invoked, read-only retained KV evidence and local SHA256 sealing."""
import argparse,json,pathlib,sys,tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase91 import evidence as E
DEFAULT=ROOT/'milestones/phase91/local-reports/phase91-decision.json'

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    r=sub.add_parser('rehearse');r.add_argument('--ack-disposable',action='store_true')
    for action in ('capture','recheck','verify-offline'):
        s=sub.add_parser(action)
        if action!='verify-offline':
            s.add_argument('--lab-dir',required=True)
            s.add_argument('--phase90-report',required=True)
            s.add_argument('--output',required=True)
            s.add_argument('--ack-disposable',action='store_true')
            s.add_argument('--ack-readonly-live',action='store_true')
        if action in ('recheck','verify-offline'):s.add_argument('--baseline',required=True)
        if action=='verify-offline':s.add_argument('--followup')
    args=parser.parse_args(argv)
    try:
        if args.action=='validate':
            result=dict(status='OFFLINE_POLICY_PASS_RUNTIME_NOT_EXECUTED',**E.policy())
        elif args.action=='rehearse':
            if not args.ack_disposable:raise ValueError('disposable_ack_required')
            # Truly local, no mocked live attestations counted as evidence.
            with tempfile.TemporaryDirectory() as d:
                a=pathlib.Path(d)/'a.json';b=pathlib.Path(d)/'b.json'
                snap={'cluster_id':1,'members':{n:{'member_id':i+1,'linearizable_read':True} for i,n in enumerate(E.NODES)},'kv_verified_nodes':list(E.NODES),'kv_key':'/prooflayer/disposable/phase90/fixture','kv_value_sha256':'0'*64,'source_phase90_report_content_digest':'a'*64}
                one={'schema':E.DOMAIN,'kind':'baseline','capture_id':'fixture-1','captured_utc':'2026-01-01T00:00:00+00:00','snapshot':snap,**E.policy()}
                one['seal_sha256']=E.sha(one)
                two={'schema':E.DOMAIN,'kind':'followup','capture_id':'fixture-2','captured_utc':'2026-01-02T00:00:00+00:00','snapshot':snap,'previous_seal_sha256':one['seal_sha256'],'baseline_capture_id':one['capture_id'],**E.policy()}
                two['seal_sha256']=E.sha(two)
                a.write_text(json.dumps(one),encoding='utf-8');b.write_text(json.dumps(two),encoding='utf-8')
                E.offline_verify(a,b)
                two['snapshot']['kv_value_sha256']='1'*64
                b.write_text(json.dumps(two),encoding='utf-8')
                try:E.offline_verify(a,b)
                except ValueError:pass
                else:raise AssertionError('tamper_gate_did_not_reject')
            print('PASS PHASE91_LOCAL_SHA256_EVIDENCE_CHAIN')
            print('PASS PHASE91_TAMPER_REJECTION')
            print('PASS PHASE91_NO_DOCKER_ACTION_IN_REHEARSE')
            result=dict(status='OFFLINE_REHEARSAL_PASS_NO_DOCKER_CALLED',**E.policy())
        elif args.action=='verify-offline':result=E.offline_verify(args.baseline,args.followup)
        else:
            if not (args.ack_disposable and args.ack_readonly_live):raise ValueError('two_operator_acknowledgements_required')
            if args.action=='capture':
                doc=E.record_first(args.lab_dir,args.phase90_report,args.output)
                result={'status':'LIVE_BASELINE_EVIDENCE_CAPTURED','seal_sha256':doc['seal_sha256'],**E.policy()}
            else:
                doc=E.record_followup(args.lab_dir,args.phase90_report,args.baseline,args.output)
                result={'status':'LIVE_FOLLOWUP_EVIDENCE_CAPTURED','seal_sha256':doc['seal_sha256'],**E.policy()}
        if args.action in ('validate','rehearse'):
            DEFAULT.parent.mkdir(parents=True,exist_ok=True)
            DEFAULT.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n',encoding='utf-8')
        print('PHASE91_EVIDENCE: '+result['status'])
        print('PHASE91_HA: NOT_PROVEN')
        print('PRODUCTION: BLOCKED')
        print('REPORT: '+str(args.output if args.action in ('capture','recheck') else DEFAULT if args.action in ('validate','rehearse') else args.baseline))
        return 0
    except Exception as e:
        kind=str(e)[:100] if isinstance(e,ValueError) else type(e).__name__
        print('PHASE91_EVIDENCE: BLOCKED ('+kind+')',file=sys.stderr)
        print('PRODUCTION: BLOCKED',file=sys.stderr)
        return 1
if __name__=='__main__':sys.exit(main())
