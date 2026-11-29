#!/usr/bin/env python3
"""Phase 82: offline deployment blueprints; no cluster orchestration or fault injection."""
from __future__ import annotations
import argparse,copy,json,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from milestones.phase82 import planning as p
from milestones.phase81.evidence import STAGES
from scripts.run_phase82_helpers import make_synthetic_evidence
REPORT=ROOT/'milestones/phase82/local-reports/phase82-decision.json'
TOPOLOGY=ROOT/'milestones/phase80/topology.example.json'
SYNTH_IMAGE='example.invalid/etcd@sha256:'+'1'*64

def decision():
    return dict(phase=82,scope='offline_disposable_three_host_blueprint_and_controlled_fault_runbook',
       status='BLOCKED',errors=[],offline_policy='NOT_CHECKED',
       blueprint_integrity='NOT_EXECUTED',synthetic_evidence='NOT_EXECUTED',
       real_hosts_provisioned=False,independent_hosts_proven=False,
       real_cross_host_mtls_executed=False,etcd_three_host_quorum_executed=False,
       real_failure_injection_executed=False,operator_disruption_approval=False,
       real_fencing_executed=False,promotion_authorized=False,
       ha='NOT_PROVEN',rto='NOT_PROVEN',rpo='NOT_PROVEN',production='BLOCKED',production_ready=False)

def report(r):
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    REPORT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')
    print('PHASE82_DEPLOYMENT_LAB: '+r['status'])
    print('PHASE82_HA: NOT_PROVEN')
    print('PRODUCTION: BLOCKED')
    print('REPORT: '+str(REPORT))

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='action',required=True)
    sub.add_parser('validate')
    sub.add_parser('rehearse').add_argument('--ack-disposable',action='store_true')
    plan=sub.add_parser('plan')
    plan.add_argument('--topology',required=True)
    plan.add_argument('--image',required=True,help='Image reference pinned to sha256 digest')
    plan.add_argument('--deployment-id',required=True)
    plan.add_argument('--output-dir',required=True)
    plan.add_argument('--ack-lab-only',action='store_true')
    check=sub.add_parser('verify-plan');check.add_argument('--plan-dir',required=True)
    args=parser.parse_args(argv);r=decision()
    try:
        topo=json.loads((Path(args.topology) if args.action=='plan' else TOPOLOGY).read_text(encoding='utf-8'))
        p.preflight(topo,SYNTH_IMAGE,'phase82-disposable')
        if not (ROOT/'milestones/phase81/evidence.py').is_file():raise ValueError('phase81_required')
        r['offline_policy']='PASS'
        r['topology']={'members':3,'majority':2,'topology_preflight':'PASS','independent_fault_domains_attested':False}
        if args.action=='validate':r['status']='OFFLINE_PASS_RUNTIME_NOT_EXECUTED'
        elif args.action=='rehearse':
            if not args.ack_disposable:raise ValueError('ack_disposable_required')
            with tempfile.TemporaryDirectory(prefix='prooflayer-phase82-') as folder:
                p.build_plan(Path(folder)/'blueprints',topo,SYNTH_IMAGE,'phase82-disposable')
                r['blueprint_rehearsal']=p.verify_plan(Path(folder)/'blueprints')
                # Synthetic signed stage receipts from Phase 81, explicitly not live traffic.
                r['synthetic_stage_rehearsal']=make_synthetic_evidence(topo)
                # Reject changed port in blueprints after manifest generation.
                name=Path(folder)/'blueprints'/'etcd-a.compose.json'
                name.write_bytes(name.read_bytes().replace(b'2379',b'9999',1))
                try:p.verify_plan(Path(folder)/'blueprints')
                except ValueError:r['tamper_rejected']=True
                else:raise ValueError('tampered_plan_was_accepted')
            r['blueprint_integrity']='PASS_OFFLINE';r['synthetic_evidence']='PASS_FIXTURE_ONLY'
            r['status']='PASS'
            print('PASS PHASE82_THREE_HOST_BLUEPRINT_PREFLIGHT')
            print('PASS PHASE82_BLUEPRINT_INTEGRITY_AND_TAMPER_REJECTION')
            print('PASS PHASE82_SYNTHETIC_SIGNED_QUORUM_STAGES')
        elif args.action=='plan':
            if not args.ack_lab_only:raise ValueError('explicit_lab_only_ack_required')
            manifest=p.build_plan(args.output_dir,topo,args.image,args.deployment_id)
            r['plan_directory']=str(Path(args.output_dir).resolve())
            r['blueprint_rehearsal']=p.verify_plan(args.output_dir)
            r['blueprint_integrity']='PASS_OFFLINE'
            r['image_digest_pinned']=True
            r['status']='PASS'
            print('PASS PHASE82_PLAN_CREATED_NOT_DEPLOYED')
        elif args.action=='verify-plan':
            r['blueprint_rehearsal']=p.verify_plan(args.plan_dir)
            r['blueprint_integrity']='PASS_OFFLINE'
            r['status']='PASS'
            print('PASS PHASE82_PLAN_VERIFIED_NOT_DEPLOYED')
    except Exception as exc:
        r['errors'].append(type(exc).__name__+':'+str(exc))
    report(r)
    return 0 if r['status'] in ('PASS','OFFLINE_PASS_RUNTIME_NOT_EXECUTED') else 1

if __name__=='__main__':sys.exit(main())
