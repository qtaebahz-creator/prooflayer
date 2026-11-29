#!/usr/bin/env python3
"""Phase64 strict and relaxed standby-loss comparison. Stops on the first failed trial.

Not production-ready. The trial executor independently verifies actual PG
synchronous mode and always cleans uniquely scoped test resources.
"""
import argparse, datetime as dt, json, os, re, statistics, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
REPORT_DIR=ROOT/'milestones/phase64/local-reports'

def summarize(mode,rows):
    if not rows:return None
    field='phase64_strict_ack_latency_seconds' if mode=='strict' else 'phase64_degraded_ack_latency_seconds'
    vals=[r[field] for r in rows if isinstance(r.get(field),(int,float))]
    return {'mode':mode,'trials':len(rows),'completed':sum(r.get('phase64_complete')=='PASS' for r in rows),
            'observed_latency_seconds':{'samples':len(vals),'min':min(vals) if vals else None,
               'median':round(statistics.median(vals),3) if vals else None,'max':max(vals) if vals else None},
            'standby_restore_verified':all(r.get('phase64_standby_restore')=='PASS' for r in rows),
            'rpo_seconds':None,'rpo_guarantee':'NOT_PROVEN'}

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action',choices=['rehearse'])
    for flag in ('ack-disposable','ack-security-scan','ack-kill-lab-primary','ack-delete-lab-volumes','scan-images'):
        ap.add_argument('--'+flag,action='store_true')
    ap.add_argument('--trials-per-mode',type=int,default=2)
    args=ap.parse_args(argv)
    flags=('ack_disposable','ack_security_scan','ack_kill_lab_primary','ack_delete_lab_volumes','scan_images')
    if not all(getattr(args,flag) for flag in flags):ap.error('all five laboratory safety acknowledgements required')
    if not 1<=args.trials_per_mode<=5:ap.error('trials-per-mode must be between 1 and 5')
    REPORT_DIR.mkdir(parents=True,exist_ok=True)
    rows=[]; errors=[]
    batch_id=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    for mode in ('strict','relaxed'):
        for i in range(1,args.trials_per_mode+1):
            trial=f'{batch_id}-{mode}-{i}'
            cmd=[sys.executable,str(ROOT/'scripts/run-phase64-standby.py'),'rehearse',
                 '--mode',mode,'--trial-id',trial]+['--'+v.replace('_','-') for v in flags]
            print('START PHASE64 '+trial,flush=True)
            try:
                proc=subprocess.run(cmd,cwd=str(ROOT),check=False,timeout=1000)
                path=REPORT_DIR/(trial+'.json')
                report=json.loads(path.read_text(encoding='utf-8')) if path.is_file() else {}
                if proc.returncode!=0 or report.get('errors') or report.get('phase64_complete')!='PASS' or not report.get('phase64_sync_config_verified'):
                    errors.append({'trial':trial,'error':'trial failed or configuration not verified','details':report.get('errors',[])[:2]})
                    break
                rows.append(report)
            except (OSError,subprocess.TimeoutExpired,ValueError) as exc:
                errors.append({'trial':trial,'error':type(exc).__name__})
                break
        if errors:break
    by_mode={mode:[r for r in rows if r['phase64_requested_mode']==mode] for mode in ('strict','relaxed')}
    overall={'phase':64,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
         'status':'PASS' if not errors and all(len(group)==args.trials_per_mode for group in by_mode.values()) else 'BLOCKED',
         'trials_per_mode_requested':args.trials_per_mode,'completed_trials':len(rows),
         'trial_ids':[r['trial_id'] for r in rows],
         'strict':summarize('strict',by_mode['strict']),
         'relaxed':summarize('relaxed',by_mode['relaxed']),
         'errors':errors,'independent_hosts':False,'rpo_proven':'NOT_PROVEN',
         'ha':'NOT_PROVEN','production':'BLOCKED','production_ready':False,
         'limitations':['Single Docker host; no externally fenced HA proof',
           'Strict and relaxed synchronous standby loss are tested in isolated single-host experiments; neither is a production guarantee',
           'Measured losses, WAL byte gaps and recovery durations are trial observations only, not production SLO or maximum RPO',
           'Only single standby-loss and restore scenarios are exercised; no cross-host, network-partition or fencing test',
           'No external side-effect exactly-once guarantee or production transport/authentication assurance']}
    path=REPORT_DIR/'phase64-decision.json'
    path.write_text(json.dumps(overall,indent=2)+'\n',encoding='utf-8')
    print('PHASE64_COMPARISON: '+overall['status']+'\nPHASE64_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nREPORT: '+str(path),flush=True)
    return 0 if overall['status']=='PASS' else 1

if __name__=='__main__':sys.exit(main())
