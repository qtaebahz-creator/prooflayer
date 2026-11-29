#!/usr/bin/env python3
"""Phase63 isolated multi-trial measurement. Stops on the first failed trial.

Not production-ready. The trial executor independently verifies actual PG
synchronous mode and always cleans uniquely scoped test resources.
"""
import argparse, datetime as dt, json, os, re, statistics, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
REPORT_DIR=ROOT/'milestones/phase63/local-reports'

def summarize(mode, rows):
    if not rows:return None
    def dist(key):
        vals=[r[key] for r in rows if isinstance(r.get(key),(int,float)) and not isinstance(r.get(key),bool)]
        return {'samples':len(vals),'min':min(vals) if vals else None,
                'median':round(statistics.median(vals),3) if vals else None,
                'max':max(vals) if vals else None}
    return {'mode':mode,'trials':len(rows),
       'observed_total_acknowledged':sum(r.get('phase62_acknowledged_rows',0) for r in rows),
       'observed_total_lost_acknowledged':sum(r.get('phase62_observed_lost_acknowledged_rows',0) for r in rows),
       'observed_loss_count_per_trial':[r.get('phase62_observed_lost_acknowledged_rows') for r in rows],
       'rto_seconds':dist('rto_seconds'),
       'client_rto_seconds':dist('client_rto_seconds'),
       'sampled_wal_replay_gap_bytes':[s['wal_replay_gap_bytes'] for r in rows for s in r.get('phase62_lsn_samples',[])],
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
    for mode in ('asynchronous','synchronous'):
        for i in range(1,args.trials_per_mode+1):
            trial=f'{batch_id}-{mode}-{i}'
            cmd=[sys.executable,str(ROOT/'scripts/run-phase63-trial.py'),'rehearse',
                 '--mode',mode,'--trial-id',trial]+['--'+v.replace('_','-') for v in flags]
            print('START PHASE63 '+trial,flush=True)
            try:
                proc=subprocess.run(cmd,cwd=str(ROOT),check=False,timeout=1000)
                path=REPORT_DIR/(trial+'.json')
                report=json.loads(path.read_text(encoding='utf-8')) if path.is_file() else {}
                if proc.returncode!=0 or report.get('errors') or report.get('phase63_configuration')!='PASS' or not report.get('phase63_sync_config_verified'):
                    errors.append({'trial':trial,'error':'trial failed or configuration not verified','details':report.get('errors',[])[:2]})
                    break
                rows.append(report)
            except (OSError,subprocess.TimeoutExpired,ValueError) as exc:
                errors.append({'trial':trial,'error':type(exc).__name__})
                break
        if errors:break
    by_mode={mode:[r for r in rows if r['phase63_requested_mode']==mode] for mode in ('asynchronous','synchronous')}
    overall={'phase':63,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
         'status':'PASS' if not errors and all(len(group)==args.trials_per_mode for group in by_mode.values()) else 'BLOCKED',
         'trials_per_mode_requested':args.trials_per_mode,'completed_trials':len(rows),
         'trial_ids':[r['trial_id'] for r in rows],
         'asynchronous':summarize('asynchronous',by_mode['asynchronous']),
         'synchronous':summarize('synchronous',by_mode['synchronous']),
         'errors':errors,'independent_hosts':False,'rpo_proven':'NOT_PROVEN',
         'ha':'NOT_PROVEN','production':'BLOCKED','production_ready':False,
         'limitations':['Single Docker host; no externally fenced HA proof',
           'Synchronous mode uses Patroni synchronous_mode_strict=false to allow failover recovery; standby loss may reduce durability',
           'Measured losses, WAL byte gaps and recovery durations are trial observations only, not production SLO or maximum RPO',
           'Synchronous standby availability, latency and write blocking under loss require additional controlled trials',
           'No external side-effect exactly-once guarantee or production transport/authentication assurance']}
    path=REPORT_DIR/'phase63-decision.json'
    path.write_text(json.dumps(overall,indent=2)+'\n',encoding='utf-8')
    print('PHASE63_COMPARISON: '+overall['status']+'\nPHASE63_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nREPORT: '+str(path),flush=True)
    return 0 if overall['status']=='PASS' else 1

if __name__=='__main__':sys.exit(main())
