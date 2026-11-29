#!/usr/bin/env python3
"""Phase65 disposable observed primary-network partition trials, fail-closed."""
import argparse,datetime as dt,json,statistics,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
REPORTS=ROOT/'milestones/phase65/local-reports'
def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('action',choices=['rehearse'])
 for flag in ('ack-disposable','ack-security-scan','ack-kill-lab-primary','ack-delete-lab-volumes','scan-images'):
  p.add_argument('--'+flag,action='store_true')
 p.add_argument('--trials',type=int,default=1)
 args=p.parse_args(argv)
 flags=('ack_disposable','ack_security_scan','ack_kill_lab_primary','ack_delete_lab_volumes','scan_images')
 if not all(getattr(args,k) for k in flags):p.error('all five lab acknowledgements required')
 if not 1<=args.trials<=5:p.error('trials must be 1..5')
 REPORTS.mkdir(parents=True,exist_ok=True)
 batch=dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
 rows=[]; errors=[]
 for i in range(1,args.trials+1):
  trial=f'{batch}-partition-{i}'
  cmd=[sys.executable,str(ROOT/'scripts/run-phase65-partition.py'),'rehearse','--trial-id',trial]
  cmd+=['--'+name.replace('_','-') for name in flags]
  print('START PHASE65 '+trial,flush=True)
  try:
   proc=subprocess.run(cmd,cwd=ROOT,timeout=950,check=False)
   path=milestones/REPORTS/(trial+'.json')
   row=json.loads(path.read_text(encoding='utf-8')) if path.is_file() else {}
   if proc.returncode or row.get('phase65_complete')!='PASS' or row.get('errors'):
    errors.append({'trial_id':trial,'details':row.get('errors',[])[:2], 'failed_stage':row.get('failed_stage')})
    break
   rows.append(row)
  except (OSError,subprocess.TimeoutExpired,ValueError) as exc:
   errors.append({'trial_id':trial,'error':type(exc).__name__});break
 decision={'phase':65,'utc':dt.datetime.now(dt.timezone.utc).isoformat(),
   'status':'PASS' if not errors and len(rows)==args.trials else 'BLOCKED',
   'requested_trials':args.trials,'completed_trials':len(rows),'trial_ids':[r['trial_id'] for r in rows],
   'network_partition':'PASS' if all(r.get('phase65_network_isolation')=='PASS' for r in rows) and rows else 'NOT_PROVEN',
   'majority_quorum':'PASS' if all(r.get('phase65_majority_quorum')=='PASS' for r in rows) and rows else 'NOT_PROVEN',
   'old_primary_fencing_observed':'PASS' if all(r.get('phase65_old_primary_fencing')=='PASS' for r in rows) and rows else 'NOT_PROVEN',
   'old_primary_rejoin':'PASS' if all(r.get('phase65_rejoin')=='PASS' for r in rows) and rows else 'NOT_PROVEN',
   'rpo_seconds':None,'rpo_proven':'NOT_PROVEN','split_brain_prevention_proven':'NOT_PROVEN',
   'independent_hosts':False,'external_fencing':False,'ha':'NOT_PROVEN',
   'production':'BLOCKED','production_ready':False,'errors':errors,
   'limitations':['Single Docker host and one isolated primary per trial',
     'Docker network disconnect is fault injection, not independent STONITH fencing',
     'Sampling cannot establish absence of transient dual writers at every instant',
     'No independent physical hosts, no mTLS protection of etcd/Patroni REST',
     'No guaranteed RPO, no production split-brain prevention guarantee']}
 path=milestones/REPORTS/'phase65-decision.json';path.write_text(json.dumps(decision,indent=2)+'\n',encoding='utf-8')
 print('PHASE65_PARTITION_COMPARISON: '+decision['status']+'\nPHASE65_HA: NOT_PROVEN\nPRODUCTION: BLOCKED\nREPORT: '+str(path),flush=True)
 return 0 if decision['status']=='PASS' else 1
if __name__=='__main__':sys.exit(main())
