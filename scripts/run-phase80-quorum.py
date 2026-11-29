#!/usr/bin/env python3
"""Phase 80: safe three-member etcd preparation, signed observation and verification."""
from __future__ import annotations
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase80 import evidence as e
REPORT=ROOT/'milestones/phase80/local-reports/phase80-decision.json'
TOPOLOGY=ROOT/'milestones/phase80/topology.example.json'

def base():return {'phase':80,'scope':'three-member-topology-and-signed-readonly-etcdctl-evidence-preflight',
  'status':'BLOCKED','errors':[],'independent_physical_hosts_proven':False,'real_three_host_quorum_proven':False,
  'etcd_members_provisioned_by_phase80':False,'real_cross_host_mtls_executed':False,
  'out_of_band_pin_provenance_verified':False,'failure_injection_executed':False,
  'external_fencing_executed':False,'promotion_authorized':False,'ha':'NOT_PROVEN',
  'rto':'NOT_PROVEN','rpo':'NOT_PROVEN','production':'BLOCKED','production_ready':False}

def write_report(r):
  REPORT.parent.mkdir(parents=True,exist_ok=True)
  REPORT.write_text(json.dumps(r,indent=2)+'\n',encoding='utf-8')

def safe_json_output(raw):
  if len(raw)>1048576:raise ValueError('etcdctl_output_too_large')
  return json.loads(raw)

def collect(args):
  if not args.ack_readonly_remote_observation:raise ValueError('ack_readonly_remote_observation_required')
  topo=json.loads(Path(args.topology).read_text());e.validate_manifest(topo)
  nodes={n['id']:n for n in topo['members']}
  if args.host not in nodes:raise ValueError('unknown_host')
  expect='https://'+nodes[args.host]['advertise_ip']+':'+str(nodes[args.host]['client_port'])
  if args.endpoint!=expect:raise ValueError('endpoint_topology_mismatch')
  e.strict_private_endpoint(args.endpoint)
  for f in (args.ca,args.cert,args.key,args.signing_key):
    if not Path(f).is_file():raise ValueError('missing_certificate_or_signing_key')
  private=e.private_from_pem(Path(args.signing_key).read_bytes())
  if Path(args.output).exists():raise ValueError('refuse_overwrite_observation')
  # Use direct argv, no shell. All commands are read-only: no endpoint health, no put, no member changes.
  common=[args.etcdctl,'--endpoints='+args.endpoint,'--cacert='+args.ca,'--cert='+args.cert,'--key='+args.key,
          '--dial-timeout=5s','--command-timeout=8s','-w','json']
  output=[]
  for cmd in (['endpoint','status'],['member','list']):
    proc=subprocess.run(common+cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12,
        env={**os.environ,'ETCDCTL_API':'3','HTTP_PROXY':'','HTTPS_PROXY':'','ALL_PROXY':'','http_proxy':'','https_proxy':'','all_proxy':''})
    if proc.returncode:raise RuntimeError('etcdctl_readonly_query_failed')
    output.append(safe_json_output(proc.stdout))
  c=e.observation(deployment=args.deployment,host=args.host,endpoint=args.endpoint,status=output[0],member_list=output[1]);rec=e.sign_claim(c,private)
  out=Path(args.output)
  if out.exists():raise ValueError('refuse_overwrite_observation')
  out.parent.mkdir(parents=True,exist_ok=True)
  out.write_text(json.dumps(rec,indent=2)+'\n',encoding='utf-8')
  print('PHASE80_READONLY_ETCD_OBSERVATION: PASS\nREPORT: '+str(out)+'\nCROSS_HOST_INDEPENDENCE: NOT_PROVEN\nPRODUCTION: BLOCKED');return 0

def assess(args):
  topology=json.loads(Path(args.topology).read_text());pins=json.loads(Path(args.pins).read_text())
  rec=[json.loads(Path(f).read_text()) for f in args.receipt]
  result=e.evaluate(topology,rec,pins)
  print(json.dumps(result,indent=2));return 0

def rehearsal():
  # Deliberately fixture-only: no etcd and no remote hosts are contacted.
  now=int(time.time());topo=json.loads(TOPOLOGY.read_text()); members=[]
  for i,n in enumerate(topo['members'],1):
    members.append({'ID':100+i,'name':n['id'],'clientURLs':['https://'+n['advertise_ip']+':'+str(n['client_port'])],
      'peerURLs':['https://'+n['peer_dns_san']+':'+str(n['peer_port'])],'isLearner':False})
  claims=[];pins={}
  for i,n in enumerate(topo['members'],1):
    key=Ed25519PrivateKey.generate();pins[n['id']]=e.key_pin(key.public_key())
    endpoint=members[i-1]['clientURLs'][0]
    status=[{'Endpoint':endpoint,'Status':{'header':{'cluster_id':80001,'member_id':100+i,'raft_term':5},'leader':101}}]
    c=e.observation(deployment='phase80lab',host=n['id'],endpoint=endpoint,status=status,member_list={'members':members},now=now)
    claims.append(e.sign_claim(c,key))
  result=e.evaluate(topo,claims,pins,now=now)
  # Deliberate negative tests: all must be rejected.
  negatives=0
  def expect_reject(receipts,pinmap):
    nonlocal negatives
    try:e.evaluate(topo,receipts,pinmap,now=now)
    except ValueError:negatives+=1;return
    raise RuntimeError('unsafe_fixture_accepted')
  damaged=json.loads(json.dumps(claims));damaged[0]['claim']['leader_id']=102;expect_reject(damaged,pins)
  badpins=dict(pins);badpins['etcd-a']='0'*64;expect_reject(claims,badpins)
  duplicate=[claims[0],claims[0],claims[2]];expect_reject(duplicate,pins)
  stale=json.loads(json.dumps(claims));stale[0]['claim']['observed_at']-=500;expect_reject(stale,pins)
  return {'scenario':'DISPOSABLE_SYNTHETIC_SIGNED_FIXTURES_NO_ETCD_RUNNING','status':'PASS',
     'synthetic_receipts_verified':True,'negative_tests_rejected':negatives,**result}

def main(argv=None):
  p=argparse.ArgumentParser(description=__doc__);subs=p.add_subparsers(dest='action',required=True)
  subs.add_parser('validate')
  r=subs.add_parser('rehearse');r.add_argument('--ack-disposable',action='store_true')
  c=subs.add_parser('collect')
  for item in ('topology','host','endpoint','deployment','ca','cert','key','signing-key','output'):c.add_argument('--'+item,required=True)
  c.add_argument('--etcdctl',default='etcdctl');c.add_argument('--ack-readonly-remote-observation',action='store_true')
  a=subs.add_parser('assess')
  for item in ('topology','pins'):a.add_argument('--'+item,required=True)
  a.add_argument('--receipt',required=True,action='append')
  args=p.parse_args(argv)
  if args.action in ('collect','assess'):
    try:return collect(args) if args.action=='collect' else assess(args)
    except Exception as ex:
      # Intentionally omit stderr and external data; paths/credentials not printed.
      print('PHASE80_'+args.action.upper()+': BLOCKED '+type(ex).__name__+':'+str(ex),file=sys.stderr)
      print('PRODUCTION: BLOCKED',file=sys.stderr);return 1
  report=base()
  try:
    report['topology']=e.validate_manifest(json.loads(TOPOLOGY.read_text()))
    if not (ROOT/'milestones/phase79/trust.py').exists():raise ValueError('missing_phase79_baseline')
    report['offline_policy']='PASS'
    if args.action=='validate':report['status']='OFFLINE_PASS_RUNTIME_NOT_EXECUTED'
    else:
      if not args.ack_disposable:raise ValueError('ack_disposable_required')
      report['fixture_rehearsal']=rehearsal()
      report['status']='PASS'
      print('PASS PHASE80_THREE_VOTER_TOPOLOGY_PREFLIGHT')
      print('PASS PHASE80_SYNTHETIC_SIGNED_OBSERVATION_RECONCILIATION')
      print('PASS PHASE80_NEGATIVE_EVIDENCE_GATES')
  except Exception as ex:report['status']='BLOCKED';report['errors'].append(type(ex).__name__+':'+str(ex))
  write_report(report)
  print('PHASE80_QUORUM_PREFLIGHT: '+report['status'])
  print('PHASE80_HA: NOT_PROVEN')
  print('PRODUCTION: BLOCKED')
  print('REPORT: '+str(REPORT))
  return 0 if report['status'] in ('PASS','OFFLINE_PASS_RUNTIME_NOT_EXECUTED') else 1
if __name__=='__main__':sys.exit(main())
