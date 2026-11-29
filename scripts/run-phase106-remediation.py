#!/usr/bin/env python3
"""Phase106 offline DR evidence gate remediation; never upgrades unverified evidence."""
import argparse,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase106 import remediation as R

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
 sub.add_parser('validate');sub.add_parser('rehearse')
 for action in ('assess','verify-report'):
  q=sub.add_parser(action)
  q.add_argument('--phase105-report',required=True)
  q.add_argument('--trusted-audit-sha256',required=True)
  for key in ('original-workspace','second-workspace','plan','request','request-pin',
              'original-attestation','original-public-key','original-fingerprint','original-report',
              'challenge','challenge-pin','second-attestation','second-public-key',
              'second-fingerprint','second-report'):
   q.add_argument('--'+key,required=True)
  q.add_argument('--media-directory')
  q.add_argument('--evidence',action='append',default=[],metavar='GATE=FILE',help='Register hashed supporting file; NOT an external attestation')
  q.add_argument('--output' if action=='assess' else '--report',required=True)
 a=p.parse_args(argv)
 try:
  if a.command in ('validate','rehearse'):
   status='OFFLINE_POLICY_VALIDATED_NO_DOCKER' if a.command=='validate' else 'OFFLINE_REHEARSAL_NO_DOCKER_NO_MUTATION'
  else:
   evidence={}
   for pair in a.evidence:
    gate,sep,path=pair.partition('=')
    if not sep or not gate or not path or gate in evidence:raise ValueError('invalid_or_duplicate_evidence_argument')
    evidence[gate]=path
   keys=('original-workspace','second-workspace','plan','request','request-pin',
        'original-attestation','original-public-key','original-fingerprint','original-report',
        'challenge','challenge-pin','second-attestation','second-public-key','second-fingerprint','second-report')
   inputs={key.replace('-','_'):getattr(a,key.replace('-','_')) for key in keys}
   inputs['media_directory']=a.media_directory
   args=dict(phase105_report=a.phase105_report,trusted_audit_sha256=a.trusted_audit_sha256,
             evidence=evidence,**inputs)
   if a.command=='assess':status=R.assess(**args,output=a.output)['status']
   else:status=R.verify_report(a.report,**args)['status']
  print('PHASE106_REMEDIATION: '+status)
  print('PHASE106_INDEPENDENT_HOST: NOT_PROVEN')
  print('PHASE106_RTO_RPO: NOT_PROVEN')
  print('PHASE106_DR_READY: NO')
  print('PRODUCTION: BLOCKED')
  return 0
 except (ValueError,KeyError,TypeError,OSError) as e:
  print('PHASE106_REMEDIATION: BLOCKED ('+str(e)+')')
  print('PRODUCTION: BLOCKED')
  return 2
if __name__=='__main__':sys.exit(main())
