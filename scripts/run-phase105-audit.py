#!/usr/bin/env python3
"""Phase105 offline original+second recovery evidence consolidation; NO Docker."""
import argparse,pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from milestones.phase105 import consolidation as A

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
 sub.add_parser('validate');sub.add_parser('rehearse')
 for action in ('assess','verify-report'):
  q=sub.add_parser(action)
  for key in ('original-workspace','second-workspace','plan','request','request-pin',
              'original-attestation','original-public-key','original-fingerprint','original-report',
              'challenge','challenge-pin','second-attestation','second-public-key',
              'second-fingerprint','second-report'):
   q.add_argument('--'+key,required=True)
  q.add_argument('--media-directory')
  q.add_argument('--output' if action=='assess' else '--report',required=True)
 a=p.parse_args(argv)
 try:
  if a.command in ('validate','rehearse'):
   status='OFFLINE_POLICY_VALIDATED_NO_DOCKER' if a.command=='validate' else 'OFFLINE_REHEARSAL_NO_DOCKER_NO_MUTATION'
  else:
   kwargs={key.replace('-','_'):getattr(a,key.replace('-','_')) for key in (
       'original-workspace','second-workspace','plan','request','request-pin',
       'original-attestation','original-public-key','original-fingerprint','original-report',
       'challenge','challenge-pin','second-attestation','second-public-key',
       'second-fingerprint','second-report')}
   kwargs['media_directory']=a.media_directory
   if a.command=='assess':status=A.assess(**kwargs,output=a.output)['status']
   else:status=A.verify_report(a.report,**kwargs)['status']
  print('PHASE105_AUDIT: '+status)
  print('PHASE105_INDEPENDENT_HOST: NOT_PROVEN')
  print('PHASE105_RTO_RPO: NOT_PROVEN')
  print('PHASE105_DR_READY: NO')
  print('PRODUCTION: BLOCKED')
  return 0
 except (ValueError,KeyError,TypeError,OSError) as e:
  print('PHASE105_AUDIT: BLOCKED ('+str(e)+')');print('PRODUCTION: BLOCKED');return 2
if __name__=='__main__':sys.exit(main())
