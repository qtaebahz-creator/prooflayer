#!/usr/bin/env python3
"""Fail-closed isolated container hardening inspection; never approves production."""
from __future__ import annotations
import argparse,datetime,json,subprocess,sys
from pathlib import Path
from hardening import validate_image,validate_runtime,check_source
ROOT=Path(__file__).resolve().parents[2]
TAG='prooflayer-phase42-nginx:test'
OUT=ROOT/'milestones/phase42/local-reports/phase42-decision.json'

def command(args):
    p=subprocess.run(args,cwd=ROOT,text=True,capture_output=True)
    if p.returncode:raise RuntimeError('command failed: '+' '.join(args)+'; '+p.stderr[-1000:])
    return p.stdout.strip()

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ack-disposable',action='store_true')
    parser.add_argument('--ack-local-inspection',action='store_true')
    args=parser.parse_args(argv)
    if not (args.ack_disposable and args.ack_local_inspection):
        parser.error('both explicit safety flags are required')
    report={'phase':42,'time_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'source':'NOT_RUN','image':'NOT_RUN','rootless_probe':'NOT_RUN',
            'tls_nonroot_integration':'NOT_TESTED','secrets_management':'NOT_ESTABLISHED',
            'production_ready':False,'production':'BLOCKED','errors':[]}
    cid=None
    try:
        check_source(ROOT);report['source']='PASS';print('PASS PHASE42_STATIC_HARDENING_POLICY',flush=True)
        info=json.loads(command(['docker','image','inspect',TAG]));image_id=info[0]['Id']
        base_ref=validate_image(info,image_id)
        report['image_id']=image_id;report['base_ref']=base_ref;report['image']='PASS'
        print('PASS PHASE42_NONROOT_IMAGE_IDENTITY',flush=True)
        # A disposable, disconnected probe: cannot access certificates, DB or any host-mounted file.
        cid=command(['docker','create','--network','none','--read-only',
            '--cap-drop','ALL','--security-opt','no-new-privileges',
            '--tmpfs','/tmp:rw,noexec,nosuid,size=16m,mode=1777',
            '--entrypoint','/bin/sh',TAG,'-c',
            'test "$(id -u)" = 101 && test "$(id -g)" = 101 && nginx -t -c /etc/nginx/probe.conf'])
        inspect=json.loads(command(['docker','inspect',cid]))
        validate_runtime(inspect,image_id)
        result=command(['docker','start','-a',cid])
        final=json.loads(command(['docker','inspect',cid]))[0]
        if (final.get('State') or {}).get('ExitCode')!=0:
            raise RuntimeError('rootless probe terminated with nonzero exit code')
        report['rootless_probe']='PASS'
        print('PASS PHASE42_DISCONNECTED_NONROOT_RUNTIME',flush=True)
        print('PASS PHASE42_READONLY_CAPDROP_NO_NETWORK',flush=True)
    except (RuntimeError,ValueError,OSError,KeyError,IndexError,json.JSONDecodeError) as exc:
        report['errors'].append(str(exc))
    finally:
        if cid:
            subprocess.run(['docker','rm','-f',cid],capture_output=True,text=True)
    OUT.parent.mkdir(parents=True,exist_ok=True)
    OUT.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf8')
    print('PHASE42_HARDENING:', 'PASS' if report['rootless_probe']=='PASS' else 'BLOCKED')
    print('PHASE42_TLS_NONROOT_INTEGRATION: NOT_TESTED')
    print('PRODUCTION: BLOCKED')
    print('REPORT:',OUT)
    return 0 if report['rootless_probe']=='PASS' else 2
if __name__=='__main__':sys.exit(main())
