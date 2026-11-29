#!/usr/bin/env python3
"""Offline signed two-host readiness gate. NOT real multi-host/HA execution."""
from __future__ import annotations
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import traceback

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase77 import readiness as r
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID

REPORT=ROOT/'milestones/phase77'/'local-reports'/'phase77-decision.json'

def generate_test_ca_and_leafs(folder):
    """DISPOSABLE rehearsal identities only, no network listeners."""
    now=r.utc_now();priv=ec.generate_private_key(ec.SECP256R1())
    nm=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'phase77-disposable-ca')])
    ca=(x509.CertificateBuilder().subject_name(nm).issuer_name(nm).public_key(priv.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=1))
        .not_valid_after(now+dt.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).sign(priv,hashes.SHA256()))
    ca_file=folder/'ca.crt';ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for host in ('node-a','node-b'):
        key=ec.generate_private_key(ec.SECP256R1())
        sub=x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME,host)])
        cert=(x509.CertificateBuilder().subject_name(sub).issuer_name(nm).public_key(key.public_key())
           .serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=1))
           .not_valid_after(now+dt.timedelta(minutes=30))
           .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
           .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]),critical=False)
           .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
           .sign(priv,hashes.SHA256()))
        (folder/(host+'.crt')).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return ca_file

def run_scenario():
    challenge=secrets.token_hex(32)
    with tempfile.TemporaryDirectory(prefix='prooflayer-phase77-') as td:
        temp=Path(td)
        ca=generate_test_ca_and_leafs(temp)
        subprocess_cmd=[sys.executable,str(Path(__file__).resolve())]
        for role,host in (('host-a','node-a'),('host-b','node-b')):
            res=subprocess.run(subprocess_cmd+['enroll-host','--role',role,'--host-id',host,
                '--deployment-id','lab77','--challenge',challenge,'--cert',str(temp/(host+'.crt')),
                '--ca',str(ca),'--output',str(temp/(host+'-evidence'))],
                capture_output=True,text=True,timeout=30)
            if res.returncode:raise RuntimeError('isolated_enrollment_failed_'+role+':'+res.stderr[-400:])
        a=json.loads((temp/'node-a-evidence'/'evidence.json').read_text())
        b=json.loads((temp/'node-b-evidence'/'evidence.json').read_text())
        pin_a=(temp/'node-a-evidence'/'fingerprint.txt').read_text().strip()
        pin_b=(temp/'node-b-evidence'/'fingerprint.txt').read_text().strip()
        # Verify via a separate verifier process, not just inline function calls.
        res=subprocess.run(subprocess_cmd+['verify-pair','--a',str(temp/'node-a-evidence'/'evidence.json'),
            '--b',str(temp/'node-b-evidence'/'evidence.json'),'--pin-a',pin_a,'--pin-b',pin_b,
            '--deployment-id','lab77','--challenge',challenge],capture_output=True,text=True,timeout=30)
        if res.returncode:raise RuntimeError('independent_verifier_failed:'+res.stderr[-400:])
        result=json.loads(res.stdout)
        # Mutation check: ensure signature is verified with an independently pinned key.
        tampered=json.loads(json.dumps(a));tampered['claim']['host_id']='forged'
        try:r.verify_pair(tampered,b,pin_a=pin_a,pin_b=pin_b,challenge=challenge,deployment_id='lab77')
        except ValueError:tamper_blocked=True
        else:raise RuntimeError('tamper_not_blocked')
        try:r.verify_pair(a,b,pin_a='0'*64,pin_b=pin_b,challenge=challenge,deployment_id='lab77')
        except ValueError:wrong_pin_blocked=True
        else:raise RuntimeError('wrong_pin_not_blocked')
        result.update({'separate_enrollment_processes':True,'separate_verifier_process':True,
            'tamper_blocked':tamper_blocked,'wrong_pin_blocked':wrong_pin_blocked,
            'disposable_lab_ca':True,'real_network_mtls_executed':False,
            'fingerprints_are_lab_generated_not_out_of_band':True})
        return result

def report_template():
    return {'phase':77,'scope':'offline_disposable_signed_host_evidence_readiness_only',
        'status':'BLOCKED','errors':[], 'independent_hosts':False,
        'real_network_mtls_executed':False,'real_etcd_cross_host_quorum_executed':False,
        'fencing_executed':False,'promotion_authorized':False,
        'ha':'NOT_PROVEN','rto':'NOT_PROVEN','rpo':'NOT_PROVEN','production':'BLOCKED',
        'production_ready':False,'operator_approved_deployment':False,
        'actual_host_attestation':False,'utc':r.stamp(r.utc_now())}

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    subs=parser.add_subparsers(dest='action',required=True)
    subs.add_parser('validate')
    rehearsal=subs.add_parser('rehearse');rehearsal.add_argument('--ack-disposable',action='store_true')
    enroll=subs.add_parser('enroll-host')
    for arg in ('role','deployment-id','host-id','challenge','cert','ca','output'):enroll.add_argument('--'+arg,required=True)
    verify=subs.add_parser('verify-pair')
    for arg in ('a','b','pin-a','pin-b','deployment-id','challenge'):verify.add_argument('--'+arg,required=True)
    args=parser.parse_args(argv)
    if args.action=='enroll-host':
        try:
            _,fingerprint=r.enroll(args.output,deployment_id=args.deployment_id,host_id=args.host_id,
                role=args.role,challenge=args.challenge,cert_path=args.cert,ca_path=args.ca)
            print(json.dumps({'status':'DISPOSABLE_SIGNED_EVIDENCE_CREATED','fingerprint_sha256':fingerprint,
                'network_mtls_tested':False,'production':'BLOCKED'}))
            return 0
        except Exception as exc:
            print(type(exc).__name__+': '+str(exc),file=sys.stderr);return 1
    if args.action=='verify-pair':
        try:
            a=json.loads(Path(args.a).read_text(encoding='utf8'))
            b=json.loads(Path(args.b).read_text(encoding='utf8'))
            print(json.dumps(r.verify_pair(a,b,pin_a=args.pin_a,pin_b=args.pin_b,
                deployment_id=args.deployment_id,challenge=args.challenge),indent=2))
            return 0
        except Exception as exc:
            print(type(exc).__name__+': '+str(exc),file=sys.stderr);return 1
    report=report_template()
    try:
        from milestones.phase76 import metrics
        root=ROOT/'milestones/phase77'/'topology-two-host.example.json'
        topology=json.loads(root.read_text(encoding='utf8'))
        if topology['production']!='BLOCKED' or topology['fencing']!='DISABLED' or topology['promotion']!='DISABLED':
            raise ValueError('unsafe_topology')
        if not (ROOT/'milestones/phase76'/'metrics.py').exists() or not (ROOT/'milestones/phase75'/'matrix.py').exists():
            raise ValueError('previous_phase_missing')
        report['offline_policy']='PASS'
        if args.action=='validate':report['status']='OFFLINE_PASS_RUNTIME_NOT_EXECUTED'
        else:
            if not args.ack_disposable:raise ValueError('disposable_acknowledgement_required')
            report['signed_evidence_rehearsal']=run_scenario()
            report['status']='PASS'
            print('PASS PHASE77_DISPOSABLE_TWO_PROCESS_ENROLLMENT')
            print('PASS PHASE77_INDEPENDENT_VERIFIER')
            print('PASS PHASE77_TAMPER_AND_PIN_REJECTION')
    except Exception as exc:
        report['errors'].append(type(exc).__name__+': '+str(exc));report['status']='BLOCKED'
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    REPORT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf8')
    print('PHASE77_READINESS_LAB: '+report['status'])
    print('PHASE77_HA: NOT_PROVEN')
    print('PRODUCTION: BLOCKED')
    print('REPORT: '+str(REPORT))
    return int(report['status'] not in ('PASS','OFFLINE_PASS_RUNTIME_NOT_EXECUTED'))
if __name__=='__main__':sys.exit(main())
