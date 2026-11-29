#!/usr/bin/env python3
"""Phase 79: on-wire, read-only signed mTLS pair testing. No etcd mutation."""
from __future__ import annotations
import argparse
import ipaddress
import json
import socket
import sys
import tempfile
import threading
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from milestones.phase79 import trust as t
from milestones.phase78 import network as tls
import importlib.util
_spec=importlib.util.spec_from_file_location('phase78runner',ROOT/'scripts/run-phase78-crosshost.py')
_runner=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(_runner)
REPORT=ROOT/'milestones/phase79/local-reports/phase79-decision.json'

def safe_private(ip,allow_loopback=False):
    address=ipaddress.ip_address(ip)
    if not (address.is_private and not address.is_link_local and not address.is_unspecified and not address.is_multicast and (allow_loopback or not address.is_loopback)):
        raise ValueError('private_specific_non_loopback_ip_required')
    return ip

def base():
    return {'phase':79,'scope':'signed_mtls_readiness_and_disposable_loopback_only', 'status':'BLOCKED','errors':[],
      'cross_host_network_executed':False,'independent_physical_hosts_proven':False,
      'out_of_band_pins_verified':False,'external_fencing_executed':False,
      'etcd_three_member_quorum_executed':False,'promotion_authorized':False,
      'ha':'NOT_PROVEN','rto':'NOT_PROVEN','rpo':'NOT_PROVEN','production':'BLOCKED','production_ready':False}

def lab_trial():
    with tempfile.TemporaryDirectory(prefix='prooflayer-p79-') as tmp:
      root=Path(tmp)
      server_pin,client_pin=_runner.demo_certs(root)
      sk=Ed25519PrivateKey.generate(); ck=Ed25519PrivateKey.generate()
      context=tls.server_context(root/'ca.crt',root/'server.crt',root/'server.key')
      challenge='ab'*32
      with socket.socket() as listener:
        listener.bind(('127.0.0.1',0));listener.listen(1)
        holder={};errors=[]
        def worker():
            try:holder['server']=t.receive_once(listener,context=context,server_signing_key=sk,
               client_signer_pin=t.fingerprint(ck),client_cert_pin=client_pin,server_cert_pin=server_pin,
               deployment='phase79lab',client_host='client-lab',server_host='server-lab',challenge=challenge)
            except Exception as ex:errors.append(type(ex).__name__+':'+str(ex))
        th=threading.Thread(target=worker,daemon=True);th.start()
        holder['client']=t.probe(address='127.0.0.1',port=listener.getsockname()[1],dns_name='server.phase78.lab',
            ca=root/'ca.crt',cert=root/'client.crt',key=root/'client.key',client_signing_key=ck,
            server_signer_pin=t.fingerprint(sk),client_cert_pin=client_pin,server_cert_pin=server_pin,
            deployment='phase79lab',client_host='client-lab',server_host='server-lab',challenge=challenge)
        th.join(timeout=9)
        if errors or th.is_alive() or 'server' not in holder:raise RuntimeError('server_handshake_not_completed:'+str(errors))
        verified=t.verify_pair(holder['server'],holder['client'],server_signer_pin=t.fingerprint(sk),client_signer_pin=t.fingerprint(ck),challenge=challenge,client_cert_pin=client_pin,server_cert_pin=server_pin,deployment='phase79lab')
        return {**verified,'loopback_mtls_executed':True,'disposable_lab_keys':True,'cross_host_network_executed':False,
           'independent_physical_hosts_proven':False,'out_of_band_pins_verified':False}

def save_report(obj,path):
    path=Path(path)
    if path.exists():raise ValueError('refuse_overwrite_evidence')
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(obj,indent=2)+'\n',encoding='utf-8')

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    subs=p.add_subparsers(dest='action',required=True)
    subs.add_parser('validate')
    r=subs.add_parser('rehearse');r.add_argument('--ack-disposable',action='store_true')
    pin=subs.add_parser('pin-key');pin.add_argument('--public-or-private-key',required=True)
    for action in ('serve-once','probe-once'):
      q=subs.add_parser(action)
      for key in ('ca','cert','key','signing-key','deployment','client-host','server-host','challenge','client-cert-pin','server-cert-pin','client-signer-pin','server-signer-pin','output'):
        q.add_argument('--'+key,required=True)
      q.add_argument('--ack-readonly-network-probe',action='store_true')
      q.add_argument('--port',type=int,required=True)
      q.add_argument('--bind' if action=='serve-once' else '--address',required=True)
      if action=='probe-once':q.add_argument('--dns-name',required=True)
    v=subs.add_parser('verify-receipts')
    for key in ('server-report','client-report','server-signer-pin','client-signer-pin','client-cert-pin','server-cert-pin','deployment','challenge'):
      v.add_argument('--'+key,required=True)
    args=p.parse_args(argv)
    if args.action=='pin-key':
      from cryptography.hazmat.primitives import serialization
      blob=Path(args.public_or_private_key).read_bytes()
      try:
        priv=serialization.load_pem_private_key(blob,password=None)
        if not isinstance(priv,Ed25519PrivateKey):raise ValueError('ed25519_required')
        print(t.fingerprint(priv));return 0
      except (ValueError,TypeError):
        pub=serialization.load_pem_public_key(blob)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if not isinstance(pub,Ed25519PublicKey):raise ValueError('ed25519_required')
        print(t.digest(pub.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)));return 0
    if args.action=='verify-receipts':
      try:
        result=t.verify_pair(json.loads(Path(args.server_report).read_text()),json.loads(Path(args.client_report).read_text()),
          server_signer_pin=args.server_signer_pin,client_signer_pin=args.client_signer_pin,challenge=args.challenge,
          client_cert_pin=args.client_cert_pin,server_cert_pin=args.server_cert_pin,deployment=args.deployment)
        print(json.dumps(result,indent=2));return 0
      except Exception as ex:
        print('PHASE79_RECEIPTS: BLOCKED '+type(ex).__name__+':'+str(ex),file=sys.stderr);return 1
    if args.action in ('serve-once','probe-once'):
      try:
        if not args.ack_readonly_network_probe:raise ValueError('network_probe_ack_required')
        if not 1024<=args.port<=65535:raise ValueError('port_out_of_range')
        safe_private(args.bind if args.action=='serve-once' else args.address)
        signer=t.load_private(args.signing_key)
        opts={'deployment':args.deployment,'client_host':args.client_host,'server_host':args.server_host,
          'challenge':args.challenge,'client_cert_pin':args.client_cert_pin,'server_cert_pin':args.server_cert_pin}
        if args.action=='serve-once':
          if t.fingerprint(signer)!=args.server_signer_pin:raise ValueError('server_signer_pin_mismatch')
          with socket.socket() as listener:
            listener.bind((args.bind,args.port));listener.listen(1)
            print('PHASE79_MTLS_SERVER_READY read_only',flush=True)
            result=t.receive_once(listener,context=tls.server_context(args.ca,args.cert,args.key),server_signing_key=signer,
               client_signer_pin=args.client_signer_pin,**opts)
        else:
          if t.fingerprint(signer)!=args.client_signer_pin:raise ValueError('client_signer_pin_mismatch')
          result=t.probe(address=args.address,port=args.port,dns_name=args.dns_name,ca=args.ca,cert=args.cert,key=args.key,
             client_signing_key=signer,server_signer_pin=args.server_signer_pin,**opts)
        save_report(result,args.output)
        print('PHASE79_NETWORK_RECEIPT: PASS')
        print('REPORT: '+str(args.output))
        print('CROSS_HOST_INDEPENDENCE: NOT_PROVEN')
        print('PRODUCTION: BLOCKED');return 0
      except Exception as ex:
        print('PHASE79_NETWORK_RECEIPT: BLOCKED '+type(ex).__name__+':'+str(ex),file=sys.stderr);return 1
    report=base()
    try:
      topo=json.loads((ROOT/'milestones/phase78/topology-three-member.example.json').read_text())
      report['topology']=tls.validate_topology(topo)
      if not (ROOT/'milestones/phase77/readiness.py').exists() or not (ROOT/'milestones/phase78/network.py').exists():raise ValueError('missing_prior_phase')
      report['offline_policy']='PASS'
      if args.action=='validate':report['status']='OFFLINE_PASS_RUNTIME_NOT_EXECUTED'
      else:
        if not args.ack_disposable:raise ValueError('ack_disposable_required')
        report['local_signed_mtls']=lab_trial()
        report['status']='PASS'
        print('PASS PHASE79_TOPOLOGY_AND_TRUST_PREFLIGHT')
        print('PASS PHASE79_LOOPBACK_SIGNED_MTLS')
        print('PASS PHASE79_SIGNED_RECEIPT_RECONCILIATION')
    except Exception as ex:
      report['status']='BLOCKED';report['errors'].append(type(ex).__name__+':'+str(ex))
    REPORT.parent.mkdir(parents=True,exist_ok=True)
    REPORT.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print('PHASE79_HOST_TRUST_LAB: '+report['status'])
    print('PHASE79_HA: NOT_PROVEN')
    print('PRODUCTION: BLOCKED')
    print('REPORT: '+str(REPORT))
    return int(report['status'] not in ('PASS','OFFLINE_PASS_RUNTIME_NOT_EXECUTED'))
if __name__=='__main__':sys.exit(main())
